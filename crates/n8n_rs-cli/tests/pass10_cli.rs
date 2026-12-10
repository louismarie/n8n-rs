use n8n_rs_core::{execute_workflow_capturing_failure, ExecutionOptions, Storage, Workflow};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn cli_dlq_list_inspect_idempotent_replay_and_purge_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    let deliveries = Arc::new(AtomicUsize::new(0));
    let deliveries_srv = Arc::clone(&deliveries);
    let _srv = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            deliveries_srv.fetch_add(1, Ordering::SeqCst);
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"delivered\":true}";
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("n8n-rs-cli-p10-dlq-{nanos}.db"));
    let storage = Storage::open(&db_path).unwrap_or_else(|e| panic!("open db: {e}"));

    let failing_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-p10-dlq",
        "name": "Pass 10 CLI DLQ",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Send", "type": "n8n-nodes-base.stopAndError", "parameters": {
                "errorMessage": "transient outage Bearer cli_p10_secret_999"
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Send", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("parse failing wf: {e}"));

    let fixed_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-p10-dlq",
        "name": "Pass 10 CLI DLQ",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Send", "type": "n8n-nodes-base.httpRequest", "parameters": {
                "method": "POST",
                "url": format!("http://{addr}/ingest"),
                "sendBody": true,
                "jsonBody": "={{ { orderId: $json.orderId } }}"
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Send", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("parse fixed wf: {e}"));

    storage
        .upsert_workflow(&fixed_wf)
        .unwrap_or_else(|e| panic!("upsert wf: {e}"));

    let input_items = vec![json!({"orderId": "P10-CLI-1", "password": "plain_pw_should_redact"})];
    let snap = execute_workflow_capturing_failure(
        &failing_wf,
        input_items.clone(),
        &ExecutionOptions::default(),
    )
    .err()
    .unwrap_or_else(|| panic!("expected fail"));
    let dlq_id = storage
        .record_dead_letter(
            "exec-p10-cli-1",
            "wf-p10-dlq",
            "Pass 10 CLI DLQ",
            "webhook",
            snap.failed_node.as_deref(),
            &snap.error.to_string(),
            &input_items,
            &snap.partial_outputs,
            &BTreeMap::new(),
        )
        .unwrap_or_else(|e| panic!("record dlq: {e}"));
    drop(storage);

    let bin = env!("CARGO_BIN_EXE_n8n-rs");

    // 1. `n8n-rs dlq list --db ... --json`
    let list_out = Command::new(bin)
        .args(["dlq", "list", "--db", &db_path.to_string_lossy(), "--json"])
        .output()
        .unwrap_or_else(|e| panic!("dlq list: {e}"));
    assert!(list_out.status.success());
    let list_txt = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_txt.contains(&dlq_id));
    assert!(!list_txt.contains("cli_p10_secret_999"));
    assert!(!list_txt.contains("plain_pw_should_redact"));

    // 2. `n8n-rs dlq inspect <id> --db ...`
    let insp_out = Command::new(bin)
        .args([
            "dlq",
            "inspect",
            &dlq_id,
            "--db",
            &db_path.to_string_lossy(),
        ])
        .output()
        .unwrap_or_else(|e| panic!("dlq inspect: {e}"));
    assert!(
        insp_out.status.success(),
        "dlq inspect failed: {}",
        String::from_utf8_lossy(&insp_out.stderr)
    );
    let insp_json: Value =
        serde_json::from_slice(&insp_out.stdout).unwrap_or_else(|e| panic!("parse inspect: {e}"));
    assert_eq!(insp_json["status"], json!("pending"));
    assert_eq!(insp_json["failed_node"], json!("Send"));

    // 3. First `n8n-rs dlq replay <id> --json` delivers once
    let r1_out = Command::new(bin)
        .args([
            "dlq",
            "replay",
            &dlq_id,
            "--db",
            &db_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("dlq replay 1: {e}"));
    assert!(
        r1_out.status.success(),
        "dlq replay 1 failed: {}",
        String::from_utf8_lossy(&r1_out.stderr)
    );
    let r1_json: Value =
        serde_json::from_slice(&r1_out.stdout).unwrap_or_else(|e| panic!("parse r1: {e}"));
    assert_eq!(r1_json["status"], json!("replayed"));
    assert_eq!(r1_json["already_replayed"], json!(false));
    assert_eq!(r1_json["replay_count"], json!(1));
    assert_eq!(deliveries.load(Ordering::SeqCst), 1);

    // 4. Second `n8n-rs dlq replay <id> --json` is strictly idempotent (zero double delivery!)
    let r2_out = Command::new(bin)
        .args([
            "dlq",
            "replay",
            &dlq_id,
            "--db",
            &db_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("dlq replay 2: {e}"));
    assert!(
        r2_out.status.success(),
        "dlq replay 2 failed: {}",
        String::from_utf8_lossy(&r2_out.stderr)
    );
    let r2_json: Value =
        serde_json::from_slice(&r2_out.stdout).unwrap_or_else(|e| panic!("parse r2: {e}"));
    assert_eq!(r2_json["status"], json!("already_replayed"));
    assert_eq!(r2_json["already_replayed"], json!(true));
    assert_eq!(r2_json["replay_count"], json!(1));
    assert_eq!(r2_json["execution_id"], r1_json["execution_id"]);
    assert_eq!(deliveries.load(Ordering::SeqCst), 1);

    // 5. `n8n-rs dlq purge --db ... --status replayed --json`
    let purge_out = Command::new(bin)
        .args([
            "dlq",
            "purge",
            "--db",
            &db_path.to_string_lossy(),
            "--status",
            "replayed",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("dlq purge: {e}"));
    assert!(
        purge_out.status.success(),
        "dlq purge failed: {}",
        String::from_utf8_lossy(&purge_out.stderr)
    );
    let purge_json: Value =
        serde_json::from_slice(&purge_out.stdout).unwrap_or_else(|e| panic!("parse purge: {e}"));
    assert_eq!(purge_json["purged"], json!(1));

    let list_after = Command::new(bin)
        .args(["dlq", "list", "--db", &db_path.to_string_lossy(), "--json"])
        .output()
        .unwrap_or_else(|e| panic!("dlq list after: {e}"));
    let list_after_json: Value = serde_json::from_slice(&list_after.stdout)
        .unwrap_or_else(|e| panic!("parse list after: {e}"));
    assert_eq!(list_after_json.as_array().map(Vec::len), Some(0));

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}
