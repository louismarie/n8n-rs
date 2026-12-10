use n8n_rs_core::{execute_workflow_capturing_failure, ExecutionOptions, Storage, Workflow};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn cli_dlq_list_show_and_replay_roundtrip() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("n8n-rs-cli-dlq-{nanos}.db"));
    let storage = Storage::open(&db_path).unwrap_or_else(|e| panic!("open db: {e}"));

    let wf: Workflow = serde_json::from_value(json!({
        "id": "wf-cli-dlq",
        "name": "CLI DLQ Workflow",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Prep", "type": "n8n-nodes-base.set", "parameters": {
                "keepOnlySet": true,
                "assignments": {"assignments": [
                    {"id": "1", "name": "orderId", "value": "={{ $json.body.orderId }}", "type": "string"}
                ]}
            }},
            {"id": "3", "name": "Write", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [
                    {"id": "2", "name": "recovered", "value": true, "type": "boolean"}
                ]}
            }}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Prep", "type": "main", "index": 0}]]},
            "Prep": {"main": [[{"node": "Write", "type": "main", "index": 0}]]}
        }
    }))
    .unwrap_or_else(|e| panic!("parse wf: {e}"));
    storage
        .upsert_workflow(&wf)
        .unwrap_or_else(|e| panic!("upsert wf: {e}"));

    // Simulate a captured failure snapshot recorded into the persistent DLQ
    let failing_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-cli-dlq",
        "name": "CLI DLQ Workflow",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Prep", "type": "n8n-nodes-base.set", "parameters": {
                "keepOnlySet": true,
                "assignments": {"assignments": [
                    {"id": "1", "name": "orderId", "value": "={{ $json.body.orderId }}", "type": "string"}
                ]}
            }},
            {"id": "3", "name": "Write", "type": "n8n-nodes-base.stopAndError", "parameters": {
                "errorMessage": "transient error Bearer cli_secret_tok_888"
            }}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Prep", "type": "main", "index": 0}]]},
            "Prep": {"main": [[{"node": "Write", "type": "main", "index": 0}]]}
        }
    }))
    .unwrap_or_else(|e| panic!("parse failing wf: {e}"));

    let input_items = vec![json!({
        "headers": {"authorization": "Bearer cli_secret_hdr_777"},
        "body": {"orderId": "CLI-ORD-42"}
    })];
    let snap = execute_workflow_capturing_failure(
        &failing_wf,
        input_items.clone(),
        &ExecutionOptions::default(),
    )
    .err()
    .unwrap_or_else(|| panic!("expected failure"));

    let dlq_id = storage
        .record_dead_letter(
            "exec-cli-1",
            "wf-cli-dlq",
            "CLI DLQ Workflow",
            "webhook",
            snap.failed_node.as_deref(),
            &snap.error.to_string(),
            &input_items,
            &snap.partial_outputs,
            &BTreeMap::new(),
        )
        .unwrap_or_else(|e| panic!("record_dead_letter: {e}"));
    drop(storage);

    let bin = env!("CARGO_BIN_EXE_n8n-rs");

    // 1. `n8n-rs dlq list --db ... --json`
    let list_out = Command::new(bin)
        .args(["dlq", "list", "--db", &db_path.to_string_lossy(), "--json"])
        .output()
        .unwrap_or_else(|e| panic!("run dlq list: {e}"));
    assert!(
        list_out.status.success(),
        "dlq list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains(&dlq_id));
    assert!(list_stdout.contains("CLI-ORD-42"));
    assert!(!list_stdout.contains("cli_secret_hdr_777"));
    assert!(!list_stdout.contains("cli_secret_tok_888"));

    // 2. `n8n-rs dlq show <id> --db ...`
    let show_out = Command::new(bin)
        .args(["dlq", "show", &dlq_id, "--db", &db_path.to_string_lossy()])
        .output()
        .unwrap_or_else(|e| panic!("run dlq show: {e}"));
    assert!(show_out.status.success());
    let show_json: Value =
        serde_json::from_slice(&show_out.stdout).unwrap_or_else(|e| panic!("parse show json: {e}"));
    assert_eq!(show_json["status"], json!("pending"));
    assert_eq!(show_json["failed_node"], json!("Write"));

    // 3. `n8n-rs dlq replay <id> --db ... --from-failed-node --json`
    let replay_out = Command::new(bin)
        .args([
            "dlq",
            "replay",
            &dlq_id,
            "--db",
            &db_path.to_string_lossy(),
            "--from-failed-node",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run dlq replay: {e}"));
    assert!(
        replay_out.status.success(),
        "dlq replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_json: Value = serde_json::from_slice(&replay_out.stdout)
        .unwrap_or_else(|e| panic!("parse replay json: {e}"));
    assert_eq!(replay_json["status"], json!("replayed"));
    assert_eq!(replay_json["replay_count"], json!(1));
    assert_eq!(
        replay_json["result"]["node_outputs"]["Write"][0][0],
        json!({"orderId": "CLI-ORD-42", "recovered": true})
    );

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}
