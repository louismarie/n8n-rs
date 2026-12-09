use n8n_rs_core::{execute_http_request, HttpRequestSpec, Storage};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn cli_serve_boots_ephemeral_server_handles_get_post_and_persists_sqlite() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir =
        std::env::temp_dir().join(format!("n8n_rs_cli_test_{}_{}", std::process::id(), nanos));
    let wf_dir = tmp_dir.join("workflows");
    let db_path = tmp_dir.join("history.sqlite");
    fs::create_dir_all(&wf_dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));

    // Write GET webhook workflow
    let wf_get = json!({
        "id": "wf-cli-ping",
        "name": "CLI Ping",
        "active": true,
        "nodes": [
            {"id": "1", "name": "PingHook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "GET", "path": "ping"}},
            {"id": "2", "name": "Pong", "type": "n8n-nodes-base.set", "parameters": {"keepOnlySet": true, "values": {"pong": true, "who": "={{ $json.query.who }}"}}},
            {"id": "3", "name": "Respond", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "firstIncomingItem", "options": {"responseCode": 200, "responseHeaders": {"entries": [{"name": "X-From-Workflow", "value": "wf-cli-ping"}]}}}}
        ],
        "connections": {
            "PingHook": {"main": [[{"node": "Pong", "type": "main", "index": 0}]]},
            "Pong": {"main": [[{"node": "Respond", "type": "main", "index": 0}]]}
        }
    });
    fs::write(
        wf_dir.join("01_ping.json"),
        serde_json::to_string_pretty(&wf_get).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write wf1 failed: {e}"));

    // Write POST JSON webhook workflow
    let wf_post = json!({
        "id": "wf-cli-invoice",
        "name": "CLI Invoice",
        "active": true,
        "nodes": [
            {"id": "1", "name": "InvHook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "invoices"}},
            {"id": "2", "name": "TotalJS", "type": "n8n-nodes-base.code", "parameters": {"mode": "runOnceForEachItem", "jsCode": "const b = $input.item.json.body;\nreturn { json: { invoiceId: b.id, total: b.amount + b.tax, status: 'recorded' } };"}},
            {"id": "3", "name": "Respond", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "firstIncomingItem", "options": {"responseCode": 201}}}
        ],
        "connections": {
            "InvHook": {"main": [[{"node": "TotalJS", "type": "main", "index": 0}]]},
            "TotalJS": {"main": [[{"node": "Respond", "type": "main", "index": 0}]]}
        }
    });
    fs::write(
        wf_dir.join("02_invoice.json"),
        serde_json::to_string_pretty(&wf_post).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write wf2 failed: {e}"));

    let bin = env!("CARGO_BIN_EXE_n8n-rs");

    // Test CLI encrypted credential set/list before launching serve
    let set_status = Command::new(bin)
        .args([
            "credentials",
            "set",
            "--db",
            &db_path.to_string_lossy(),
            "--id",
            "cred-cli-1",
            "--name",
            "CLI Token",
            "--type",
            "httpBearerAuth",
            "--data",
            r#"{"token":"secret-cli-token"}"#,
            "--encryption-key",
            "cli-test-master-key",
        ])
        .status()
        .unwrap_or_else(|e| panic!("credentials set failed: {e}"));
    assert!(set_status.success());

    let list_out = Command::new(bin)
        .args(["credentials", "list", "--db", &db_path.to_string_lossy()])
        .output()
        .unwrap_or_else(|e| panic!("credentials list failed: {e}"));
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_str.contains("CLI Token"));
    assert!(!list_str.contains("secret-cli-token"));

    // Test CLI `credentials rotate-key` cleanly re-encrypts DB to a new key
    let rot_out = Command::new(bin)
        .args([
            "credentials",
            "rotate-key",
            "--db",
            &db_path.to_string_lossy(),
            "--old-key",
            "cli-test-master-key",
            "--new-key",
            "cli-test-rotated-key-v2",
        ])
        .output()
        .unwrap_or_else(|e| panic!("credentials rotate-key failed: {e}"));
    assert!(
        rot_out.status.success(),
        "rotate-key failed: {}",
        String::from_utf8_lossy(&rot_out.stderr)
    );
    let rot_stdout = String::from_utf8_lossy(&rot_out.stdout);
    assert!(rot_stdout.contains("Rotated encryption key for 1 credential(s)"));
    assert!(!rot_stdout.contains("secret-cli-token"));

    // Boot `n8n-rs serve` on ephemeral port 0 using the rotated key
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--workflows",
            &wf_dir.to_string_lossy(),
            "--db",
            &db_path.to_string_lossy(),
            "--port",
            "0",
            "--encryption-key",
            "cli-test-rotated-key-v2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("failed spawning n8n-rs serve: {e}"));

    let stdout = child
        .stdout
        .take()
        .unwrap_or_else(|| panic!("child stdout not piped"));
    let _guard = ChildGuard(child);

    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut base_url = String::new();
    for _ in 0..10 {
        line.clear();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 {
            break;
        }
        if let Some(url) = line.trim().strip_prefix("Listening on ") {
            base_url = url.to_string();
            break;
        }
    }
    assert!(
        base_url.starts_with("http://127.0.0.1:"),
        "expected Listening on URL, got '{base_url}'"
    );

    // 1. Hit GET /healthz
    let health = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base_url}/healthz"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("healthz failed: {e}"));
    assert_eq!(health.status, 200);
    assert_eq!(health.body_json["status"], json!("ok"));

    // 1b. Hit GET /readyz
    let ready = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base_url}/readyz"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("readyz failed: {e}"));
    assert_eq!(ready.status, 200);
    assert_eq!(ready.body_json["status"], json!("ready"));
    assert_eq!(ready.body_json["storage"], json!("ok"));

    // 2. Hit GET /webhook/ping?who=n8n-rs
    let mut query = BTreeMap::new();
    query.insert("who".into(), "n8n-rs".into());
    let get_res = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base_url}/webhook/ping"),
        headers: BTreeMap::new(),
        query,
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("GET webhook failed: {e}"));
    assert_eq!(get_res.status, 200);
    assert_eq!(
        get_res.headers.get("x-from-workflow").map(String::as_str),
        Some("wf-cli-ping")
    );
    assert_eq!(get_res.body_json, json!({"pong": true, "who": "n8n-rs"}));

    // 3. Hit POST /webhook/invoices with JSON payload
    let mut hdrs = BTreeMap::new();
    hdrs.insert("Content-Type".into(), "application/json".into());
    let post_res = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base_url}/webhook/invoices"),
        headers: hdrs,
        query: BTreeMap::new(),
        body: Some(r#"{"id":"INV-9","amount":80,"tax":16}"#.into()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("POST webhook failed: {e}"));
    assert_eq!(post_res.status, 201);
    assert_eq!(
        post_res.body_json,
        json!({"invoiceId": "INV-9", "total": 96, "status": "recorded"})
    );

    // 4. Verify REST API /api/v1/executions
    let api_execs = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base_url}/api/v1/executions"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("GET /api/v1/executions failed: {e}"));
    assert_eq!(api_execs.status, 200);
    assert_eq!(
        api_execs.body_json["data"].as_array().map(Vec::len),
        Some(2)
    );

    // 4b. Verify Prometheus /metrics exposition format & zero secret leaks
    let metrics_resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base_url}/metrics"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("GET /metrics failed: {e}"));
    assert_eq!(metrics_resp.status, 200);
    assert!(
        metrics_resp
            .body_text
            .contains("n8n_rs_workflow_executions_total{status=\"success\"} 2"),
        "expected 2 successful executions in /metrics:\n{}",
        metrics_resp.body_text
    );
    assert!(metrics_resp.body_text.contains("n8n_rs_active_queue_depth"));
    assert!(metrics_resp
        .body_text
        .contains("n8n_rs_node_duration_seconds_count"));
    assert!(!metrics_resp.body_text.contains("secret-cli-token"));
    assert!(!metrics_resp.body_text.contains("cli-test-rotated-key-v2"));

    // 5. Open SQLite DB file directly on disk and verify persisted execution history
    let storage = Storage::open(&db_path).unwrap_or_else(|e| panic!("open sqlite failed: {e}"));
    let rows = storage
        .list_executions(None, 20)
        .unwrap_or_else(|e| panic!("list_executions failed: {e}"));
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "success"));
    assert!(rows.iter().any(|r| r.workflow_id == "wf-cli-ping"));
    assert!(rows.iter().any(|r| r.workflow_id == "wf-cli-invoice"));

    drop(_guard);
    let _ = fs::remove_dir_all(&tmp_dir);
}
