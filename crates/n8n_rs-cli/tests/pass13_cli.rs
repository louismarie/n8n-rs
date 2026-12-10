use n8n_rs_core::{validate_otlp_span_tree, Storage};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "n8n_rs_cli_p13_{prefix}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_n8n-rs")
}

#[test]
fn cli_chaos_http_500_retry_recovery_and_circuit_breaker_and_dlq_and_otlp() {
    let tmp = TempDirGuard::new("chaos_suite");

    // 1. Live loopback HTTP server for retry recovery test
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let srv_handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let body = r#"{"recovered":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let retry_wf = tmp.0.join("retry_wf.json");
    fs::write(
        &retry_wf,
        serde_json::to_string_pretty(&json!({
            "id": "wf-cli-chaos-retry",
            "name": "CLI Chaos Retry",
            "active": true,
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "FetchAPI",
                    "type": "n8n-nodes-base.httpRequest",
                    "retryOnFail": true,
                    "maxTries": 3,
                    "waitBetweenTries": 1,
                    "parameters": { "method": "GET", "url": format!("http://{addr}/ok") }
                }
            ],
            "connections": { "Start": { "main": [[{ "node": "FetchAPI", "type": "main", "index": 0 }]] } }
        }))
        .expect("serialize"),
    )
    .expect("write wf");

    let out_retry = Command::new(bin())
        .args([
            "chaos",
            retry_wf.to_str().expect("path"),
            "--inject",
            "http_500",
            "--node",
            "FetchAPI",
            "--max-injections",
            "2",
            "--expect-retry-recovery",
            "--json",
        ])
        .output()
        .expect("run n8n-rs chaos retry");
    let _ = srv_handle.join();
    assert!(
        out_retry.status.success(),
        "retry chaos CLI failed: stderr={}",
        String::from_utf8_lossy(&out_retry.stderr)
    );
    let rep_retry: Value = serde_json::from_slice(&out_retry.stdout).expect("parse retry JSON");
    assert_eq!(rep_retry["total_injections"], json!(2));
    assert_eq!(rep_retry["recovered_via_retry_runs"], json!(1));
    assert_eq!(rep_retry["verdict"]["passed"], json!(true));

    // 2. Circuit breaker open across 4 runs under http_429
    let cb_wf = tmp.0.join("cb_wf.json");
    fs::write(
        &cb_wf,
        serde_json::to_string_pretty(&json!({
            "id": "wf-cli-chaos-cb",
            "name": "CLI Chaos CB",
            "active": true,
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "BillingAPI",
                    "type": "n8n-nodes-base.httpRequest",
                    "parameters": {
                        "method": "GET",
                        "url": "http://127.0.0.1:1/charge",
                        "circuitBreaker": { "failureThreshold": 2, "resetTimeoutMs": 60000 }
                    }
                }
            ],
            "connections": { "Start": { "main": [[{ "node": "BillingAPI", "type": "main", "index": 0 }]] } }
        }))
        .expect("serialize"),
    )
    .expect("write cb wf");

    let out_cb = Command::new(bin())
        .args([
            "chaos",
            cb_wf.to_str().expect("path"),
            "--inject",
            "http_429",
            "--node",
            "BillingAPI",
            "--runs",
            "4",
            "--expect-circuit-open",
            "--json",
        ])
        .output()
        .expect("run n8n-rs chaos cb");
    assert!(
        out_cb.status.success(),
        "cb chaos CLI failed: stderr={}",
        String::from_utf8_lossy(&out_cb.stderr)
    );
    let rep_cb: Value = serde_json::from_slice(&out_cb.stdout).expect("parse cb JSON");
    assert_eq!(rep_cb["circuit_short_circuited_runs"], json!(2));
    assert_eq!(rep_cb["verdict"]["passed"], json!(true));

    // 3. Timeout -> error-workflow routing
    let err_wf_file = tmp.0.join("err_wf.json");
    fs::write(
        &err_wf_file,
        serde_json::to_string_pretty(&json!({
            "id": "err-cli-13",
            "name": "CLI Error Workflow",
            "active": true,
            "nodes": [
                { "id": "e1", "name": "ErrTrig", "type": "n8n-nodes-base.errorTrigger", "parameters": {} },
                {
                    "id": "e2",
                    "name": "Mark",
                    "type": "n8n-nodes-base.set",
                    "parameters": { "assignments": { "assignments": [{ "name": "ok", "value": true, "type": "boolean" }] } }
                }
            ],
            "connections": { "ErrTrig": { "main": [[{ "node": "Mark", "type": "main", "index": 0 }]] } }
        }))
        .expect("serialize"),
    )
    .expect("write err wf");
    let timeout_wf = tmp.0.join("timeout_wf.json");
    fs::write(
        &timeout_wf,
        serde_json::to_string_pretty(&json!({
            "id": "wf-cli-chaos-timeout",
            "name": "CLI Chaos Timeout",
            "active": true,
            "settings": { "errorWorkflow": "err-cli-13" },
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "SlowAPI",
                    "type": "n8n-nodes-base.httpRequest",
                    "parameters": { "method": "GET", "url": "http://127.0.0.1:1/slow" }
                }
            ],
            "connections": { "Start": { "main": [[{ "node": "SlowAPI", "type": "main", "index": 0 }]] } }
        }))
        .expect("serialize"),
    )
    .expect("write timeout wf");

    let out_errwf = Command::new(bin())
        .args([
            "chaos",
            timeout_wf.to_str().expect("path"),
            "--inject",
            "timeout",
            "--node",
            "SlowAPI",
            "--error-workflow",
            err_wf_file.to_str().expect("path"),
            "--expect-error-workflow",
            "--json",
        ])
        .output()
        .expect("run n8n-rs chaos errwf");
    assert!(out_errwf.status.success());
    let rep_errwf: Value = serde_json::from_slice(&out_errwf.stdout).expect("parse errwf JSON");
    assert_eq!(rep_errwf["error_workflow_handled_runs"], json!(1));

    // 4. corrupt_json -> persistent SQLite DLQ DB + OTLP/JSON trace file export
    let dlq_db = tmp.0.join("chaos_dlq.db");
    let trace_out = tmp.0.join("chaos_trace.json");
    let dlq_wf = tmp.0.join("dlq_wf.json");
    fs::write(
        &dlq_wf,
        serde_json::to_string_pretty(&json!({
            "id": "wf-cli-chaos-dlq",
            "name": "CLI Chaos DLQ",
            "active": true,
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "ParseAPI",
                    "type": "n8n-nodes-base.httpRequest",
                    "parameters": { "method": "GET", "url": "http://127.0.0.1:1/corrupt" }
                }
            ],
            "connections": { "Start": { "main": [[{ "node": "ParseAPI", "type": "main", "index": 0 }]] } }
        }))
        .expect("serialize"),
    )
    .expect("write dlq wf");

    let out_dlq = Command::new(bin())
        .args([
            "chaos",
            dlq_wf.to_str().expect("path"),
            "--inject",
            "corrupt_json",
            "--node",
            "ParseAPI",
            "--dlq-db",
            dlq_db.to_str().expect("path"),
            "--expect-dlq",
            "--trace-out",
            trace_out.to_str().expect("path"),
            "--json",
        ])
        .output()
        .expect("run n8n-rs chaos dlq");
    assert!(out_dlq.status.success());

    let st = Storage::open(&dlq_db).expect("open dlq db");
    let dlqs = st.list_dead_letters(None, None, 10).expect("list dlq");
    assert_eq!(dlqs.len(), 1);
    assert!(dlqs[0].error_message.contains("corrupt_json"));

    let otlp_raw = fs::read_to_string(&trace_out).expect("read otlp");
    let otlp_json: Value = serde_json::from_str(&otlp_raw).expect("parse otlp");
    let val = validate_otlp_span_tree(&otlp_json, None);
    assert!(val.valid, "invalid chaos OTLP trace: {:?}", val.errors);

    // 5. Negative check: unmet expectation must exit non-zero
    let out_fail = Command::new(bin())
        .args([
            "chaos",
            dlq_wf.to_str().expect("path"),
            "--inject",
            "http_500",
            "--node",
            "ParseAPI",
            "--expect-retry-recovery",
        ])
        .output()
        .expect("run negative chaos check");
    assert!(!out_fail.status.success());
}

#[test]
fn cli_execute_propagates_w3c_traceparent_and_writes_otlp_json() {
    let tmp = TempDirGuard::new("exec_otlp");
    let wf_file = tmp.0.join("exec_wf.json");
    let otlp_file = tmp.0.join("exec_otlp.json");
    fs::write(
        &wf_file,
        serde_json::to_string_pretty(&json!({
            "id": "wf-cli-otlp",
            "name": "CLI OTLP Exec",
            "active": true,
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "Tag",
                    "type": "n8n-nodes-base.set",
                    "parameters": { "assignments": { "assignments": [{ "name": "traced", "value": true, "type": "boolean" }] } }
                }
            ],
            "connections": { "Start": { "main": [[{ "node": "Tag", "type": "main", "index": 0 }]] } }
        }))
        .expect("serialize"),
    )
    .expect("write wf");

    let out = Command::new(bin())
        .args([
            "execute",
            "--file",
            wf_file.to_str().expect("path"),
            "--traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "--otlp-out",
            otlp_file.to_str().expect("path"),
            "--json",
        ])
        .output()
        .expect("run n8n-rs execute with otlp");
    assert!(
        out.status.success(),
        "execute with otlp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exec_json: Value = serde_json::from_slice(&out.stdout).expect("parse stdout");
    assert_eq!(
        exec_json["trace_id"],
        json!("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    let otlp_json: Value =
        serde_json::from_str(&fs::read_to_string(&otlp_file).expect("read otlp"))
            .expect("parse otlp");
    let val = validate_otlp_span_tree(&otlp_json, Some("00f067aa0ba902b7"));
    assert!(val.valid, "invalid CLI OTLP tree: {:?}", val.errors);
    assert_eq!(val.total_spans, 3);
}
