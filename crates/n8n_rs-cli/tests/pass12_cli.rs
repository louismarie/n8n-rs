use serde_json::{json, Value};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_workflow_path(tag: &str) -> std::path::PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "n8n-rs-lint-cli-{tag}-{}-{ts}.json",
        std::process::id()
    ))
}

#[test]
fn cli_lint_emits_sarif_2_1_0_and_exits_nonzero_on_errors() {
    let bin = env!("CARGO_BIN_EXE_n8n-rs");
    let wf_path = temp_workflow_path("bad");
    let sarif_out = temp_workflow_path("out-sarif");

    let synth_tok = format!("{}{}CliTestTok7788", "gh", "p_");
    let wf = json!({
        "name": "CLI Bad Workflow",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "OpenHook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"httpMethod": "POST", "path": "open"}
            },
            {
                "id": "2",
                "name": "BadCall",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "url": "http://169.254.169.254/latest/meta-data/",
                    "headers": {"Authorization": format!("Bearer {synth_tok}")}
                }
            }
        ],
        "connections": {
            "OpenHook": {"main": [[{"node": "BadCall", "type": "main", "index": 0}]]}
        }
    });
    fs::write(&wf_path, serde_json::to_string_pretty(&wf).expect("json")).expect("write wf");

    // 1. SARIF 2.1.0 to stdout -> exits non-zero because of security errors
    let out = Command::new(bin)
        .args(["lint", wf_path.to_str().expect("path"), "--format", "sarif"])
        .output()
        .expect("run lint sarif");
    assert!(!out.status.success(), "expected non-zero exit on errors");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(&synth_tok), "SARIF leaked secret token!");
    let sarif: Value = serde_json::from_str(&stdout).expect("valid sarif json");
    assert_eq!(sarif["version"], json!("2.1.0"));
    assert_eq!(
        sarif["$schema"],
        json!("https://json.schemastore.org/sarif-2.1.0.json")
    );
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], json!("n8n-rs"));
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert!(results.len() >= 4);

    // 2. JSON format with `--fail-on none` and `--output` -> exits 0
    let out_json = Command::new(bin)
        .args([
            "lint",
            wf_path.to_str().expect("path"),
            "--format",
            "json",
            "--fail-on",
            "none",
            "--output",
            sarif_out.to_str().expect("out path"),
        ])
        .output()
        .expect("run lint json");
    assert!(out_json.status.success());
    let file_contents = fs::read_to_string(&sarif_out).expect("read out");
    let rep: Value = serde_json::from_str(&file_contents).expect("valid report json");
    assert_eq!(rep["valid"], json!(false));
    assert!(rep["errorCount"].as_u64().unwrap_or(0) >= 3);

    let _ = fs::remove_file(&wf_path);
    let _ = fs::remove_file(&sarif_out);
}

#[test]
fn cli_lint_passes_clean_workflow_with_allow_host() {
    let bin = env!("CARGO_BIN_EXE_n8n-rs");
    let wf_path = temp_workflow_path("clean");

    let wf = json!({
        "name": "CLI Clean Workflow",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "SecureHook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"httpMethod": "POST", "path": "orders", "authentication": "headerAuth"},
                "credentials": {"httpHeaderAuth": {"id": "c1", "name": "Hook Key"}}
            },
            {
                "id": "2",
                "name": "SafeGql",
                "type": "n8n-nodes-base.graphql",
                "retryOnFail": true,
                "maxTries": 3,
                "credentials": {"httpBearerAuth": {"id": "c2", "name": "API Bearer"}},
                "parameters": {
                    "endpoint": "https://internal.local/graphql",
                    "query": "query { ok }",
                    "options": {"timeout": 8000}
                }
            }
        ],
        "connections": {
            "SecureHook": {"main": [[{"node": "SafeGql", "type": "main", "index": 0}]]}
        }
    });
    fs::write(&wf_path, serde_json::to_string_pretty(&wf).expect("json")).expect("write wf");

    let out = Command::new(bin)
        .args([
            "lint",
            wf_path.to_str().expect("path"),
            "--format",
            "json",
            "--allow-host",
            "internal.local",
            "--fail-on",
            "warning",
        ])
        .output()
        .expect("run lint clean");
    assert!(
        out.status.success(),
        "expected clean exit, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).expect("parse clean report json");
    assert_eq!(rep["valid"], json!(true));
    assert_eq!(rep["errorCount"], json!(0));
    assert_eq!(rep["warningCount"], json!(0));

    let _ = fs::remove_file(&wf_path);
}
