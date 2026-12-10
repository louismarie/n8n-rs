use n8n_rs_core::{execute_workflow_with_options, ExecutionOptions, Storage, Workflow};
use serde_json::{json, Value};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn cli_debug_profile_and_executions_search_roundtrip() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("n8n-rs-pass9-cli-{nanos}"));
    fs::create_dir_all(&tmp_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let wf_path = tmp_dir.join("order_pipeline.json");
    let input_path = tmp_dir.join("input.json");
    let db_path = tmp_dir.join("execs.db");

    let wf_json = json!({
        "id": "wf-cli-debug-prof",
        "name": "CLI Debug Profile Pipeline",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Score",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            {"id": "a1", "name": "total", "value": "={{ $json.amount * 2 }}", "type": "number"},
                            {"id": "a2", "name": "customer", "value": "={{ $json.customer }}", "type": "string"}
                        ]
                    }
                }
            },
            {
                "id": "3",
                "name": "Gate",
                "type": "n8n-nodes-base.if",
                "parameters": {
                    "conditions": {
                        "combinator": "and",
                        "conditions": [
                            {"leftValue": "={{ $json.total }}", "rightValue": 100, "operator": {"type": "number", "operation": "gte"}}
                        ]
                    }
                }
            },
            {"id": "4", "name": "DownstreamSink", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Score", "type": "main", "index": 0}]]},
            "Score": {"main": [[{"node": "Gate", "type": "main", "index": 0}]]},
            "Gate": {"main": [[{"node": "DownstreamSink", "type": "main", "index": 0}], []]}
        }
    });
    fs::write(
        &wf_path,
        serde_json::to_string_pretty(&wf_json).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write wf: {e}"));
    fs::write(
        &input_path,
        serde_json::to_string(&json!([
            {"customer": "AcmeCorp", "amount": 75, "authorization": "Bearer cli_secret_token_999"}
        ]))
        .unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write input: {e}"));

    let bin = env!("CARGO_BIN_EXE_n8n-rs");

    // 1. `n8n-rs debug <workflow.json> --break Gate --dump-state --json`
    let dbg_out = Command::new(bin)
        .args([
            "debug",
            &wf_path.to_string_lossy(),
            "--input",
            &input_path.to_string_lossy(),
            "--break",
            "Gate",
            "--dump-state",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run debug: {e}"));
    assert!(
        dbg_out.status.success(),
        "debug failed: {}",
        String::from_utf8_lossy(&dbg_out.stderr)
    );
    let dbg_str = String::from_utf8_lossy(&dbg_out.stdout);
    assert!(
        !dbg_str.contains("cli_secret_token_999"),
        "secret leaked in CLI debug output!"
    );
    let dbg_val: Value = serde_json::from_str(&dbg_str).unwrap_or(Value::Null);
    assert_eq!(dbg_val["stopped_at_breakpoint"], json!("Gate"));
    assert_eq!(dbg_val["completed"], json!(false));
    assert!(dbg_val["node_outputs"].get("DownstreamSink").is_none());

    // 2. `n8n-rs profile <workflow.json> --runs 8 --json`
    let prof_out = Command::new(bin)
        .args([
            "profile",
            &wf_path.to_string_lossy(),
            "--input",
            &input_path.to_string_lossy(),
            "--runs",
            "8",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run profile: {e}"));
    assert!(
        prof_out.status.success(),
        "profile failed: {}",
        String::from_utf8_lossy(&prof_out.stderr)
    );
    let prof_val: Value = serde_json::from_slice(&prof_out.stdout).unwrap_or(Value::Null);
    assert_eq!(prof_val["runs"], json!(8));
    assert_eq!(prof_val["nodes"].as_array().map(Vec::len), Some(4));
    assert_eq!(prof_val["flamegraph"].as_array().map(Vec::len), Some(4));

    // 3. Seed SQLite executions and run `n8n-rs executions search "<query>"`
    let wf: Workflow = serde_json::from_value(wf_json).unwrap_or_else(|e| panic!("{e}"));
    let exec_res = execute_workflow_with_options(
        &wf,
        vec![
            json!({"customer": "HyperionLabs", "amount": 90, "api_key": "sk_test_cli_never_index"}),
        ],
        &ExecutionOptions::default(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let storage = Storage::open(&db_path).unwrap_or_else(|e| panic!("{e}"));
    storage
        .record_execution(
            "wf-cli-debug-prof",
            "CLI Debug Profile Pipeline",
            "manual",
            "2026-12-10T02:00:00Z",
            "2026-12-10T02:00:01Z",
            500,
            Ok(&exec_res),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    drop(storage);

    let search_out = Command::new(bin)
        .args([
            "executions",
            "search",
            "HyperionLabs",
            "--db",
            &db_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run executions search: {e}"));
    assert!(
        search_out.status.success(),
        "executions search failed: {}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let hits: Value = serde_json::from_slice(&search_out.stdout).unwrap_or(Value::Null);
    assert_eq!(hits.as_array().map(Vec::len), Some(1));
    assert_eq!(hits[0]["workflow_id"], json!("wf-cli-debug-prof"));

    // Secret must not be searchable
    let secret_search = Command::new(bin)
        .args([
            "executions",
            "search",
            "sk_test_cli_never_index",
            "--db",
            &db_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run secret search: {e}"));
    assert!(secret_search.status.success());
    let secret_hits: Value = serde_json::from_slice(&secret_search.stdout).unwrap_or(Value::Null);
    assert_eq!(secret_hits.as_array().map(Vec::len), Some(0));

    let _ = fs::remove_dir_all(&tmp_dir);
}
