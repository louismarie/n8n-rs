use serde_json::{json, Value};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn cli_workflow_save_history_diff_rollback_and_audit_roundtrip() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("n8n-rs-wf-cli-{nanos}"));
    fs::create_dir_all(&tmp_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let db_path = tmp_dir.join("gov.db");
    let wf1_path = tmp_dir.join("wf_v1.json");
    let wf2_path = tmp_dir.join("wf_v2.json");

    let wf_v1 = json!({
        "id": "wf-cli-orders",
        "name": "CLI Orders",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "httpMethod": "POST", "path": "orders/v1", "authentication": "hmacAuth" }
            },
            {
                "id": "2",
                "name": "Process",
                "type": "n8n-nodes-base.set",
                "credentials": { "httpBearerAuth": { "id": "cred-live", "name": "Prod Key" } },
                "parameters": { "assignments": { "assignments": [{ "id": "a1", "name": "ver", "value": "v1", "type": "string" }] } }
            }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Process", "type": "main", "index": 0 }]] }
        }
    });
    let wf_v2 = json!({
        "id": "wf-cli-orders",
        "name": "CLI Orders",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "httpMethod": "POST", "path": "orders/v2", "authentication": "none" }
            },
            {
                "id": "2",
                "name": "Process",
                "type": "n8n-nodes-base.set",
                "credentials": { "httpBearerAuth": { "id": "cred-staging", "name": "Staging Key" } },
                "parameters": { "assignments": { "assignments": [{ "id": "a1", "name": "ver", "value": "v2", "type": "string" }] } }
            },
            {
                "id": "3",
                "name": "AuditNode",
                "type": "n8n-nodes-base.noOp",
                "parameters": {}
            }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Process", "type": "main", "index": 0 }]] },
            "Process": { "main": [[{ "node": "AuditNode", "type": "main", "index": 0 }]] }
        }
    });

    fs::write(
        &wf1_path,
        serde_json::to_string_pretty(&wf_v1).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write wf1: {e}"));
    fs::write(
        &wf2_path,
        serde_json::to_string_pretty(&wf_v2).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write wf2: {e}"));

    let bin = env!("CARGO_BIN_EXE_n8n-rs");
    let db_str = db_path.to_string_lossy().to_string();

    // 1. Save v1 & v2 under tenant `acme`
    let s1 = Command::new(bin)
        .args([
            "workflow",
            "save",
            "--db",
            &db_str,
            "--tenant",
            "acme",
            "--file",
            &wf1_path.to_string_lossy(),
            "--author",
            "alice",
            "--message",
            "release v1",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("save v1: {e}"));
    assert!(
        s1.status.success(),
        "save v1 failed: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    let s1_json: Value = serde_json::from_slice(&s1.stdout).unwrap_or(Value::Null);
    assert_eq!(s1_json["version"], json!(1));
    let v1_sha = s1_json["sha256"].as_str().unwrap_or("").to_string();

    let s2 = Command::new(bin)
        .args([
            "workflow",
            "save",
            "--db",
            &db_str,
            "--tenant",
            "acme",
            "--file",
            &wf2_path.to_string_lossy(),
            "--author",
            "bob",
            "--message",
            "release v2 breaking",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("save v2: {e}"));
    assert!(
        s2.status.success(),
        "save v2 failed: {}",
        String::from_utf8_lossy(&s2.stderr)
    );
    let s2_json: Value = serde_json::from_slice(&s2.stdout).unwrap_or(Value::Null);
    assert_eq!(s2_json["version"], json!(2));

    // 2. Semantic diff v1 -> v2 flags breaking webhook path/auth + credential changes
    let diff_out = Command::new(bin)
        .args([
            "workflow",
            "diff",
            "wf-cli-orders",
            "--db",
            &db_str,
            "--tenant",
            "acme",
            "--from",
            "1",
            "--to",
            "2",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("diff: {e}"));
    assert!(
        diff_out.status.success(),
        "diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_json: Value = serde_json::from_slice(&diff_out.stdout).unwrap_or(Value::Null);
    assert_eq!(diff_json["has_breaking_changes"], json!(true));
    assert_eq!(diff_json["nodes_added"][0]["name"], json!("AuditNode"));
    let breaking_str = serde_json::to_string(&diff_json["breaking_changes"]).unwrap_or_default();
    assert!(breaking_str.contains("webhook_path_changed"));
    assert!(breaking_str.contains("webhook_auth_changed"));
    assert!(breaking_str.contains("credential_changed"));

    // 3. Rollback to v1 creates immutable v3 matching v1 sha256
    let rb_out = Command::new(bin)
        .args([
            "workflow",
            "rollback",
            "wf-cli-orders",
            "--db",
            &db_str,
            "--tenant",
            "acme",
            "--to",
            "1",
            "--author",
            "oncall",
            "--reason",
            "breaking path rollback",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("rollback: {e}"));
    assert!(
        rb_out.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    let rb_json: Value = serde_json::from_slice(&rb_out.stdout).unwrap_or(Value::Null);
    assert_eq!(rb_json["new_version"], json!(3));
    assert_eq!(rb_json["target_version"], json!(1));
    assert_eq!(rb_json["sha256"], json!(v1_sha));

    // 4. History & Audit verify all 3 immutable revisions + rollback record
    let hist_out = Command::new(bin)
        .args([
            "workflow",
            "history",
            "wf-cli-orders",
            "--db",
            &db_str,
            "--tenant",
            "acme",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("history: {e}"));
    assert!(hist_out.status.success());
    let hist_json: Value = serde_json::from_slice(&hist_out.stdout).unwrap_or(Value::Null);
    assert_eq!(hist_json.as_array().map(Vec::len), Some(3));
    assert_eq!(hist_json[0]["is_rollback"], json!(true));

    let audit_out = Command::new(bin)
        .args([
            "workflow",
            "audit",
            "wf-cli-orders",
            "--db",
            &db_str,
            "--tenant",
            "acme",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("audit: {e}"));
    assert!(audit_out.status.success());
    let audit_json: Value = serde_json::from_slice(&audit_out.stdout).unwrap_or(Value::Null);
    assert_eq!(audit_json.as_array().map(Vec::len), Some(3));
    assert_eq!(audit_json[0]["action"], json!("rollback"));
    assert_eq!(audit_json[0]["actor"], json!("oncall"));

    let _ = fs::remove_dir_all(&tmp_dir);
}
