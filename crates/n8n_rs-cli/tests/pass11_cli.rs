use n8n_rs_core::{CredentialCipher, Storage, Workflow};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "n8n_rs_pass11_cli_{label}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_n8n-rs")
}

#[test]
fn cli_webhooks_list_inspect_replay_dry_run_and_apply() {
    let dir = temp_dir("webhooks_replay");
    let db_path = dir.join("state.db");
    let storage = Storage::open(&db_path).expect("open db");

    let wf_v1: Workflow = serde_json::from_value(json!({
        "id": "wf-cli-wh",
        "name": "CLI Webhook Workflow",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "cli-hook"}},
            {"id": "2", "name": "Calc", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [
                    {"id": "a1", "name": "version", "value": "v2-updated", "type": "string"},
                    {"id": "a2", "name": "doubled", "value": "={{ $json.body.qty * 2 }}", "type": "number"}
                ]}
            }}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Calc", "type": "main", "index": 0}]]}
        }
    }))
    .expect("wf");
    storage.upsert_workflow(&wf_v1).expect("upsert wf");

    let mut hdrs = BTreeMap::new();
    hdrs.insert("content-type".to_string(), "application/json".to_string());
    hdrs.insert(
        "authorization".to_string(),
        "Bearer cli_super_secret_token_9911".to_string(),
    );
    let cap_id = storage
        .record_captured_webhook(
            "wf-cli-wh",
            "CLI Webhook Workflow",
            "Hook",
            "POST",
            "/webhook/cli-hook",
            "cli-hook",
            &hdrs,
            &BTreeMap::from([("region".to_string(), "eu".to_string())]),
            r#"{"qty":21}"#,
            &json!({"qty": 21}),
            "application/json",
            "headerAuth",
            true,
            Some("exec-orig-1"),
            200,
            &BTreeMap::new(),
            None,
        )
        .expect("record capture");
    drop(storage);

    // 1. `n8n-rs webhooks list --json`
    let list_out = Command::new(bin_path())
        .args([
            "webhooks",
            "list",
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run webhooks list");
    assert!(
        list_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(!list_stdout.contains("cli_super_secret_token_9911"));
    let list_json: Value = serde_json::from_str(&list_stdout).expect("parse list json");
    assert_eq!(list_json.as_array().map(Vec::len), Some(1));

    // 2. `n8n-rs webhooks inspect <id> --json`
    let insp_out = Command::new(bin_path())
        .args([
            "webhooks",
            "inspect",
            &cap_id,
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run webhooks inspect");
    assert!(insp_out.status.success());
    let insp_json: Value = serde_json::from_slice(&insp_out.stdout).expect("parse inspect");
    assert_eq!(insp_json["headers"]["authorization"], json!("[REDACTED]"));

    // 3. `n8n-rs webhooks replay --id <id> --dry-run --json`
    let dry_out = Command::new(bin_path())
        .args([
            "webhooks",
            "replay",
            "--id",
            &cap_id,
            "--db",
            db_path.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run webhooks replay dry-run");
    assert!(
        dry_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).expect("parse dry json");
    assert_eq!(dry_json["dry_run"], json!(true));
    assert_eq!(dry_json["status"], json!("dry_run_ok"));
    assert_eq!(dry_json["replay_count"], json!(0));
    assert_eq!(dry_json["node_outputs"]["Calc"][0][0]["doubled"], json!(42));

    // 4. `n8n-rs webhooks replay --id <id> --apply --json`
    let apply_out = Command::new(bin_path())
        .args([
            "webhooks",
            "replay",
            "--id",
            &cap_id,
            "--db",
            db_path.to_str().unwrap(),
            "--apply",
            "--json",
        ])
        .output()
        .expect("run webhooks replay apply");
    assert!(
        apply_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_json: Value = serde_json::from_slice(&apply_out.stdout).expect("parse apply json");
    assert_eq!(apply_json["dry_run"], json!(false));
    assert_eq!(apply_json["status"], json!("replayed"));
    assert_eq!(apply_json["replay_count"], json!(1));
    assert!(apply_json["execution_id"].as_str().is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_secrets_rotate_atomic_and_rollback_on_wrong_key() {
    let dir = temp_dir("secrets_rotate");
    let db_path = dir.join("creds.db");
    let old_key = "cli-old-master-key-v1";
    let new_key = "cli-new-master-key-v2";
    let wrong_key = "cli-wrong-master-key-xx";

    let storage = Storage::open(&db_path).expect("open db");
    let old_cipher = CredentialCipher::from_passphrase(old_key).expect("old cipher");
    storage
        .save_credential(
            &old_cipher,
            "cred-cli-1",
            "CLI Secret",
            "httpBearerAuth",
            &json!({"token": "tok_cli_secret_value_8822"}),
        )
        .expect("save cred");
    drop(storage);

    // 1. Wrong old key -> non-zero exit & zero key material printed & DB intact
    let bad = Command::new(bin_path())
        .args([
            "secrets",
            "rotate",
            "--db",
            db_path.to_str().unwrap(),
            "--old-key-env",
            "TEST_OLD_KEY_BAD",
            "--new-key-env",
            "TEST_NEW_KEY_BAD",
            "--json",
        ])
        .env("TEST_OLD_KEY_BAD", wrong_key)
        .env("TEST_NEW_KEY_BAD", new_key)
        .output()
        .expect("run bad rotate");
    assert!(!bad.status.success());
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(!bad_err.contains(wrong_key));
    assert!(!bad_err.contains(new_key));

    // Verify DB still decrypts cleanly with old_key after rollback
    let verify_storage = Storage::open(&db_path).expect("reopen");
    assert_eq!(
        verify_storage
            .load_credential(&old_cipher, "cred-cli-1")
            .expect("load")
            .expect("some")
            .data["token"],
        json!("tok_cli_secret_value_8822")
    );
    drop(verify_storage);

    // 2. Valid rotation -> exit 0, secret-free JSON report, decryptable with new_key only
    let ok = Command::new(bin_path())
        .args([
            "secrets",
            "rotate",
            "--db",
            db_path.to_str().unwrap(),
            "--old-key-env",
            "TEST_OLD_KEY_OK",
            "--new-key-env",
            "TEST_NEW_KEY_OK",
            "--json",
        ])
        .env("TEST_OLD_KEY_OK", old_key)
        .env("TEST_NEW_KEY_OK", new_key)
        .output()
        .expect("run ok rotate");
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(!ok_stdout.contains(old_key));
    assert!(!ok_stdout.contains(new_key));
    assert!(!ok_stdout.contains("tok_cli_secret_value_8822"));
    let rep: Value = serde_json::from_str(&ok_stdout).expect("parse report");
    assert_eq!(rep["rotated_count"], json!(1));
    assert_eq!(rep["verified"], json!(true));

    let verify_storage2 = Storage::open(&db_path).expect("reopen 2");
    let new_cipher = CredentialCipher::from_passphrase(new_key).expect("new cipher");
    assert!(verify_storage2
        .load_credential(&old_cipher, "cred-cli-1")
        .is_err());
    assert_eq!(
        verify_storage2
            .load_credential(&new_cipher, "cred-cli-1")
            .expect("load new")
            .expect("some")
            .data["token"],
        json!("tok_cli_secret_value_8822")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_schedule_next_dst_and_misfire_json() {
    let out = Command::new(bin_path())
        .args([
            "schedule",
            "next",
            "30 1 * * *",
            "--tz",
            "America/New_York",
            "--from",
            "2026-11-01T05:00:00Z",
            "--count",
            "2",
            "--misfire-policy",
            "catch-up",
            "--last-run",
            "2026-10-29T00:00:00Z",
            "--max-catch-up",
            "2",
            "--json",
        ])
        .output()
        .expect("run schedule next");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse schedule json");
    assert_eq!(parsed["timezone"], json!("America/New_York"));
    assert_eq!(
        parsed["occurrences"][0]["utc_rfc3339"],
        json!("2026-11-01T05:30:00Z")
    );
    assert_eq!(
        parsed["occurrences"][1]["utc_rfc3339"],
        json!("2026-11-02T06:30:00Z")
    );
    assert_eq!(parsed["misfire"]["policy"], json!("catch-up"));
    assert_eq!(parsed["misfire"]["missed_total"], json!(3));
    assert_eq!(
        parsed["misfire"]["to_fire"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(parsed["misfire"]["skipped_count"], json!(1));
}
