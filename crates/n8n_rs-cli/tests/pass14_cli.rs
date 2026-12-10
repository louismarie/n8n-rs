use n8n_rs_core::{ApiKeySpec, ServerConfig, Storage, TenantRole, WebhookServer, Workflow};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "n8n_rs_cli_p14_{prefix}_{}_{nanos}",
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

fn sample_webhook_wf(id: &str, version_label: &str) -> Workflow {
    serde_json::from_value(json!({
        "id": id,
        "name": format!("CLI Canary {version_label}"),
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "path": "cli-canary", "httpMethod": "POST" }
            },
            {
                "id": "2",
                "name": "Respond",
                "type": "n8n-nodes-base.respondToWebhook",
                "parameters": {
                    "respondWith": "json",
                    "responseCode": 200,
                    "responseBody": format!("={{{{ {{ \"ver\": \"{version_label}\" }} }}}}")
                }
            }
        ],
        "connections": { "Hook": { "main": [[{ "node": "Respond", "type": "main", "index": 0 }]] } }
    }))
    .expect("valid wf")
}

#[test]
fn cli_canary_set_status_promote_rollback_sqlite_and_live_http() {
    let tmp = TempDirGuard::new("canary_cli");
    let db_path = tmp.0.join("canary.db");

    // Seed v1 and v2 revisions in SQLite
    let storage = Storage::open(&db_path).expect("open db");
    let wf_v1 = sample_webhook_wf("wf-cli-can", "v1");
    let wf_v2 = sample_webhook_wf("wf-cli-can", "v2");
    storage
        .save_workflow_revision(&wf_v1, "ci", "v1 stable")
        .expect("save v1");
    storage
        .save_canary_candidate_revision_for_tenant("default", "wf-cli-can", &wf_v2, "ci", "v2 cand")
        .expect("save v2");
    drop(storage);

    // 1. CLI `canary set` in SQLite mode
    let out_set = Command::new(bin())
        .args([
            "canary",
            "set",
            "wf-cli-can",
            "--stable-version",
            "1",
            "--canary-version",
            "2",
            "--weight",
            "30",
            "--max-error-rate",
            "5",
            "--min-samples",
            "4",
            "--db",
            db_path.to_str().expect("db path"),
            "--json",
        ])
        .output()
        .expect("run canary set");
    assert!(
        out_set.status.success(),
        "canary set failed: {}",
        String::from_utf8_lossy(&out_set.stderr)
    );
    let set_json: Value = serde_json::from_slice(&out_set.stdout).expect("json");
    assert_eq!(set_json["weight_pct"], json!(30));
    assert_eq!(set_json["state"], json!("active"));

    // 2. CLI `canary status` in SQLite mode
    let out_status = Command::new(bin())
        .args([
            "canary",
            "status",
            "wf-cli-can",
            "--db",
            db_path.to_str().expect("db path"),
            "--json",
        ])
        .output()
        .expect("run canary status");
    assert!(out_status.status.success());
    let st_json: Value = serde_json::from_slice(&out_status.stdout).expect("json");
    assert_eq!(st_json["stable_version"], json!(1));
    assert_eq!(st_json["canary_version"], json!(2));

    // 3. CLI `canary rollback` in SQLite mode
    let out_rb = Command::new(bin())
        .args([
            "canary",
            "rollback",
            "wf-cli-can",
            "--reason",
            "elevated latency",
            "--db",
            db_path.to_str().expect("db path"),
            "--json",
        ])
        .output()
        .expect("run canary rollback");
    assert!(out_rb.status.success());
    let rb_json: Value = serde_json::from_slice(&out_rb.stdout).expect("json");
    assert_eq!(rb_json["state"], json!("rolled_back"));
    assert_eq!(rb_json["weight_pct"], json!(0));
    assert_eq!(rb_json["rollback_reason"], json!("elevated latency"));

    // 4. Live HTTP mode via `--url` (`set`, `status`, `promote`)
    let api_key = "cli-live-canary-key";
    let srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        db_path: Some(db_path.clone()),
        api_keys: vec![ApiKeySpec {
            key: api_key.into(),
            tenant_id: "default".into(),
            role: TenantRole::Admin,
            subject: "cli-ops".into(),
            scopes: vec!["*".into()],
        }],
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .expect("start server");

    let live_set = Command::new(bin())
        .args([
            "canary",
            "set",
            "wf-cli-can",
            "--stable-version",
            "1",
            "--canary-version",
            "2",
            "--weight",
            "50",
            "--url",
            &srv.base_url(),
            "--api-key",
            api_key,
            "--json",
        ])
        .output()
        .expect("live canary set");
    assert!(
        live_set.status.success(),
        "live set failed: {}",
        String::from_utf8_lossy(&live_set.stderr)
    );

    let live_status = Command::new(bin())
        .args([
            "canary",
            "status",
            "wf-cli-can",
            "--url",
            &srv.base_url(),
            "--api-key",
            api_key,
            "--json",
        ])
        .output()
        .expect("live canary status");
    assert!(live_status.status.success());
    let live_st_json: Value = serde_json::from_slice(&live_status.stdout).expect("json");
    assert_eq!(live_st_json["weight_pct"], json!(50));

    let live_prom = Command::new(bin())
        .args([
            "canary",
            "promote",
            "wf-cli-can",
            "--url",
            &srv.base_url(),
            "--api-key",
            api_key,
            "--json",
        ])
        .output()
        .expect("live canary promote");
    assert!(live_prom.status.success());
    let live_prom_json: Value = serde_json::from_slice(&live_prom.stdout).expect("json");
    assert_eq!(live_prom_json["state"], json!("promoted"));
    assert_eq!(live_prom_json["stable_version"], json!(2));

    srv.shutdown();
}

#[test]
fn cli_execute_sql_transform_and_schema_validate_pipeline() {
    let tmp = TempDirGuard::new("sql_schema_cli");
    let wf_path = tmp.0.join("pipeline.json");
    let input_path = tmp.0.join("items.json");

    fs::write(
        &wf_path,
        serde_json::to_string_pretty(&json!({
            "name": "CLI Schema + SQL Transform",
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "Gate",
                    "type": "n8n-nodes-base.schemaValidate",
                    "parameters": {
                        "schema": {
                            "type": "object",
                            "required": ["dept", "amount"],
                            "properties": {
                                "dept": { "type": "string", "minLength": 2 },
                                "amount": { "type": "number", "minimum": 1 }
                            }
                        }
                    }
                },
                {
                    "id": "3",
                    "name": "Rollup",
                    "type": "n8n-nodes-base.sqlTransform",
                    "parameters": {
                        "query": "SELECT dept, COUNT(*) AS cnt, SUM(amount) AS total FROM items GROUP BY dept ORDER BY total DESC"
                    }
                },
                { "id": "4", "name": "Rejects", "type": "n8n-nodes-base.noOp", "parameters": {} }
            ],
            "connections": {
                "Start": { "main": [[{ "node": "Gate", "type": "main", "index": 0 }]] },
                "Gate": {
                    "main": [
                        [{ "node": "Rollup", "type": "main", "index": 0 }],
                        [{ "node": "Rejects", "type": "main", "index": 0 }]
                    ]
                }
            }
        }))
        .expect("ser wf"),
    )
    .expect("write wf");

    fs::write(
        &input_path,
        serde_json::to_string_pretty(&json!([
            { "dept": "eng", "amount": 100 },
            { "dept": "eng", "amount": 250 },
            { "dept": "ops", "amount": 50 },
            { "dept": "ops", "amount": -10 }
        ]))
        .expect("ser input"),
    )
    .expect("write input");

    let out = Command::new(bin())
        .args([
            "execute",
            "--file",
            wf_path.to_str().expect("wf"),
            "--input",
            input_path.to_str().expect("in"),
            "--json",
        ])
        .output()
        .expect("execute cli");
    assert!(
        out.status.success(),
        "cli execute failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse output json");
    assert_eq!(
        parsed["node_outputs"]["Rollup"][0],
        json!([
            { "dept": "eng", "cnt": 2, "total": 350 },
            { "dept": "ops", "cnt": 1, "total": 50 }
        ])
    );
    assert_eq!(
        parsed["node_outputs"]["Rejects"][0][0]["valid"],
        json!(false)
    );
    assert_eq!(
        parsed["node_outputs"]["Rejects"][0][0]["errors"][0]["instancePath"],
        json!("/amount")
    );
}
