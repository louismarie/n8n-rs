use chrono::{TimeZone, Utc};
use n8n_rs_core::{
    cron_matches, execute_code_node, execute_http_request, execute_workflow,
    execute_workflow_with_options, parse_csv, stringify_csv, CredentialCipher, EngineError,
    ExecutionOptions, HttpRequestSpec, ServerConfig, Storage, WebhookServer, Workflow,
    WorkflowNode,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

fn parse_wf(v: Value) -> Workflow {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("invalid test workflow JSON: {e}"))
}

// ============================================================================
// 1. Sandboxed JavaScript Code Node Tests + Fuzzing
// ============================================================================

#[test]
fn code_node_all_items_and_each_item_modes() {
    let wf = parse_wf(json!({
        "name": "Code Modes",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "AllMode",
                "type": "n8n-nodes-base.code",
                "parameters": {
                    "mode": "runOnceForAllItems",
                    "jsCode": "const list = $input.all().map(({ json }) => ({ ...json, doubled: json.n * 2 }));\nreturn list.filter(x => x.doubled >= 6).map(x => ({ json: x }));"
                }
            },
            {
                "id": "3",
                "name": "EachMode",
                "type": "n8n-nodes-base.code",
                "parameters": {
                    "mode": "runOnceForEachItem",
                    "jsCode": "const v = $input.item.json;\nconst keys = Object.keys(v).sort().join(',');\nreturn { json: { id: v.id, doubled: v.doubled, keys, idx: $itemIndex } };"
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "AllMode", "type": "main", "index": 0}]]},
            "AllMode": {"main": [[{"node": "EachMode", "type": "main", "index": 0}]]}
        }
    }));

    let res = execute_workflow(
        &wf,
        vec![
            json!({"id": "a", "n": 2}),
            json!({"id": "b", "n": 3}),
            json!({"id": "c", "n": 5}),
        ],
    )
    .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        res.node_outputs["EachMode"][0],
        vec![
            json!({"id": "b", "doubled": 6, "keys": "doubled,id,n", "idx": 0}),
            json!({"id": "c", "doubled": 10, "keys": "doubled,id,n", "idx": 1}),
        ]
    );
}

#[test]
fn code_node_infinite_loop_and_recursion_hit_sandbox_guards() {
    let wf_loop = parse_wf(json!({
        "name": "Infinite Loop",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Spin",
                "type": "n8n-nodes-base.code",
                "parameters": {
                    "jsCode": "for (;;) { const x = 1 + 1; }"
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "Spin", "type": "main", "index": 0}]]}}
    }));
    let opts = ExecutionOptions {
        max_code_instructions: 250,
        ..ExecutionOptions::default()
    };
    let err = execute_workflow_with_options(&wf_loop, vec![json!({})], &opts);
    assert!(matches!(
        err,
        Err(EngineError::CodeSandboxBudgetExceeded { .. })
    ));

    let wf_rec = parse_wf(json!({
        "name": "Infinite Recursion",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Recurse",
                "type": "n8n-nodes-base.code",
                "parameters": {
                    "jsCode": "function boom(n) { return boom(n + 1); } return [{ json: { v: boom(0) } }];"
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "Recurse", "type": "main", "index": 0}]]}}
    }));
    let err2 = execute_workflow_with_options(&wf_rec, vec![json!({})], &opts);
    assert!(matches!(
        err2,
        Err(EngineError::CodeSandbox { .. }) | Err(EngineError::CodeSandboxBudgetExceeded { .. })
    ));
}

// ============================================================================
// 2. Cron Matcher, Crypto, DateTime, HTML, XML, CSV, CompareDatasets Tests
// ============================================================================

#[test]
fn cron_matcher_handles_ranges_steps_names_and_rejects_invalid() {
    let dt_match = Utc.with_ymd_and_hms(2026, 12, 9, 14, 30, 0).single();
    let Some(dt_match) = dt_match else {
        panic!("invalid test datetime");
    };
    assert!(cron_matches("*/15 9-17 * DEC WED", dt_match).unwrap_or(false));
    assert!(!cron_matches("*/15 9-17 * DEC THU", dt_match).unwrap_or(true));
    assert!(cron_matches(
        "@daily",
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
            .single()
            .unwrap_or(dt_match)
    )
    .unwrap_or(false));
    assert!(cron_matches(
        "0 0 * * 7",
        Utc.with_ymd_and_hms(2026, 12, 13, 0, 0, 0)
            .single()
            .unwrap_or(dt_match)
    )
    .unwrap_or(false));
    assert!(cron_matches("invalid cron", dt_match).is_err());
    assert!(cron_matches("99 * * * *", dt_match).is_err());
    assert!(cron_matches("*/0 * * * *", dt_match).is_err());
}

#[test]
fn crypto_base64_decode_and_generate() {
    let wf = parse_wf(json!({
        "name": "Crypto B64 + Gen",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Enc",
                "type": "n8n-nodes-base.crypto",
                "parameters": {"action": "base64Encode", "value": "={{ $json.msg }}", "dataPropertyName": "encoded"}
            },
            {
                "id": "3",
                "name": "Dec",
                "type": "n8n-nodes-base.crypto",
                "parameters": {"action": "base64Decode", "value": "={{ $json.encoded }}", "dataPropertyName": "decoded"}
            },
            {
                "id": "4",
                "name": "Gen",
                "type": "n8n-nodes-base.crypto",
                "parameters": {"action": "generate", "stringLength": 16, "encoding": "hex", "dataPropertyName": "token"}
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Enc", "type": "main", "index": 0}]]},
            "Enc": {"main": [[{"node": "Dec", "type": "main", "index": 0}]]},
            "Dec": {"main": [[{"node": "Gen", "type": "main", "index": 0}]]}
        }
    }));
    let res = execute_workflow(&wf, vec![json!({"msg": "hello n8n-rs"})])
        .unwrap_or_else(|e| panic!("{e}"));
    let out = &res.node_outputs["Gen"][0][0];
    assert_eq!(out["decoded"], json!("hello n8n-rs"));
    assert_eq!(out["token"].as_str().map(str::len), Some(32));
}

#[test]
fn xml_cdata_and_malformed_xml_error() {
    let wf = parse_wf(json!({
        "name": "XML CDATA",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Parse", "type": "n8n-nodes-base.xml", "parameters": {"mode": "xmlToJson", "dataPropertyName": "xml"}}
        ],
        "connections": {"Start": {"main": [[{"node": "Parse", "type": "main", "index": 0}]]}}
    }));
    let ok = execute_workflow(
        &wf,
        vec![json!({"xml": "<doc><note><![CDATA[<b>raw & unescaped</b>]]></note></doc>"})],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        ok.node_outputs["Parse"][0][0]["doc"]["note"],
        json!("<b>raw & unescaped</b>")
    );

    let bad = execute_workflow(&wf, vec![json!({"xml": "<open><mismatch></open>"})]);
    assert!(matches!(bad, Err(EngineError::NodeExecutionFailed { .. })));
}

// ============================================================================
// 3. SQLite Storage + AES-256-GCM Encrypted Credentials Tests
// ============================================================================

#[test]
fn sqlite_encrypted_credentials_roundtrip_wrong_key_fails_and_http_redacts() {
    let cipher =
        CredentialCipher::from_passphrase("master-key-alpha").unwrap_or_else(|e| panic!("{e}"));
    let wrong_cipher =
        CredentialCipher::from_passphrase("wrong-key-beta").unwrap_or_else(|e| panic!("{e}"));

    let storage = Storage::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
    let secret_payload = json!({"user": "svc", "password": "ultra-secret-password-999"});
    storage
        .save_credential(
            &cipher,
            "basic-1",
            "Basic Auth Cred",
            "httpBasicAuth",
            &secret_payload,
        )
        .unwrap_or_else(|e| panic!("{e}"));

    // 1. Raw ciphertext in SQLite must NOT contain plaintext secret
    let ct = storage
        .raw_credential_ciphertext("basic-1")
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_default();
    let needle = b"ultra-secret-password-999";
    assert!(!ct.windows(needle.len()).any(|w| w == needle));

    // 2. Wrong key MUST fail AES-GCM auth tag verification
    let bad_decrypt = storage.load_credential(&wrong_cipher, "basic-1");
    assert!(matches!(bad_decrypt, Err(EngineError::Crypto(_))));

    // 3. Correct key decrypts and injects into live HTTP Basic Auth without leaking in logs
    let creds = storage
        .load_all_credentials(&cipher)
        .unwrap_or_else(|e| panic!("{e}"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let captured_head = Arc::new(Mutex::new(String::new()));
    let cap_bg = Arc::clone(&captured_head);

    let srv = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            if let Ok(mut g) = cap_bg.lock() {
                *g = String::from_utf8_lossy(&buf[..n]).to_string();
            }
            let body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let wf = parse_wf(json!({
        "name": "Basic Auth Test",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "AuthCall",
                "type": "n8n-nodes-base.httpRequest",
                "credentials": {"httpBasicAuth": {"id": "basic-1", "name": "Basic Auth Cred"}},
                "parameters": {"method": "GET", "url": format!("http://127.0.0.1:{port}/secure")}
            }
        ],
        "connections": {"Start": {"main": [[{"node": "AuthCall", "type": "main", "index": 0}]]}}
    }));
    let opts = ExecutionOptions {
        credentials: creds,
        ..ExecutionOptions::default()
    };
    let res = execute_workflow_with_options(&wf, vec![json!({})], &opts)
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = srv.join();

    // Wire request received real Base64 Basic auth header
    let wire = captured_head.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(wire.contains("Authorization: Basic c3ZjOnVsdHJhLXNlY3JldC1wYXNzd29yZC05OTk="));

    // Recorded log MUST NOT leak the secret
    let recorded_auth = res.http_requests[0]
        .headers
        .get("Authorization")
        .map(String::as_str);
    assert_eq!(recorded_auth, Some("[REDACTED]"));
}

// ============================================================================
// 4. Live WebhookServer REST API + SQLite Persistence Tests
// ============================================================================

#[test]
fn live_webhook_server_get_post_rest_api_and_sqlite_history() {
    let wf_get = parse_wf(json!({
        "id": "wf-greet",
        "name": "Greet Webhook",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "GET", "path": "greet"}},
            {"id": "2", "name": "Build", "type": "n8n-nodes-base.set", "parameters": {"keepOnlySet": true, "values": {"greeting": "=Hello {{ $json.query.name }}!"}}},
            {"id": "3", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "firstIncomingItem", "options": {"responseCode": 200, "responseHeaders": {"entries": [{"name": "X-Mode", "value": "get"}]}}}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Build", "type": "main", "index": 0}]]},
            "Build": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    }));

    let wf_post = parse_wf(json!({
        "id": "wf-order",
        "name": "Order Webhook",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "orders"}},
            {"id": "2", "name": "Calc", "type": "n8n-nodes-base.code", "parameters": {"mode": "runOnceForEachItem", "jsCode": "const b = $input.item.json.body; return { json: { sku: b.sku, total: b.qty * b.price } };"}},
            {"id": "3", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "firstIncomingItem", "options": {"responseCode": 201}}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Calc", "type": "main", "index": 0}]]},
            "Calc": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    }));

    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        workflows_dir: None,
        inline_workflows: vec![wf_get, wf_post],
        db_path: None,
        encryption_key: None,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let base = server.base_url();

    // 1. /healthz
    let health = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base}/healthz"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(health.status, 200);
    assert_eq!(health.body_json["workflows"], json!(2));
    assert_eq!(health.body_json["webhooks"], json!(2));

    // 2. GET /webhook/greet?name=Ada
    let mut q = BTreeMap::new();
    q.insert("name".into(), "Ada".into());
    let get_resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base}/webhook/greet"),
        headers: BTreeMap::new(),
        query: q,
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(get_resp.status, 200);
    assert_eq!(
        get_resp.headers.get("x-mode").map(String::as_str),
        Some("get")
    );
    assert_eq!(get_resp.body_json, json!({"greeting": "Hello Ada!"}));

    // 3. POST /webhook/orders
    let mut post_hdrs = BTreeMap::new();
    post_hdrs.insert("Content-Type".into(), "application/json".into());
    let post_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/orders"),
        headers: post_hdrs,
        query: BTreeMap::new(),
        body: Some(r#"{"sku":"RUST-1","qty":4,"price":25}"#.into()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(post_resp.status, 201);
    assert_eq!(post_resp.body_json, json!({"sku": "RUST-1", "total": 100}));
    let exec_id = post_resp
        .headers
        .get("x-execution-id")
        .cloned()
        .unwrap_or_default();
    assert!(!exec_id.is_empty());

    // 4. /api/v1/workflows & /api/v1/executions & /api/v1/executions/:id
    let wfs = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base}/api/v1/workflows"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(wfs.status, 200);
    assert_eq!(wfs.body_json["data"].as_array().map(Vec::len), Some(2));

    let execs = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base}/api/v1/executions"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(execs.status, 200);
    assert_eq!(execs.body_json["data"].as_array().map(Vec::len), Some(2));

    let detail = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base}/api/v1/executions/{exec_id}"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(detail.status, 200);
    assert_eq!(detail.body_json["status"], json!("success"));
    assert_eq!(detail.body_json["workflow_id"], json!("wf-order"));
    assert_eq!(
        detail.body_json["node_outputs"]["Calc"][0][0],
        json!({"sku": "RUST-1", "total": 100})
    );

    server.shutdown();
}

// ============================================================================
// 5. Property-Based Fuzzing: Code Sandbox & CSV Round-Trip
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn fuzz_code_sandbox_arbitrary_scripts_never_panic_or_hang(src in ".{0,160}") {
        let node = WorkflowNode {
            id: "1".into(),
            name: "FuzzCode".into(),
            node_type: "n8n-nodes-base.code".into(),
            type_version: Some(2.0),
            position: None,
            parameters: json!({"mode": "runOnceForAllItems", "jsCode": src}),
            disabled: false,
            continue_on_fail: false,
            on_error: None,
            retry_on_fail: false,
            max_tries: None,
            wait_between_tries: None,
            notes: None,
            credentials: None,
        };
        let nodes = BTreeMap::new();
        let _ = execute_code_node(&node, &[json!({"x": 1})], &nodes, 500, 1_000);
    }

    #[test]
    fn proptest_csv_roundtrip_preserves_cells(
        rows in prop::collection::vec(
            (
                "[A-Za-z0-9 ,\"\\-]{0,20}",
                "[A-Za-z0-9 ,\"\\-]{0,20}",
            ),
            1..12
        )
    ) {
        let items: Vec<Value> = rows
            .iter()
            .map(|(a, b)| json!({"colA": a, "colB": b}))
            .collect();
        let csv_text = stringify_csv(&items, ',', true);
        let parsed = parse_csv(&csv_text, ',');
        prop_assert_eq!(parsed.len(), rows.len() + 1);
        prop_assert_eq!(&parsed[0], &vec!["colA".to_string(), "colB".to_string()]);
        for (i, (a, b)) in rows.iter().enumerate() {
            prop_assert_eq!(&parsed[i + 1][0], a);
            prop_assert_eq!(&parsed[i + 1][1], b);
        }
    }
}
