use n8n_rs_core::{
    compute_linear_webhook_signature, compute_shopify_webhook_signature,
    compute_slack_v0_signature, compute_twilio_webhook_signature, debug_workflow,
    ed25519_public_key, ed25519_sign, execute_http_request, execute_workflow_with_options,
    hmac_sha1_bytes, parse_toml_strict, parse_xml_strict, parse_yaml_strict, percentile_u64,
    profile_workflow, serialize_toml_strict, serialize_xml_strict, serialize_yaml_strict,
    sha1_bytes, verify_ed25519_webhook_signature, verify_linear_webhook_signature,
    verify_shopify_webhook_signature, verify_slack_v0_webhook_signature,
    verify_twilio_webhook_signature, CredentialCipher, CredentialRecord, DebugOptions,
    ExecutionOptions, HttpRequestSpec, HttpSecurityPolicy, ServerConfig, Storage, TenantApiToken,
    TenantRole, WebhookServer, Workflow,
};
use proptest::prelude::*;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

fn parse_wf(v: Value) -> Workflow {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

#[test]
fn official_vectors_sha1_linear_shopify_slack_v0_twilio_and_ed25519() {
    // 1. FIPS 180-4 / RFC 3174 SHA-1 vectors
    assert_eq!(
        hex::encode(sha1_bytes(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex::encode(sha1_bytes(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    // RFC 2202 HMAC-SHA1 Test Case 2
    assert_eq!(
        hex::encode(hmac_sha1_bytes(b"Jefe", b"what do ya want for nothing?")),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );

    // 2. Official Slack v0 Signing Secret verification vector (Slack API docs)
    let slack_secret = b"8f742231b10e8888abcd99yyyzzz85a5";
    let slack_ts = "1531420618";
    let slack_body = b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
    let expected_slack_sig = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503";
    assert_eq!(
        compute_slack_v0_signature(slack_secret, 1531420618, slack_body)
            .unwrap_or_else(|e| panic!("{e}")),
        expected_slack_sig
    );
    let slack_ok = verify_slack_v0_webhook_signature(
        slack_secret,
        slack_ts,
        slack_body,
        expected_slack_sig,
        1531420650,
        300,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(slack_ok.timestamp, 1531420618);
    assert_eq!(slack_ok.age_seconds, 32);
    // Replay attack (stale by 400s > 300s) MUST fail
    assert!(verify_slack_v0_webhook_signature(
        slack_secret,
        slack_ts,
        slack_body,
        expected_slack_sig,
        1531421018,
        300,
    )
    .is_err());
    // Future replay attack (-400s) MUST fail
    assert!(verify_slack_v0_webhook_signature(
        slack_secret,
        slack_ts,
        slack_body,
        expected_slack_sig,
        1531420218,
        300,
    )
    .is_err());

    // 3. Official Twilio Request Validation vector (Twilio SDK / Security docs)
    let twilio_token = b"12345";
    let twilio_url = "https://mycompany.com/myapp.php?foo=1&bar=2";
    let mut twilio_params = BTreeMap::new();
    twilio_params.insert("CallSid".to_string(), "CA1234567890ABCDE".to_string());
    twilio_params.insert("Caller".to_string(), "+12349013030".to_string());
    twilio_params.insert("Digits".to_string(), "1234".to_string());
    twilio_params.insert("From".to_string(), "+12349013030".to_string());
    twilio_params.insert("To".to_string(), "+18005551212".to_string());
    let expected_twilio_sig = "0/KCTR6DLpKmkAf8muzZqo1nDgQ=";
    assert_eq!(
        compute_twilio_webhook_signature(twilio_token, twilio_url, &twilio_params),
        expected_twilio_sig
    );
    assert!(verify_twilio_webhook_signature(
        twilio_token,
        twilio_url,
        &twilio_params,
        expected_twilio_sig
    )
    .unwrap_or(false));
    // Tampering a single param rejects
    twilio_params.insert("Digits".to_string(), "9999".to_string());
    assert!(!verify_twilio_webhook_signature(
        twilio_token,
        twilio_url,
        &twilio_params,
        expected_twilio_sig
    )
    .unwrap_or(true));

    // 4. Linear `Linear-Signature` hex HMAC-SHA256 + webhookTimestamp replay guard
    let lin_secret = b"lin_wh_secret_2026";
    let lin_body = br#"{"action":"create","type":"Issue","webhookTimestamp":1700000000000}"#;
    let lin_sig =
        compute_linear_webhook_signature(lin_secret, lin_body).unwrap_or_else(|e| panic!("{e}"));
    let lin_ok = verify_linear_webhook_signature(
        lin_secret,
        lin_body,
        &lin_sig,
        Some(1_700_000_020_000),
        60_000,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(lin_ok.verified);
    assert_eq!(lin_ok.age_ms, Some(20_000));
    // Stale replay (> 60s) rejected
    assert!(verify_linear_webhook_signature(
        lin_secret,
        lin_body,
        &lin_sig,
        Some(1_700_000_120_000),
        60_000,
    )
    .is_err());

    // 5. Shopify `X-Shopify-Hmac-Sha256` Base64 HMAC-SHA256
    let shop_secret = b"shpss_test_secret_key";
    let shop_body = br#"{"id":820982911946154508,"total_price":"199.00"}"#;
    let shop_sig =
        compute_shopify_webhook_signature(shop_secret, shop_body).unwrap_or_else(|e| panic!("{e}"));
    assert!(verify_shopify_webhook_signature(shop_secret, shop_body, &shop_sig).unwrap_or(false));
    assert!(!verify_shopify_webhook_signature(shop_secret, b"tampered", &shop_sig).unwrap_or(true));
    assert!(
        !verify_shopify_webhook_signature(shop_secret, shop_body, "!!!not-base64!!!")
            .unwrap_or(true)
    );

    // 6. Ed25519 webhook signature verification
    let seed = [0x42u8; 32];
    let pk_hex = hex::encode(ed25519_public_key(&seed));
    let ts_ed = "1700000100";
    let ed_body = br#"{"type":1}"#;
    let mut ed_msg = ts_ed.as_bytes().to_vec();
    ed_msg.extend_from_slice(ed_body);
    let sig_hex = hex::encode(ed25519_sign(&seed, &ed_msg));
    assert!(verify_ed25519_webhook_signature(
        &pk_hex,
        ts_ed,
        ed_body,
        &sig_hex,
        Some(1_700_000_120),
        300
    )
    .unwrap_or(false));
    assert!(verify_ed25519_webhook_signature(
        &pk_hex,
        ts_ed,
        ed_body,
        &sig_hex,
        Some(1_700_000_900),
        300
    )
    .is_err());
}

#[test]
fn oauth2_auto_refresh_on_401_rotates_persists_encrypted_and_zero_leaks() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("n8n-rs-oauth2-pass9-{nanos}.db"));
    let cipher = CredentialCipher::from_passphrase("oauth2-master-passphrase-2026")
        .unwrap_or_else(|e| panic!("{e}"));

    let old_access = "oa2_old_expired_access_9999";
    let old_refresh = "oa2_old_refresh_token_1111";
    let new_access = "oa2_fresh_rotated_access_8888";
    let new_refresh = "oa2_fresh_rotated_refresh_2222";
    let client_secret = "oa2_super_client_secret_7777";

    // Spawn mock OAuth2 + protected API server:
    // 1. GET /api/items with old_access -> 401
    // 2. POST /oauth/token with grant_type=refresh_token&refresh_token=old_refresh -> 200 new tokens
    // 3. GET /api/items with new_access -> 200 {"ok":true,"step":1}
    // 4. GET /api/profile with new_access (downstream node) -> 200 {"user":"alice"} (NO 401!)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    let seen_requests = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen_bg = Arc::clone(&seen_requests);

    let server_thread = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut hend = None;
            let mut clen = 0usize;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if hend.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        hend = Some(pos);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.split("\r\n") {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    clen = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(h) = hend {
                    if raw.len() >= h + 4 + clen {
                        break;
                    }
                }
            }
            let h = hend.unwrap_or(raw.len());
            let head = String::from_utf8_lossy(&raw[..h]).to_string();
            let body = String::from_utf8_lossy(&raw[(h + 4).min(raw.len())..]).to_string();
            let first = head.lines().next().unwrap_or("").to_string();
            if let Ok(mut g) = seen_bg.lock() {
                g.push((first.clone(), body.clone()));
            }
            let auth_hdr = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_default();

            let (status, resp_body) = if first.starts_with("POST /oauth/token") {
                if body.contains("grant_type=refresh_token")
                    && body.contains(old_refresh)
                    && body.contains(client_secret)
                {
                    (
                        "200 OK",
                        json!({
                            "access_token": new_access,
                            "refresh_token": new_refresh,
                            "token_type": "Bearer",
                            "expires_in": 3600
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "400 Bad Request",
                        json!({"error": "invalid_grant"}).to_string(),
                    )
                }
            } else if first.starts_with("GET /api/items") {
                if auth_hdr == format!("Bearer {new_access}") {
                    ("200 OK", json!({"ok": true, "step": 1}).to_string())
                } else {
                    (
                        "401 Unauthorized",
                        json!({"error": "token_expired"}).to_string(),
                    )
                }
            } else if first.starts_with("GET /api/profile") {
                if auth_hdr == format!("Bearer {new_access}") {
                    ("200 OK", json!({"user": "alice", "step": 2}).to_string())
                } else {
                    (
                        "401 Unauthorized",
                        json!({"error": "token_expired"}).to_string(),
                    )
                }
            } else {
                ("404 Not Found", "{}".to_string())
            };

            let wire = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(wire.as_bytes());
        }
    });

    // Store initial OAuth2 credential encrypted in SQLite
    let storage = Storage::open(&db_path).unwrap_or_else(|e| panic!("{e}"));
    storage
        .save_credential(
            &cipher,
            "oauth-api-1",
            "OAuth2 SaaS",
            "oAuth2Api",
            &json!({
                "access_token": old_access,
                "refresh_token": old_refresh,
                "client_id": "client-demo-1",
                "client_secret": client_secret,
                "token_url": format!("http://127.0.0.1:{port}/oauth/token")
            }),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let loaded_creds = storage
        .load_all_credentials(&cipher)
        .unwrap_or_else(|e| panic!("{e}"));
    drop(storage);

    let wf = parse_wf(json!({
        "name": "OAuth2 Auto-Refresh Chained Workflow",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "FetchItems",
                "type": "n8n-nodes-base.httpRequest",
                "credentials": {"oAuth2Api": {"id": "oauth-api-1", "name": "OAuth2 SaaS"}},
                "parameters": {"method": "GET", "url": format!("http://127.0.0.1:{port}/api/items")}
            },
            {
                "id": "3",
                "name": "FetchProfile",
                "type": "n8n-nodes-base.httpRequest",
                "credentials": {"oAuth2Api": {"id": "oauth-api-1", "name": "OAuth2 SaaS"}},
                "parameters": {"method": "GET", "url": format!("http://127.0.0.1:{port}/api/profile")}
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "FetchItems", "type": "main", "index": 0}]]},
            "FetchItems": {"main": [[{"node": "FetchProfile", "type": "main", "index": 0}]]}
        }
    }));

    let opts = ExecutionOptions {
        credentials: loaded_creds,
        credential_store_path: Some(db_path.to_string_lossy().into_owned()),
        credential_cipher: Some(cipher.clone()),
        http_security_policy: HttpSecurityPolicy::strict_with_localhost(),
        ..ExecutionOptions::default()
    };

    let dbg = debug_workflow(
        &wf,
        vec![json!({"run": 1})],
        &opts,
        &DebugOptions::default(),
    )
    .unwrap_or_else(|e| panic!("debug oauth2 failed: {e}"));
    let _ = server_thread.join();

    assert!(dbg.completed);
    assert_eq!(dbg.node_outputs["FetchItems"][0][0]["ok"], json!(true));
    assert_eq!(
        dbg.node_outputs["FetchProfile"][0][0]["user"],
        json!("alice")
    );

    // Confirm exactly 4 wire requests (1st 401, 1 refresh, 1 retry 200, 1 downstream 200 with zero extra 401!)
    let reqs = seen_requests.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(reqs.len(), 4);

    // Confirm rotated tokens persisted encrypted in SQLite
    let verify_storage = Storage::open(&db_path).unwrap_or_else(|e| panic!("{e}"));
    let reloaded = verify_storage
        .load_all_credentials(&cipher)
        .unwrap_or_else(|e| panic!("{e}"));
    let cred = reloaded
        .get("oauth-api-1")
        .unwrap_or_else(|| panic!("credential missing"));
    assert_eq!(cred.data["access_token"], json!(new_access));
    assert_eq!(cred.data["refresh_token"], json!(new_refresh));

    // Zero-leak verification in debug dump AND raw SQLite file bytes!
    let dbg_json = serde_json::to_string(&dbg).unwrap_or_default();
    let raw_db_bytes = std::fs::read(&db_path).unwrap_or_default();
    let raw_db_lossy = String::from_utf8_lossy(&raw_db_bytes);
    for secret in [
        old_access,
        old_refresh,
        new_access,
        new_refresh,
        client_secret,
    ] {
        assert!(
            !dbg_json.contains(secret),
            "secret '{secret}' leaked into debug report!"
        );
        assert!(
            !raw_db_lossy.contains(secret),
            "secret '{secret}' found plaintext in SQLite DB!"
        );
    }

    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn step_through_debugger_breakpoint_expression_traces_branching_and_redaction() {
    let wf = parse_wf(json!({
        "name": "Order Triage Debug",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Enrich",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            {"id": "a1", "name": "total", "value": "={{ $json.price * $json.qty }}", "type": "number"},
                            {"id": "a2", "name": "authEcho", "value": "={{ $json.authorization }}", "type": "string"}
                        ]
                    }
                }
            },
            {
                "id": "3",
                "name": "HighValue",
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
            {"id": "4", "name": "VipNotify", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Enrich", "type": "main", "index": 0}]]},
            "Enrich": {"main": [[{"node": "HighValue", "type": "main", "index": 0}]]},
            "HighValue": {"main": [[{"node": "VipNotify", "type": "main", "index": 0}], []]}
        }
    }));

    let mut creds = BTreeMap::new();
    creds.insert(
        "c1".to_string(),
        CredentialRecord {
            id: "c1".to_string(),
            name: "API".to_string(),
            cred_type: "httpBearerAuth".to_string(),
            data: json!({"token": "super_secret_cred_xyz_99"}),
        },
    );
    let opts = ExecutionOptions {
        credentials: creds,
        ..ExecutionOptions::default()
    };
    let mut bp = BTreeSet::new();
    bp.insert("HighValue".to_string());
    let dbg_opts = DebugOptions {
        breakpoints: bp,
        stop_on_breakpoint: true,
        dump_state: true,
        trace_expressions: true,
    };

    let report = debug_workflow(
        &wf,
        vec![json!({
            "price": 50,
            "qty": 3,
            "authorization": "Bearer super_secret_cred_xyz_99",
            "api_key": "sk_test_000111222333"
        })],
        &opts,
        &dbg_opts,
    )
    .unwrap_or_else(|e| panic!("{e}"));

    assert!(!report.completed);
    assert_eq!(report.stopped_at_breakpoint.as_deref(), Some("HighValue"));
    // VipNotify MUST NOT execute after breakpoint stop
    assert!(!report.node_outputs.contains_key("VipNotify"));
    assert_eq!(report.steps.len(), 3);
    let enrich_step = &report.steps[1];
    assert!(!enrich_step.expression_traces.is_empty());
    assert!(enrich_step
        .expression_traces
        .iter()
        .any(|t| t.result == json!(150)));
    let if_step = &report.steps[2];
    assert!(if_step.breakpoint_hit);
    assert_eq!(if_step.branch_decisions[0].branch_label, "true");
    assert_eq!(if_step.branch_decisions[0].item_count, 1);
    assert_eq!(if_step.branch_decisions[0].targets, vec!["VipNotify"]);

    // Strict zero-leak assertion
    let serialized = serde_json::to_string(&report).unwrap_or_default();
    assert!(!serialized.contains("super_secret_cred_xyz_99"));
    assert!(!serialized.contains("sk_test_000111222333"));
}

#[test]
fn profiler_computes_percentiles_throughput_and_flamegraph() {
    let wf = parse_wf(json!({
        "name": "Profiled ETL",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Compute",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            {"id": "a1", "name": "sq", "value": "={{ $json.n * $json.n }}", "type": "number"}
                        ]
                    }
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Compute", "type": "main", "index": 0}]]}
        }
    }));

    let items: Vec<Value> = (0..50).map(|n| json!({"n": n})).collect();
    let prof = profile_workflow(&wf, &items, &ExecutionOptions::default(), 15)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(prof.runs, 15);
    assert_eq!(prof.total_items_processed, 750);
    assert_eq!(prof.nodes.len(), 2);
    assert_eq!(prof.flamegraph.len(), 2);
    assert!(prof.run_p50_us <= prof.run_p95_us);
    assert!(prof.run_p95_us <= prof.run_max_us);
    for n in &prof.nodes {
        assert_eq!(n.executions, 15);
        assert!(n.min_us <= n.p50_us && n.p50_us <= n.p95_us && n.p95_us <= n.max_us);
    }
    assert!(prof
        .flamegraph
        .iter()
        .all(|f| f.folded.starts_with("Profiled ETL;")));
}

#[test]
fn yaml_toml_xml_roundtrip_and_security_guards() {
    // YAML
    let yaml_doc = "\
---
service: checkout
port: 8443
enabled: true
tags:
  - payments
  - \"true\"
nested:
  retries: 3
  flow: [1, 2, 3]
notes: |-
  line one
  line two
";
    let y_val = parse_yaml_strict(yaml_doc).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(y_val["service"], json!("checkout"));
    assert_eq!(y_val["port"], json!(8443));
    assert_eq!(y_val["tags"][1], json!("true"));
    assert_eq!(y_val["nested"]["flow"], json!([1, 2, 3]));
    assert_eq!(y_val["notes"], json!("line one\nline two"));
    let y_out = serialize_yaml_strict(&y_val).unwrap_or_else(|e| panic!("{e}"));
    let y_rt = parse_yaml_strict(&y_out).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(y_val, y_rt);
    // YAML alias bomb & deep nesting rejected
    assert!(parse_yaml_strict("a: &bomb [1, 2]\nb: *bomb\n").is_err());
    let deep_yaml = format!("{}{}", "[".repeat(80), "]".repeat(80));
    assert!(parse_yaml_strict(&deep_yaml).is_err());

    // TOML
    let toml_doc = r#"
title = "Pipeline Config"
max_retries = 5
ratio = 0.75
enabled = true

[database]
host = "db.internal"
ports = [5432, 5433]

[[workers]]
name = "alpha"
threads = 4

[[workers]]
name = "beta"
threads = 8
"#;
    let t_val = parse_toml_strict(toml_doc).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(t_val["title"], json!("Pipeline Config"));
    assert_eq!(t_val["database"]["ports"], json!([5432, 5433]));
    assert_eq!(t_val["workers"][1]["name"], json!("beta"));
    let t_out = serialize_toml_strict(&t_val).unwrap_or_else(|e| panic!("{e}"));
    let t_rt = parse_toml_strict(&t_out).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(t_val, t_rt);
    // Duplicate TOML key rejected
    assert!(parse_toml_strict("a = 1\na = 2\n").is_err());
    // Deep TOML nesting rejected
    let deep_toml = format!("x = {}{}", "[".repeat(80), "]".repeat(80));
    assert!(parse_toml_strict(&deep_toml).is_err());

    // XML XXE & depth rejection
    let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>"#;
    assert!(parse_xml_strict(xxe).is_err());
    let deep_xml = format!("{}{}", "<a>".repeat(80), "</a>".repeat(80));
    assert!(parse_xml_strict(&deep_xml).is_err());
    let xml_ok = r#"<doc id="1"><msg>A &amp; B &#x2713;</msg><raw><![CDATA[<tag>]]></raw></doc>"#;
    let x_val = parse_xml_strict(xml_ok).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(x_val["doc"]["msg"], json!("A & B ✓"));
    assert_eq!(x_val["doc"]["raw"], json!("<tag>"));
    let x_ser = serialize_xml_strict(&x_val, None, true).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(parse_xml_strict(&x_ser).unwrap_or(Value::Null), x_val);
}

#[test]
fn sqlite_fts5_execution_search_multitenant_isolation_and_secret_redaction() {
    let storage = Storage::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
    let wf = parse_wf(json!({
        "id": "wf-invoices",
        "name": "Stripe Invoice Sync",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "BuildReceipt",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            {"id": "a1", "name": "invoice", "value": "INV-2026-ALPHA", "type": "string"},
                            {"id": "a2", "name": "token", "value": "sk_test_neverindex999", "type": "string"}
                        ]
                    }
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "BuildReceipt", "type": "main", "index": 0}]]}
        }
    }));
    let res = execute_workflow_with_options(&wf, vec![json!({})], &ExecutionOptions::default())
        .unwrap_or_else(|e| panic!("{e}"));
    let exec_a = storage
        .record_execution_for_tenant(
            "tenant-a",
            "wf-invoices",
            "Stripe Invoice Sync",
            "webhook",
            "2026-12-10T01:00:00Z",
            "2026-12-10T01:00:01Z",
            1200,
            Ok(&res),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let _exec_b = storage
        .record_execution_for_tenant(
            "tenant-b",
            "wf-secret-b",
            "Tenant B Payroll",
            "cron",
            "2026-12-10T01:00:00Z",
            "2026-12-10T01:00:01Z",
            800,
            Err("payroll timeout Bearer tok_b_never_leak_999"),
        )
        .unwrap_or_else(|e| panic!("{e}"));

    let hits_a = storage
        .search_executions_for_tenant("tenant-a", "INV-2026-ALPHA", None, None, 10)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(hits_a.len(), 1);
    assert_eq!(hits_a[0].execution_id, exec_a);

    // Tenant A cannot find Tenant B's executions
    let cross = storage
        .search_executions_for_tenant("tenant-a", "Payroll", None, None, 10)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(cross.is_empty());

    // Secrets MUST NEVER be indexed or matchable in FTS5!
    let secret_hits_a = storage
        .search_executions_for_tenant("tenant-a", "sk_test_neverindex999", None, None, 10)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(secret_hits_a.is_empty());
    let secret_hits_b = storage
        .search_executions_for_tenant("tenant-b", "tok_b_never_leak_999", None, None, 10)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(secret_hits_b.is_empty());

    // Live REST API `/api/v1/executions/search` tenant isolation check
    let mut tenant_wfs = BTreeMap::new();
    tenant_wfs.insert("tenant-a".to_string(), vec![wf]);
    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        tenant_workflows: tenant_wfs,
        tenant_tokens: vec![TenantApiToken {
            token: "tok_search_a".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: TenantRole::Viewer,
            subject: "viewer@a".to_string(),
        }],
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("{e}"));

    let mut hdrs = BTreeMap::new();
    hdrs.insert(
        "Authorization".to_string(),
        "Bearer tok_search_a".to_string(),
    );
    let resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/executions/search?q=Stripe", server.base_url()),
        headers: hdrs,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    server.shutdown();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_json["tenant"], json!("tenant-a"));
}

proptest! {
    #[test]
    fn proptest_webhook_hmac_providers_sign_verify_and_tamper_reject(
        secret in "[a-zA-Z0-9_]{4,32}",
        payload in "[a-zA-Z0-9_ ,.:;{}\\[\\]\"=-]{0,128}",
        ts in 1_600_000_000i64..1_900_000_000i64,
        k1 in "[a-zA-Z]{1,10}",
        v1 in "[a-zA-Z0-9+_-]{0,20}",
        k2 in "[a-zA-Z]{1,10}",
        v2 in "[a-zA-Z0-9+_-]{0,20}",
    ) {
        // Linear
        let lin_sig = compute_linear_webhook_signature(secret.as_bytes(), payload.as_bytes()).unwrap_or_default();
        prop_assert!(verify_linear_webhook_signature(secret.as_bytes(), payload.as_bytes(), &lin_sig, None, 0).is_ok());
        let mut tampered_payload = payload.as_bytes().to_vec();
        tampered_payload.push(b'X');
        prop_assert!(verify_linear_webhook_signature(secret.as_bytes(), &tampered_payload, &lin_sig, None, 0).is_err());

        // Shopify
        let shop_sig = compute_shopify_webhook_signature(secret.as_bytes(), payload.as_bytes()).unwrap_or_default();
        prop_assert!(verify_shopify_webhook_signature(secret.as_bytes(), payload.as_bytes(), &shop_sig).unwrap_or(false));
        prop_assert!(!verify_shopify_webhook_signature(secret.as_bytes(), &tampered_payload, &shop_sig).unwrap_or(true));

        // Slack v0
        let slack_sig = compute_slack_v0_signature(secret.as_bytes(), ts, payload.as_bytes()).unwrap_or_default();
        let ts_s = ts.to_string();
        prop_assert!(verify_slack_v0_webhook_signature(secret.as_bytes(), &ts_s, payload.as_bytes(), &slack_sig, ts + 10, 300).is_ok());
        prop_assert!(verify_slack_v0_webhook_signature(secret.as_bytes(), &ts_s, payload.as_bytes(), &slack_sig, ts + 500, 300).is_err());
        prop_assert!(verify_slack_v0_webhook_signature(secret.as_bytes(), &ts_s, &tampered_payload, &slack_sig, ts + 10, 300).is_err());

        // Twilio
        let mut params = BTreeMap::new();
        params.insert(k1, v1);
        params.insert(k2, v2);
        let url = "https://example.org/twilio/hook?a=1";
        let tw_sig = compute_twilio_webhook_signature(secret.as_bytes(), url, &params);
        prop_assert!(verify_twilio_webhook_signature(secret.as_bytes(), url, &params, &tw_sig).unwrap_or(false));
        prop_assert!(!verify_twilio_webhook_signature(secret.as_bytes(), "https://example.org/twilio/other", &params, &tw_sig).unwrap_or(true));
    }

    #[test]
    fn proptest_yaml_toml_xml_parsers_never_panic_on_arbitrary_input(s in "\\PC{0,256}") {
        let _ = parse_yaml_strict(&s);
        let _ = parse_toml_strict(&s);
        let _ = parse_xml_strict(&s);
    }

    #[test]
    fn proptest_yaml_and_toml_roundtrip_structured_objects(
        name in "[a-zA-Z][a-zA-Z0-9_-]{0,16}",
        count in -1000i64..1000i64,
        flag in any::<bool>(),
        tag1 in "[a-zA-Z0-9_-]{1,12}",
        tag2 in "[a-zA-Z0-9_-]{1,12}",
    ) {
        let mut inner = Map::new();
        inner.insert("count".to_string(), Value::from(count));
        inner.insert("flag".to_string(), Value::Bool(flag));
        let mut root = Map::new();
        root.insert("name".to_string(), Value::String(name));
        root.insert("tags".to_string(), json!([tag1, tag2]));
        root.insert("meta".to_string(), Value::Object(inner));
        let obj = Value::Object(root);

        let y = serialize_yaml_strict(&obj).unwrap_or_default();
        let y_back = parse_yaml_strict(&y).unwrap_or(Value::Null);
        prop_assert_eq!(&y_back, &obj);

        let t = serialize_toml_strict(&obj).unwrap_or_default();
        let t_back = parse_toml_strict(&t).unwrap_or(Value::Null);
        prop_assert_eq!(&t_back, &obj);
    }

    #[test]
    fn proptest_debugger_never_leaks_arbitrary_secrets(
        secret in "[A-Za-z0-9]{12,24}",
        val in 1i64..500i64,
    ) {
        let wf = parse_wf(json!({
            "name": "Redaction Fuzz",
            "nodes": [
                {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
                {
                    "id": "2",
                    "name": "Echo",
                    "type": "n8n-nodes-base.set",
                    "parameters": {
                        "assignments": {
                            "assignments": [
                                {"id": "a1", "name": "out", "value": "={{ $json.msg }}", "type": "string"},
                                {"id": "a2", "name": "n", "value": "={{ $json.v * 2 }}", "type": "number"}
                            ]
                        }
                    }
                }
            ],
            "connections": {
                "Start": {"main": [[{"node": "Echo", "type": "main", "index": 0}]]}
            }
        }));
        let mut creds = BTreeMap::new();
        creds.insert("k".to_string(), CredentialRecord {
            id: "k".to_string(),
            name: "K".to_string(),
            cred_type: "httpBearerAuth".to_string(),
            data: json!({"token": secret}),
        });
        let opts = ExecutionOptions { credentials: creds, ..ExecutionOptions::default() };
        let rep = debug_workflow(
            &wf,
            vec![json!({"msg": format!("Bearer {secret}"), "v": val})],
            &opts,
            &DebugOptions::default(),
        );
        prop_assert!(rep.is_ok());
        if let Ok(r) = rep {
            let dump = serde_json::to_string(&r).unwrap_or_default();
            prop_assert!(!dump.contains(&secret));
        }
    }

    #[test]
    fn proptest_fts5_search_never_panics_on_arbitrary_queries(q in "\\PC{0,64}") {
        let storage = Storage::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let _ = storage.search_executions(&q, 10);
    }

    #[test]
    fn proptest_percentile_u64_monotonic_and_bounded(mut samples in prop::collection::vec(0u64..100_000, 1..64)) {
        samples.sort_unstable();
        let p50 = percentile_u64(&samples, 50.0);
        let p95 = percentile_u64(&samples, 95.0);
        let p100 = percentile_u64(&samples, 100.0);
        prop_assert!(samples[0] <= p50);
        prop_assert!(p50 <= p95);
        prop_assert!(p95 <= p100);
        prop_assert_eq!(p100, samples[samples.len() - 1]);
    }
}
