use chrono::{TimeZone, Utc};
use n8n_rs_core::{
    compute_hmac_sha256_hex, constant_time_eq, evaluate_string, execute_http_request,
    execute_workflow, execute_workflow_with_options, gunzip_bytes, gzip_bytes, html_to_markdown,
    make_binary_entry, markdown_to_html, parse_postgres_url, rewrite_postgres_placeholders,
    unzip_bytes, zip_entries, ExecutionOptions, ExprContext, ExprRuntimeMeta, HttpRequestSpec,
    ServerConfig, WebhookServer, Workflow, MAX_DECOMPRESSED_BYTES,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn parse_wf(v: Value) -> Workflow {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

#[test]
fn postgres_url_parser_handles_valid_and_rejects_malformed() {
    let cfg = parse_postgres_url(
        "postgres://alice:s3cret@db.example.com:6432/analytics?sslmode=require&connect_timeout=5",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cfg.host, "db.example.com");
    assert_eq!(cfg.port, 6432);
    assert_eq!(cfg.user.as_deref(), Some("alice"));
    assert_eq!(cfg.password.as_deref(), Some("s3cret"));
    assert_eq!(cfg.database, "analytics");
    assert_eq!(
        cfg.params.get("sslmode").map(String::as_str),
        Some("require")
    );
    assert_eq!(
        cfg.params.get("connect_timeout").map(String::as_str),
        Some("5")
    );

    let ipv6 = parse_postgres_url("postgresql://[::1]:5433/mydb").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.port, 5433);
    assert_eq!(ipv6.database, "mydb");

    assert!(parse_postgres_url("mysql://localhost/test").is_err());
    assert!(parse_postgres_url("postgres://localhost:badport/db").is_err());
    assert!(parse_postgres_url("postgres:///db").is_err());

    assert_eq!(
        rewrite_postgres_placeholders("SELECT '$1' AS lit, id FROM t WHERE a = $1 AND b = $2"),
        "SELECT '$1' AS lit, id FROM t WHERE a = ?1 AND b = ?2"
    );
}

#[test]
fn sql_crud_insert_update_delete_select_and_injection_guard() {
    let wf = parse_wf(json!({
        "name": "SQL CRUD Test",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "UpsertRow",
                "type": "n8n-nodes-base.sqlite",
                "parameters": {
                    "operation": "upsert",
                    "setupQueries": [
                        "CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL)"
                    ],
                    "table": "users",
                    "matchingColumns": ["id"],
                    "columns": {
                        "value": {
                            "id": "={{ $json.id }}",
                            "name": "={{ $json.name }}",
                            "role": "={{ $json.role }}"
                        }
                    }
                }
            },
            {
                "id": "3",
                "name": "UpdateFirst",
                "type": "n8n-nodes-base.sqlite",
                "parameters": {
                    "operation": "update",
                    "options": { "executeOnce": true },
                    "table": "users",
                    "matchingColumn": "id",
                    "columns": {
                        "value": {
                            "id": "u1",
                            "role": "superadmin"
                        }
                    }
                }
            },
            {
                "id": "4",
                "name": "DeleteThird",
                "type": "n8n-nodes-base.sqlite",
                "parameters": {
                    "operation": "delete",
                    "options": { "executeOnce": true },
                    "table": "users",
                    "matchingColumn": "id",
                    "value": "u3"
                }
            },
            {
                "id": "5",
                "name": "SelectRemaining",
                "type": "n8n-nodes-base.sqlite",
                "parameters": {
                    "operation": "select",
                    "options": { "executeOnce": true },
                    "table": "users",
                    "orderBy": "id"
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "UpsertRow", "type": "main", "index": 0 }]] },
            "UpsertRow": { "main": [[{ "node": "UpdateFirst", "type": "main", "index": 0 }]] },
            "UpdateFirst": { "main": [[{ "node": "DeleteThird", "type": "main", "index": 0 }]] },
            "DeleteThird": { "main": [[{ "node": "SelectRemaining", "type": "main", "index": 0 }]] }
        }
    }));

    let res = execute_workflow(
        &wf,
        vec![
            json!({"id": "u1", "name": "Alice", "role": "user"}),
            json!({"id": "u2", "name": "Robert'); DROP TABLE users;--", "role": "member"}),
            json!({"id": "u3", "name": "Temp", "role": "guest"}),
        ],
    )
    .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        res.node_outputs.get("SelectRemaining"),
        Some(&vec![vec![
            json!({"id": "u1", "name": "Alice", "role": "superadmin"}),
            json!({"id": "u2", "name": "Robert'); DROP TABLE users;--", "role": "member"}),
        ]])
    );
}

#[test]
fn markdown_to_html_and_back_supports_blocks_and_inline() {
    let md = "# Title\n\n## Subtitle\n\nHello **bold** and *italic* with `code` and [link](https://example.com).\n\n> Quoted line\n\n- One\n- Two\n\n1. First\n2. Second\n\n```rust\nlet x = 1 < 2;\n```\n\n---";
    let html = markdown_to_html(md);
    assert!(html.contains("<h1>Title</h1>"));
    assert!(html.contains("<h2>Subtitle</h2>"));
    assert!(html.contains("<strong>bold</strong>"));
    assert!(html.contains("<em>italic</em>"));
    assert!(html.contains("<code>code</code>"));
    assert!(html.contains("<a href=\"https://example.com\">link</a>"));
    assert!(html.contains("<blockquote><p>Quoted line</p></blockquote>"));
    assert!(html.contains("<ul><li>One</li><li>Two</li></ul>"));
    assert!(html.contains("<ol><li>First</li><li>Second</li></ol>"));
    assert!(html.contains("<pre><code class=\"language-rust\">let x = 1 &lt; 2;</code></pre>"));
    assert!(html.contains("<hr />"));

    let back = html_to_markdown(&html);
    assert!(back.contains("# Title"));
    assert!(back.contains("**bold**"));
    assert!(back.contains("[link](https://example.com)"));
}

#[test]
fn convert_to_file_ndjson_json_base64_and_extract_roundtrip() {
    let wf = parse_wf(json!({
        "name": "NDJSON Binary Roundtrip",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "MakeNdjson",
                "type": "n8n-nodes-base.convertToFile",
                "parameters": {
                    "operation": "ndjson",
                    "binaryPropertyName": "events"
                }
            },
            {
                "id": "3",
                "name": "ReadNdjson",
                "type": "n8n-nodes-base.extractFromFile",
                "parameters": {
                    "operation": "fromNdjson",
                    "binaryPropertyName": "events"
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "MakeNdjson", "type": "main", "index": 0 }]] },
            "MakeNdjson": { "main": [[{ "node": "ReadNdjson", "type": "main", "index": 0 }]] }
        }
    }));

    let res = execute_workflow(
        &wf,
        vec![json!({"id": 1, "ok": true}), json!({"id": 2, "ok": false})],
    )
    .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        res.node_outputs.get("ReadNdjson"),
        Some(&vec![vec![
            json!({"id": 1, "ok": true}),
            json!({"id": 2, "ok": false}),
        ]])
    );
}

#[test]
fn jwt_hs256_hs384_hs512_sign_verify_decode_and_expiry_rejection() {
    let now = Utc
        .with_ymd_and_hms(2026, 5, 1, 12, 0, 0)
        .single()
        .unwrap_or_else(|| panic!("valid date"));
    for alg in ["HS256", "HS384", "HS512"] {
        let wf = parse_wf(json!({
            "name": format!("JWT {alg}"),
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "Sign",
                    "type": "n8n-nodes-base.jwt",
                    "parameters": {
                        "operation": "sign",
                        "algorithm": alg,
                        "secret": "shared-key-123",
                        "claimsJson": { "sub": "u-99" },
                        "options": { "expiresIn": 60 }
                    }
                },
                {
                    "id": "3",
                    "name": "Decode",
                    "type": "n8n-nodes-base.jwt",
                    "parameters": {
                        "operation": "decode",
                        "token": "={{ $json.token }}"
                    }
                },
                {
                    "id": "4",
                    "name": "Verify",
                    "type": "n8n-nodes-base.jwt",
                    "parameters": {
                        "operation": "verify",
                        "algorithm": alg,
                        "secret": "shared-key-123",
                        "token": "={{ $node[\"Sign\"].json.token }}"
                    }
                }
            ],
            "connections": {
                "Start": { "main": [[{ "node": "Sign", "type": "main", "index": 0 }]] },
                "Sign": { "main": [[{ "node": "Decode", "type": "main", "index": 0 }]] },
                "Decode": { "main": [[{ "node": "Verify", "type": "main", "index": 0 }]] }
            }
        }));
        let opts = ExecutionOptions {
            now_override: Some(now),
            ..ExecutionOptions::default()
        };
        let res = execute_workflow_with_options(&wf, vec![json!({})], &opts)
            .unwrap_or_else(|e| panic!("{e}"));
        let verified = &res.node_outputs["Verify"][0][0];
        assert_eq!(verified["valid"], json!(true));
        assert_eq!(verified["header"]["alg"], json!(alg));
        assert_eq!(verified["payload"]["sub"], json!("u-99"));

        // Verify expired token is rejected when clock moves past `exp`
        let token = res.node_outputs["Sign"][0][0]["token"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let verify_wf = parse_wf(json!({
            "name": "Verify Expired",
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "VerifyExp",
                    "type": "n8n-nodes-base.jwt",
                    "parameters": {
                        "operation": "verify",
                        "algorithm": alg,
                        "secret": "shared-key-123",
                        "token": token
                    }
                }
            ],
            "connections": {
                "Start": { "main": [[{ "node": "VerifyExp", "type": "main", "index": 0 }]] }
            }
        }));
        let future_opts = ExecutionOptions {
            now_override: Some(now + chrono::Duration::seconds(120)),
            ..ExecutionOptions::default()
        };
        let err = execute_workflow_with_options(&verify_wf, vec![json!({})], &future_opts)
            .expect_err("expired JWT must fail verification");
        assert!(err.to_string().contains("expired"));
    }
}

#[test]
fn expression_helpers_env_vars_luxon_and_data_transforms() {
    let mut env = BTreeMap::new();
    env.insert("APP_STAGE".into(), "production".into());
    let mut vars = BTreeMap::new();
    vars.insert("limit".into(), json!(25));

    let now = Utc
        .with_ymd_and_hms(2026, 3, 10, 14, 15, 0)
        .single()
        .unwrap_or_else(|| panic!("valid date"));
    let meta = ExprRuntimeMeta {
        execution_id: "exec-99".into(),
        execution_mode: "webhook".into(),
        workflow_id: "wf-1".into(),
        workflow_name: "Order Pipeline".into(),
        workflow_active: true,
        run_index: 0,
        env,
        vars,
        now_override: Some(now),
        secrets: None,
    };
    let item = json!({
        "raw": "{\"k\":42}",
        "emptyArr": [],
        "binary": { "file": { "fileName": "inv.pdf" } }
    });
    let nodes = BTreeMap::new();
    let ctx = ExprContext::single(&item, &nodes).with_meta(&meta);

    assert_eq!(
        evaluate_string("={{ $env.APP_STAGE }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!("production")
    );
    assert_eq!(
        evaluate_string("={{ $vars.limit * 2 }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!(50)
    );
    assert_eq!(
        evaluate_string("={{ $execution.id }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!("exec-99")
    );
    assert_eq!(
        evaluate_string("={{ $workflow.name }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!("Order Pipeline")
    );
    assert_eq!(
        evaluate_string("={{ $binary.file.fileName }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!("inv.pdf")
    );
    assert_eq!(
        evaluate_string("={{ $now.plus({ days: 5 }).toFormat('yyyy-MM-dd') }}", &ctx)
            .unwrap_or_else(|e| panic!("{e}")),
        json!("2026-03-15")
    );
    assert_eq!(
        evaluate_string("={{ $today.minus({ days: 1 }).toISO() }}", &ctx)
            .unwrap_or_else(|e| panic!("{e}")),
        json!("2026-03-09T00:00:00.000Z")
    );
    assert_eq!(
        evaluate_string("={{ $json.emptyArr.isEmpty() }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!(true)
    );
    assert_eq!(
        evaluate_string("={{ $json.raw.parseJson().k }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!(42)
    );
    assert_eq!(
        evaluate_string("={{ $json.emptyArr.toJsonString() }}", &ctx)
            .unwrap_or_else(|e| panic!("{e}")),
        json!("[]")
    );
}

#[test]
fn webhook_header_auth_and_hmac_sha256_return_200_and_401() {
    let wf_hdr = parse_wf(json!({
        "id": "wf-hdr",
        "name": "Header Auth Hook",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "secure/hdr",
                    "authentication": "headerAuth",
                    "headerName": "X-Webhook-Token",
                    "headerValue": "tok-secret-999"
                }
            },
            {
                "id": "2",
                "name": "Reply",
                "type": "n8n-nodes-base.respondToWebhook",
                "parameters": {
                    "respondWith": "json",
                    "responseCode": 200,
                    "responseBody": { "ok": true }
                }
            }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Reply", "type": "main", "index": 0 }]] }
        }
    }));

    let wf_hmac = parse_wf(json!({
        "id": "wf-hmac",
        "name": "HMAC Hook",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "secure/hmac",
                    "authentication": "hmacAuth",
                    "hmacSecret": "top-secret-hmac"
                }
            },
            {
                "id": "2",
                "name": "Reply",
                "type": "n8n-nodes-base.respondToWebhook",
                "parameters": {
                    "respondWith": "json",
                    "responseCode": 200,
                    "responseBody": { "verified": true }
                }
            }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Reply", "type": "main", "index": 0 }]] }
        }
    }));

    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        inline_workflows: vec![wf_hdr, wf_hmac],
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let base = server.base_url();

    // Missing header -> 401
    let r1 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/secure/hdr"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: Some(json!({})),
        timeout_ms: 3000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r1.status, 401);

    // Valid header -> 200
    let mut h_ok = BTreeMap::new();
    h_ok.insert("X-Webhook-Token".into(), "tok-secret-999".into());
    let r2 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/secure/hdr"),
        headers: h_ok,
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: Some(json!({})),
        timeout_ms: 3000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r2.status, 200);

    // Valid HMAC-SHA256 -> 200; Invalid -> 401
    let body = r#"{"event":"order.created","id":7}"#;
    let sig = compute_hmac_sha256_hex(b"top-secret-hmac", body.as_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    let mut h_sig = BTreeMap::new();
    h_sig.insert("X-Hub-Signature-256".into(), format!("sha256={sig}"));
    let r3 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/secure/hmac"),
        headers: h_sig,
        query: BTreeMap::new(),
        body: Some(body.into()),
        body_json: None,
        timeout_ms: 3000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r3.status, 200);
    assert_eq!(r3.body_json, json!({"verified": true}));

    let mut h_bad = BTreeMap::new();
    h_bad.insert("X-Hub-Signature-256".into(), "sha256=deadbeef".into());
    let r4 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/secure/hmac"),
        headers: h_bad,
        query: BTreeMap::new(),
        body: Some(body.into()),
        body_json: None,
        timeout_ms: 3000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r4.status, 401);

    server.shutdown();
}

#[test]
fn cron_scheduler_deterministic_tick_and_schedules_api() {
    let wf = parse_wf(json!({
        "id": "wf-cron-15",
        "name": "Every 15m Job",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Tick",
                "type": "n8n-nodes-base.scheduleTrigger",
                "parameters": { "cronExpression": "*/15 * * * *" }
            },
            {
                "id": "2",
                "name": "Noop",
                "type": "n8n-nodes-base.noOp",
                "parameters": {}
            }
        ],
        "connections": {
            "Tick": { "main": [[{ "node": "Noop", "type": "main", "index": 0 }]] }
        }
    }));

    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        inline_workflows: vec![wf],
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(server.registered_schedules().len(), 1);
    let t_match = Utc
        .with_ymd_and_hms(2026, 6, 1, 10, 30, 0)
        .single()
        .unwrap_or_else(|| panic!("valid date"));
    let t_miss = Utc
        .with_ymd_and_hms(2026, 6, 1, 10, 31, 0)
        .single()
        .unwrap_or_else(|| panic!("valid date"));

    let dry = server
        .run_cron_tick_at(t_match, true)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(dry.triggered_workflows, vec!["wf-cron-15"]);
    assert!(dry.execution_ids.is_empty());

    let live = server
        .run_cron_tick_at(t_match, false)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(live.triggered_workflows, vec!["wf-cron-15"]);
    assert_eq!(live.execution_ids.len(), 1);

    let miss = server
        .run_cron_tick_at(t_miss, false)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(miss.triggered_workflows.is_empty());

    // Verify /api/v1/schedules endpoint
    let resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/schedules", server.base_url()),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 3000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.body_json["data"][0]["workflow_id"],
        json!("wf-cron-15")
    );

    server.shutdown();
}

#[test]
fn markdown_malformed_hash_lines_never_hang_regression() {
    // Regression test: lines starting with `#` not followed by a space previously triggered
    // an infinite loop in `markdown_to_html` because the paragraph accumulator broke on
    // `pt.starts_with('#')` without advancing the line index.
    let nasty_inputs = [
        "#",
        "##",
        "#hashtag",
        "####### seven hashes",
        "intro\n#no-space\noutro",
        "***\n#tag\n___\n>\n#another",
        &format!("{}x{}", "**".repeat(64), "**".repeat(64)),
        &format!("{}x{}", "[".repeat(64), "](u)".repeat(64)),
    ];
    for input in nasty_inputs {
        let html = markdown_to_html(input);
        let _ = html_to_markdown(&html);
    }
    assert_eq!(markdown_to_html("#"), "<p>#</p>");
    assert_eq!(markdown_to_html("#hashtag"), "<p>#hashtag</p>");
    assert_eq!(markdown_to_html("####### seven"), "<p>####### seven</p>");
    assert_eq!(
        markdown_to_html("intro\n#no-space\n# Real Heading"),
        "<p>intro #no-space</p>\n<h1>Real Heading</h1>"
    );

    // Also verify UTF-8 preservation inside quoted SQL literals/identifiers
    assert_eq!(
        rewrite_postgres_placeholders(
            "SELECT 'café $1' AS \"libellé\"\"$2\" FROM t WHERE id = $1 AND tag = $2"
        ),
        "SELECT 'café $1' AS \"libellé\"\"$2\" FROM t WHERE id = ?1 AND tag = ?2"
    );
}

#[test]
fn decompression_bomb_hard_16mib_cap_rejects_gzip_and_zip_bombs() {
    assert_eq!(MAX_DECOMPRESSED_BYTES, 16 * 1024 * 1024);

    // 17 MiB of zeroes compresses to ~17 KB (< 32 KB) in both gzip and PKZIP
    let oversized = vec![0u8; MAX_DECOMPRESSED_BYTES + 1024 * 1024];
    let gz_bomb = gzip_bytes(&oversized, "bomb-prep").unwrap_or_else(|e| panic!("{e}"));
    assert!(
        gz_bomb.len() < 64 * 1024,
        "expected compact gzip bomb (<64KB), got {} bytes",
        gz_bomb.len()
    );
    let gz_err = gunzip_bytes(&gz_bomb, "Decompress").expect_err("gzip bomb must be rejected");
    assert!(
        gz_err.to_string().contains("byte limit"),
        "unexpected gzip bomb error: {gz_err}"
    );

    // Single-entry ZIP bomb
    let zip_bomb = zip_entries(&[("bomb.bin".to_string(), oversized)], "bomb-prep")
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        zip_bomb.len() < 64 * 1024,
        "expected compact zip bomb (<64KB), got {} bytes",
        zip_bomb.len()
    );
    let zip_err = unzip_bytes(&zip_bomb, "Decompress").expect_err("zip bomb must be rejected");
    assert!(
        zip_err.to_string().contains("byte limit"),
        "unexpected zip bomb error: {zip_err}"
    );

    // Multi-entry cumulative ZIP bomb (2 x 9 MiB = 18 MiB > 16 MiB cap)
    let chunk = vec![0u8; 9 * 1024 * 1024];
    let multi_zip_bomb = zip_entries(
        &[
            ("part1.bin".to_string(), chunk.clone()),
            ("part2.bin".to_string(), chunk),
        ],
        "bomb-prep",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let multi_err = unzip_bytes(&multi_zip_bomb, "Decompress")
        .expect_err("multi-entry zip bomb must be rejected");
    assert!(
        multi_err.to_string().contains("byte limit"),
        "unexpected multi-entry zip bomb error: {multi_err}"
    );

    // End-to-end through `n8n-nodes-base.compression` decompress node
    let wf = parse_wf(json!({
        "name": "Zip Bomb Guard Workflow",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Unpack",
                "type": "n8n-nodes-base.compression",
                "parameters": {
                    "operation": "decompress",
                    "binaryPropertyName": "archive"
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "Unpack", "type": "main", "index": 0 }]] }
        }
    }));
    let bomb_item = json!({
        "binary": {
            "archive": make_binary_entry(&zip_bomb, "application/zip", "bomb.zip")
        }
    });
    let node_err =
        execute_workflow(&wf, vec![bomb_item]).expect_err("compression node must reject zip bomb");
    assert!(
        node_err.to_string().contains("byte limit"),
        "unexpected node zip bomb error: {node_err}"
    );
}

#[test]
fn jwt_rejects_algorithm_confusion_and_constant_time_eq_works() {
    assert!(constant_time_eq(b"abcdef", b"abcdef"));
    assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
    assert!(!constant_time_eq(b"abcdef", b"abcde"));

    // Sign with HS512, attempt to verify with a node pinned to HS256 -> must fail
    let wf = parse_wf(json!({
        "name": "JWT Alg Pinning",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Sign512",
                "type": "n8n-nodes-base.jwt",
                "parameters": {
                    "operation": "sign",
                    "algorithm": "HS512",
                    "secret": "shared-secret",
                    "claimsJson": { "sub": "u1" }
                }
            },
            {
                "id": "3",
                "name": "Verify256",
                "type": "n8n-nodes-base.jwt",
                "parameters": {
                    "operation": "verify",
                    "algorithm": "HS256",
                    "secret": "shared-secret",
                    "token": "={{ $json.token }}"
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "Sign512", "type": "main", "index": 0 }]] },
            "Sign512": { "main": [[{ "node": "Verify256", "type": "main", "index": 0 }]] }
        }
    }));
    let err =
        execute_workflow(&wf, vec![json!({})]).expect_err("HS256 verifier must reject HS512 token");
    assert!(err.to_string().contains("algorithm mismatch"));
}

proptest! {
    #[test]
    fn proptest_gzip_and_zip_roundtrip_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let gz = gzip_bytes(&data, "prop").unwrap_or_else(|e| panic!("{e}"));
        let ungz = gunzip_bytes(&gz, "prop").unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(&ungz, &data);

        let zip = zip_entries(&[("payload.bin".to_string(), data.clone())], "prop")
            .unwrap_or_else(|e| panic!("{e}"));
        let entries = unzip_bytes(&zip, "prop").unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(entries.len(), 1);
        prop_assert_eq!(&entries[0].0, "payload.bin");
        prop_assert_eq!(&entries[0].1, &data);
    }

    #[test]
    fn proptest_corrupted_archives_never_panic(garbage in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = gunzip_bytes(&garbage, "prop");
        let _ = unzip_bytes(&garbage, "prop");
    }

    #[test]
    fn proptest_sql_injection_payloads_stored_verbatim(evil in "[a-zA-Z0-9 ';\\-\\$:\\(\\)\\*\"=]{0,120}") {
        let wf = parse_wf(json!({
            "name": "SQL Injection Prop",
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "Insert",
                    "type": "n8n-nodes-base.sqlite",
                    "parameters": {
                        "operation": "executeQuery",
                        "setupQueries": ["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)"],
                        "query": "INSERT INTO notes (id, body) VALUES ($1, $2)",
                        "options": { "queryReplacement": [1, "={{ $json.body }}"] }
                    }
                },
                {
                    "id": "3",
                    "name": "Read",
                    "type": "n8n-nodes-base.sqlite",
                    "parameters": {
                        "operation": "executeQuery",
                        "query": "SELECT id, body FROM notes WHERE id = $1",
                        "options": { "queryReplacement": [1] }
                    }
                }
            ],
            "connections": {
                "Start": { "main": [[{ "node": "Insert", "type": "main", "index": 0 }]] },
                "Insert": { "main": [[{ "node": "Read", "type": "main", "index": 0 }]] }
            }
        }));
        let res = execute_workflow(&wf, vec![json!({"body": evil})])
            .unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(&res.node_outputs["Read"][0][0]["body"], &Value::String(evil));
    }

    #[test]
    fn proptest_markdown_and_postgres_url_never_panic(s in "\\PC{0,256}") {
        let html = markdown_to_html(&s);
        let _ = html_to_markdown(&html);
        let _ = parse_postgres_url(&s);
        let _ = rewrite_postgres_placeholders(&s);
    }
}
