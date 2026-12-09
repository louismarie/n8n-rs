use n8n_rs_core::{
    compute_wait_resume_token, execute_http_request, execute_http_request_with_policy,
    execute_workflow, execute_workflow_with_options, redact_credential_secrets,
    redact_postgres_url, rewrite_named_params_to_pg, ssrf_block_reason, CredentialCipher,
    EngineError, ExecutionOptions, ExecutionQueue, HttpRequestSpec, HttpSecurityPolicy,
    QueueConfig, ServerConfig, Storage, WebhookServer, Workflow,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn parse_wf(v: Value) -> Workflow {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

#[test]
fn ssrf_guard_blocks_private_loopback_metadata_ipv6_and_obfuscated_hosts() {
    let policy = HttpSecurityPolicy::strict();

    let blocked_urls = [
        "http://127.0.0.1:8080/secret",
        "http://127.12.34.56/admin",
        "http://localhost:5678/healthz",
        "http://169.254.169.254/latest/meta-data/iam/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.1/internal",
        "http://172.16.5.9/internal",
        "http://192.168.1.1/router",
        "http://[::1]:5678/healthz",
        "http://[fc00::1]/ula",
        "http://[fe80::1]/link-local",
        "http://[::ffff:169.254.169.254]/mapped-metadata",
        "http://2130706433/decimal-loopback",
        "http://0x7f000001/hex-loopback",
    ];

    for url in blocked_urls {
        let spec = HttpRequestSpec {
            method: "GET".into(),
            url: url.into(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body: None,
            body_json: None,
            timeout_ms: 1_000,
        };
        let err = execute_http_request_with_policy(&spec, &policy)
            .expect_err(&format!("expected SSRF block for {url}"));
        assert!(
            matches!(err, EngineError::SsrfBlocked { .. }),
            "expected SsrfBlocked for {url}, got: {err:?}"
        );
    }

    // Globally routable IPv4/IPv6 should be allowed by IP classifier
    assert!(ssrf_block_reason(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).is_none());
    assert!(ssrf_block_reason(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).is_none());
    assert!(
        ssrf_block_reason(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1))).is_none()
    );
    assert!(ssrf_block_reason(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_some());
}

#[test]
fn ssrf_redirect_to_metadata_and_response_byte_cap_are_blocked() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();

    let server_handle = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with("GET /redir") {
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            } else {
                let body = "Z".repeat(4096);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            let _ = stream.flush();
        }
    });

    let mut policy = HttpSecurityPolicy::strict_with_localhost();
    policy.max_response_bytes = 512;

    // 1. Redirect to metadata must be blocked even though 127.0.0.1 is allowlisted!
    let redir_err = execute_http_request_with_policy(
        &HttpRequestSpec {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{port}/redir"),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body: None,
            body_json: None,
            timeout_ms: 2_000,
        },
        &policy,
    )
    .expect_err("redirect to 169.254.169.254 must be blocked");
    assert!(
        matches!(redir_err, EngineError::SsrfBlocked { .. }),
        "expected SsrfBlocked on redirect, got {redir_err:?}"
    );

    // 2. Oversized response must hit HttpResponseLimitExceeded cleanly
    let cap_err = execute_http_request_with_policy(
        &HttpRequestSpec {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{port}/big"),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body: None,
            body_json: None,
            timeout_ms: 2_000,
        },
        &policy,
    )
    .expect_err("4096-byte response must exceed 512-byte cap");
    assert!(
        matches!(
            cap_err,
            EngineError::HttpResponseLimitExceeded { max_bytes: 512 }
        ),
        "expected HttpResponseLimitExceeded(512), got {cap_err:?}"
    );

    let _ = server_handle.join();
}

#[test]
fn code_sandbox_torture_blocks_proto_pollution_oom_and_regex_bombs() {
    // 1. Prototype pollution
    let proto_wf = parse_wf(json!({
        "name": "Proto Torture",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Code",
                "type": "n8n-nodes-base.code",
                "parameters": {
                    "jsCode": "const a = {}; a.__proto__ = { polluted: 1 }; a.constructor = { prototype: { polluted: 2 } }; const parsed = JSON.parse('{\"__proto__\":{\"isAdmin\":true},\"ok\":1}'); const merged = Object.assign({}, parsed); const b = {}; return [{ json: { ok: merged.ok, admin: merged.isAdmin ?? false, polluted: b.polluted ?? false, hasProto: Object.hasOwn(merged, '__proto__') } }];"
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Code", "type": "main", "index": 0 }]] } }
    }));
    let res = execute_workflow(&proto_wf, vec![json!({})]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["Code"][0][0],
        json!({ "ok": 1, "admin": false, "polluted": false, "hasProto": false })
    );

    // 2. Giant repeat() OOM attack
    let repeat_wf = parse_wf(json!({
        "name": "Repeat OOM",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Code",
                "type": "n8n-nodes-base.code",
                "parameters": { "jsCode": "return [{ json: { s: 'A'.repeat(100000000) } }];" }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Code", "type": "main", "index": 0 }]] } }
    }));
    let err = execute_workflow(&repeat_wf, vec![json!({})]).expect_err("repeat OOM must fail");
    assert!(matches!(err, EngineError::CodeSandboxMemoryExceeded { .. }));

    // 3. Giant padStart() OOM attack
    let pad_wf = parse_wf(json!({
        "name": "PadStart OOM",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Code",
                "type": "n8n-nodes-base.code",
                "parameters": { "jsCode": "return [{ json: { s: 'x'.padStart(999999999, 'y') } }];" }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Code", "type": "main", "index": 0 }]] } }
    }));
    let pad_err = execute_workflow(&pad_wf, vec![json!({})]).expect_err("padStart OOM must fail");
    assert!(matches!(
        pad_err,
        EngineError::CodeSandboxMemoryExceeded { .. }
    ));

    // 4. Giant regex compilation bomb (`a{1000}{1000}`) rejected cleanly
    let regex_bomb_wf = parse_wf(json!({
        "name": "Regex Size Bomb",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Code",
                "type": "n8n-nodes-base.code",
                "parameters": { "jsCode": "const re = new RegExp('a{1000}{1000}'); return [{ json: { m: re.test('aaa') } }];" }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Code", "type": "main", "index": 0 }]] } }
    }));
    let re_err = execute_workflow(&regex_bomb_wf, vec![json!({})])
        .expect_err("giant regex compilation bomb must be rejected");
    assert!(matches!(re_err, EngineError::CodeSandbox { .. }));
}

#[test]
fn credential_key_rotation_is_atomic_and_prevents_secret_leaks() {
    let storage = Storage::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
    let old_key =
        CredentialCipher::from_passphrase("old-key-alpha").unwrap_or_else(|e| panic!("{e}"));
    let wrong_key =
        CredentialCipher::from_passphrase("wrong-key").unwrap_or_else(|e| panic!("{e}"));
    let new_key =
        CredentialCipher::from_passphrase("new-key-beta").unwrap_or_else(|e| panic!("{e}"));

    let secret_token = "tok_live_ultra_sensitive_99887766";
    let secret_pw = "pg_live_ultra_secret_password_4455";

    storage
        .save_credential(
            &old_key,
            "c1",
            "Bearer API",
            "httpBearerAuth",
            &json!({ "token": secret_token }),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    storage
        .save_credential(
            &old_key,
            "c2",
            "Postgres Prod",
            "postgres",
            &json!({ "connectionString": format!("postgres://admin:{secret_pw}@127.0.0.1:1/prod") }),
        )
        .unwrap_or_else(|e| panic!("{e}"));

    // Rotation with wrong old key must fail AND roll back leaving old_key intact
    assert!(storage.rotate_credential_key(&wrong_key, &new_key).is_err());
    assert!(storage
        .load_credential(&old_key, "c1")
        .unwrap_or(None)
        .is_some());

    // Valid rotation re-encrypts all 2 credentials
    let rotated = storage
        .rotate_credential_key(&old_key, &new_key)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rotated, 2);
    assert!(storage.load_credential(&old_key, "c1").is_err());

    let loaded = storage
        .load_all_credentials(&new_key)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(loaded["c1"].data["token"], json!(secret_token));

    // Secret redaction helper scrubs both token and Postgres URL password
    let noisy = format!(
        "request failed with Bearer {secret_token} against postgres://admin:{secret_pw}@db:5432/prod"
    );
    let scrubbed = redact_credential_secrets(&noisy, &loaded);
    assert!(!scrubbed.contains(secret_token));
    assert!(!scrubbed.contains(secret_pw));
    assert!(scrubbed.contains("[REDACTED]"));
}

#[test]
fn execution_queue_bounded_concurrency_cancel_and_failed_node_retry() {
    let wf = parse_wf(json!({
        "id": "wf-q-test",
        "name": "Queue Test Workflow",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Step1",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            { "name": "step1", "value": "ok", "type": "string" }
                        ]
                    }
                }
            },
            {
                "id": "3",
                "name": "FlakyStep",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "mode": "raw",
                    "jsonOutput": "={{ $vars.should_fail ? '{broken' : '{\"step2\":\"recovered\"}' }}"
                }
            },
            {
                "id": "4",
                "name": "FinalStep",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "keepOnlySet": true,
                    "assignments": {
                        "assignments": [
                            { "name": "s1", "value": "={{ $node[\"Step1\"].json.step1 }}", "type": "string" },
                            { "name": "s2", "value": "={{ $json.step2 }}", "type": "string" }
                        ]
                    }
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "Step1", "type": "main", "index": 0 }]] },
            "Step1": { "main": [[{ "node": "FlakyStep", "type": "main", "index": 0 }]] },
            "FlakyStep": { "main": [[{ "node": "FinalStep", "type": "main", "index": 0 }]] }
        }
    }));

    let storage = Arc::new(Mutex::new(
        Storage::open_in_memory().unwrap_or_else(|e| panic!("{e}")),
    ));
    let mut wfs = BTreeMap::new();
    wfs.insert("wf-q-test".to_string(), wf);

    let queue = ExecutionQueue::start(
        Arc::clone(&storage),
        wfs,
        QueueConfig {
            max_concurrency: 2,
            max_queue_depth: 32,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));

    // 1. Enqueue 6 concurrent successful jobs and verify peak_concurrency <= 2
    let mut ids = Vec::new();
    for i in 0..6 {
        let mut opts = ExecutionOptions::default();
        opts.vars.insert("should_fail".into(), Value::Bool(false));
        let eid = queue
            .enqueue("wf-q-test", "queue", vec![json!({ "i": i })], opts)
            .unwrap_or_else(|e| panic!("{e}"));
        ids.push(eid);
    }
    for eid in &ids {
        let rec = queue
            .wait_for_execution(eid, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rec.status, "success");
    }
    assert!(queue.peak_concurrency() <= 2);

    // 2. Enqueue failing job -> inspect failed_node -> retry strictly from failed_node
    let mut fail_opts = ExecutionOptions::default();
    fail_opts
        .vars
        .insert("should_fail".into(), Value::Bool(true));
    let failed_id = queue
        .enqueue("wf-q-test", "queue", vec![json!({ "i": 99 })], fail_opts)
        .unwrap_or_else(|e| panic!("{e}"));
    let failed_rec = queue
        .wait_for_execution(&failed_id, Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(failed_rec.status, "error");
    assert_eq!(failed_rec.failed_node.as_deref(), Some("FlakyStep"));

    let mut retry_opts = ExecutionOptions::default();
    retry_opts
        .vars
        .insert("should_fail".into(), Value::Bool(false));
    let retry_id = queue
        .retry(&failed_id, Some(retry_opts))
        .unwrap_or_else(|e| panic!("{e}"));
    let retry_rec = queue
        .wait_for_execution(&retry_id, Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(retry_rec.status, "success");
    assert_eq!(
        retry_rec.parent_execution_id.as_deref(),
        Some(failed_id.as_str())
    );
    assert_eq!(
        retry_rec.node_outputs["FinalStep"],
        json!([[{ "s1": "ok", "s2": "recovered" }]])
    );
    let trace_nodes: Vec<&str> = retry_rec
        .trace
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|t| t.get("node_name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(trace_nodes, vec!["FlakyStep", "FinalStep"]);

    // 3. Cancellation transition in SQLite (`queued` -> `canceled`)
    let canceled_id = {
        let g = storage.lock().unwrap_or_else(|e| panic!("{e}"));
        g.enqueue_execution("wf-q-test", "Queue Test Workflow", "queue", &[], None)
            .unwrap_or_else(|e| panic!("{e}"))
    };
    assert!(queue.cancel(&canceled_id).unwrap_or(false));
    let canceled_rec = queue
        .get_execution(&canceled_id)
        .unwrap_or(None)
        .unwrap_or_else(|| panic!("missing canceled record"));
    assert_eq!(canceled_rec.status, "canceled");

    queue.shutdown();
}

#[test]
fn subworkflow_cycle_ab_and_wait_resume_token_semantics() {
    // 1. Strict self-cycle rejection when strict_subworkflow_cycle_guard = true
    let self_wf = parse_wf(json!({
        "id": "wf-self",
        "name": "Self Loop",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            { "id": "2", "name": "CallSelf", "type": "n8n-nodes-base.executeWorkflow", "parameters": { "workflowId": "wf-self" } }
        ],
        "connections": { "Start": { "main": [[{ "node": "CallSelf", "type": "main", "index": 0 }]] } }
    }));
    let mut opts = ExecutionOptions {
        strict_subworkflow_cycle_guard: true,
        ..ExecutionOptions::default()
    };
    opts.sub_workflows.insert("wf-self".into(), self_wf.clone());
    let err = execute_workflow_with_options(&self_wf, vec![json!({})], &opts)
        .expect_err("strict cycle guard must reject A -> A");
    assert!(matches!(err, EngineError::SubworkflowCycleDetected { .. }));

    // 2. Wait resume-webhook token determinism + live WebhookServer resume
    let tok1 = compute_wait_resume_token("exec-123", "WaitNode", "approve");
    let tok2 = compute_wait_resume_token("exec-123", "WaitNode", "approve");
    assert_eq!(tok1, tok2);
    assert_eq!(tok1.len(), 24);

    let wait_wf = parse_wf(json!({
        "id": "wf-wait-unit",
        "name": "Wait Resume Unit",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": { "httpMethod": "POST", "path": "wait-demo" } },
            { "id": "2", "name": "Pause", "type": "n8n-nodes-base.wait", "parameters": { "resume": "webhook" } },
            { "id": "3", "name": "Done", "type": "n8n-nodes-base.set", "parameters": { "keepOnlySet": true, "assignments": { "assignments": [{ "name": "decision", "value": "={{ $json.webhookData.decision }}", "type": "string" }] } } }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Pause", "type": "main", "index": 0 }]] },
            "Pause": { "main": [[{ "node": "Done", "type": "main", "index": 0 }]] }
        }
    }));

    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        inline_workflows: vec![wait_wf],
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let base = server.base_url();

    let start_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/wait-demo"),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: Some(r#"{"order":1}"#.into()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(start_resp.status, 202);
    let resume_url = start_resp.body_json["resumeUrl"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(resume_url.starts_with("/webhook-waiting/"));

    let resume_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}{resume_url}"),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: Some(r#"{"decision":"approved"}"#.into()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(resume_resp.status, 200);
    assert_eq!(resume_resp.body_json, json!({ "decision": "approved" }));
    server.shutdown();
}

#[test]
fn postgres_url_redaction_and_named_param_rewriting_preserve_casts_and_literals() {
    let redacted = redact_postgres_url("postgres://alice:TopSecret123!@db.internal:5432/prod");
    assert_eq!(
        redacted,
        "postgres://alice:[REDACTED]@db.internal:5432/prod"
    );
    assert!(!redacted.contains("TopSecret123!"));

    let mut named = BTreeMap::new();
    named.insert("st".into(), json!("paid"));
    named.insert("min_amt".into(), json!(100));
    let (rewritten, vals) = rewrite_named_params_to_pg(
        "SELECT ':st' AS lit, amount::int FROM orders WHERE status = :st AND amount >= :min_amt AND prev_status != :st",
        &named,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        rewritten,
        "SELECT ':st' AS lit, amount::int FROM orders WHERE status = $1 AND amount >= $2 AND prev_status != $1"
    );
    assert_eq!(vals, vec![json!("paid"), json!(100)]);
}

proptest! {
    #[test]
    fn proptest_ssrf_private_ipv4_ranges_always_blocked(
        b in any::<u8>(),
        c in any::<u8>(),
        d in any::<u8>(),
        b172 in 16u8..=31u8,
    ) {
        prop_assert!(ssrf_block_reason(IpAddr::V4(Ipv4Addr::new(10, b, c, d))).is_some());
        prop_assert!(ssrf_block_reason(IpAddr::V4(Ipv4Addr::new(127, b, c, d))).is_some());
        prop_assert!(ssrf_block_reason(IpAddr::V4(Ipv4Addr::new(169, 254, c, d))).is_some());
        prop_assert!(ssrf_block_reason(IpAddr::V4(Ipv4Addr::new(172, b172, c, d))).is_some());
        prop_assert!(ssrf_block_reason(IpAddr::V4(Ipv4Addr::new(192, 168, c, d))).is_some());
        prop_assert!(ssrf_block_reason(IpAddr::V4(Ipv4Addr::new(0, b, c, d))).is_some());
    }

    #[test]
    fn proptest_code_sandbox_adversarial_scripts_never_panic_or_oom(
        repeat_n in 0usize..20_000_000usize,
        key in prop_oneof![Just("__proto__"), Just("constructor"), Just("prototype"), Just("safeKey")],
    ) {
        let code = format!(
            "const o = {{}}; o['{key}'] = 'val'; const s = 'x'.repeat({repeat_n}); return [{{ json: {{ len: s.length }} }}];"
        );
        let wf = parse_wf(json!({
            "name": "Proptest Sandbox",
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                { "id": "2", "name": "Code", "type": "n8n-nodes-base.code", "parameters": { "jsCode": code } }
            ],
            "connections": { "Start": { "main": [[{ "node": "Code", "type": "main", "index": 0 }]] } }
        }));
        let res = execute_workflow(&wf, vec![json!({})]);
        if repeat_n > 1024 * 1024 {
            prop_assert!(res.is_err());
        } else {
            prop_assert!(res.is_ok());
        }
    }
}
