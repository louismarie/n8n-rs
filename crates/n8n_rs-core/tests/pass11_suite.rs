use chrono::{DateTime, TimeZone, Utc};
use n8n_rs_core::{
    execute_http_request, execute_workflow_with_options, format_sse_frame, parse_sse_frames,
    redact_stream_event, verify_aws_v4_authorization, ApiKeySpec, AwsSecretsManagerConfig,
    CredentialCipher, CredentialRecord, CronSchedule, EnvSecretsConfig, ExecutionEventBus,
    ExecutionOptions, ExecutionStreamEvent, HttpRequestSpec, HttpSecurityPolicy,
    LocalTimeResolution, MisfirePolicy, ScheduleTimezone, SecretsConfig, SecretsManager,
    ServerConfig, Storage, TenantRole, VaultKv2Config, WebhookServer, Workflow, DEFAULT_TENANT_ID,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn allow_loopback_policy() -> HttpSecurityPolicy {
    HttpSecurityPolicy {
        ssrf_protection: false,
        ..HttpSecurityPolicy::default()
    }
}

struct MockVaultAwsServer {
    base_url: String,
    request_count: Arc<AtomicUsize>,
    captured_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockVaultAwsServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, &BTreeMap<String, String>, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");
        let _ = listener.set_nonblocking(true);
        let request_count = Arc::new(AtomicUsize::new(0));
        let captured_headers = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let rc_bg = Arc::clone(&request_count);
        let ch_bg = Arc::clone(&captured_headers);
        let sd_bg = Arc::clone(&shutdown);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !sd_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        while let Ok(n) = stream.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&buf[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos);
                                    let head = String::from_utf8_lossy(&raw[..pos]);
                                    for line in head.split("\r\n") {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                content_len =
                                                    v.trim().parse::<usize>().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(hend) = header_end {
                                if raw.len() >= hend + 4 + content_len {
                                    break;
                                }
                            }
                        }
                        let hend = header_end.unwrap_or(raw.len());
                        let head_str = String::from_utf8_lossy(&raw[..hend]).to_string();
                        let body_start = (hend + 4).min(raw.len());
                        let body_str = String::from_utf8_lossy(&raw[body_start..]).to_string();
                        let mut lines = head_str.lines();
                        let first = lines.next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("GET").to_string();
                        let path = parts.next().unwrap_or("/").to_string();
                        let mut hdrs = BTreeMap::new();
                        for l in lines {
                            if let Some((k, v)) = l.split_once(':') {
                                hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                            }
                        }
                        rc_bg.fetch_add(1, Ordering::SeqCst);
                        if let Ok(mut g) = ch_bg.lock() {
                            g.push(hdrs.clone());
                        }
                        let (status, resp_body) = handler(&method, &path, &hdrs, &body_str);
                        let reason = if status == 200 { "OK" } else { "Error" };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            request_count,
            captured_headers,
            shutdown,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }
}

impl Drop for MockVaultAwsServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn sse_execution_stream_resume_redaction_and_tenant_isolation() {
    let api_key_a = "n8n_api_sse_tenant_a_key";
    let api_key_b = "n8n_api_sse_tenant_b_key";
    let bearer_secret = "bearer_live_secret_token_994411";

    let wf: Workflow = serde_json::from_value(json!({
        "id": "wf-sse-demo",
        "name": "SSE Stream Workflow",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"httpMethod": "POST", "path": "sse-run"}
            },
            {
                "id": "2",
                "name": "Transform",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            {"id": "a1", "name": "orderId", "value": "={{ $json.body.orderId }}", "type": "string"},
                            {"id": "a2", "name": "status", "value": "processed", "type": "string"}
                        ]
                    }
                }
            },
            {
                "id": "3",
                "name": "Reply",
                "type": "n8n-nodes-base.respondToWebhook",
                "parameters": {
                    "respondWith": "json",
                    "responseCode": 200,
                    "responseBody": "={{ { ok: true, orderId: $json.orderId } }}"
                }
            }
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Transform", "type": "main", "index": 0}]]},
            "Transform": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    }))
    .expect("valid wf");

    let mut tenant_wfs = BTreeMap::new();
    tenant_wfs.insert("tenant-a".to_string(), vec![wf]);

    let srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        tenant_workflows: tenant_wfs,
        api_keys: vec![
            ApiKeySpec {
                key: api_key_a.to_string(),
                tenant_id: "tenant-a".to_string(),
                role: TenantRole::Admin,
                subject: "a-admin".to_string(),
                scopes: vec![],
            },
            ApiKeySpec {
                key: api_key_b.to_string(),
                tenant_id: "tenant-b".to_string(),
                role: TenantRole::Admin,
                subject: "b-admin".to_string(),
                scopes: vec![],
            },
        ],
        encryption_key: Some("sse-test-enc-key".to_string()),
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .expect("start server");

    srv.save_credential_for_tenant(
        "tenant-a",
        "cred-sse-1",
        "SSE Secret",
        "httpBearerAuth",
        &json!({"token": bearer_secret}),
    )
    .expect("save cred");

    // 1. Trigger webhook with sensitive Authorization header
    let mut wh_hdrs = BTreeMap::new();
    wh_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    wh_hdrs.insert(
        "Authorization".to_string(),
        format!("Bearer {bearer_secret}"),
    );
    let wh_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/t/tenant-a/sse-run", srv.base_url()),
        headers: wh_hdrs,
        query: BTreeMap::new(),
        body: Some(json!({"orderId": "ORD-SSE-77"}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("webhook call");
    assert_eq!(wh_resp.status, 200);
    let exec_id = wh_resp
        .headers
        .get("x-execution-id")
        .cloned()
        .expect("X-Execution-Id header");

    // 2. Stream full SSE event log
    let mut hdrs_a = BTreeMap::new();
    hdrs_a.insert("X-N8N-API-KEY".to_string(), api_key_a.to_string());
    let sse_full = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/executions/{exec_id}/stream", srv.base_url()),
        headers: hdrs_a.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("sse full stream");
    assert_eq!(sse_full.status, 200);
    assert!(sse_full
        .headers
        .get("content-type")
        .map(|s| s.starts_with("text/event-stream"))
        .unwrap_or(false));
    assert!(!sse_full.body_text.contains(bearer_secret));

    let frames = parse_sse_frames(&sse_full.body_text);
    // execution.started + 3*(node.started + node.finished) + execution.finished = 8 frames
    assert_eq!(frames.len(), 8);
    assert_eq!(frames[0].event.as_deref(), Some("execution.started"));
    assert_eq!(frames[0].id, Some(1));
    assert_eq!(frames[1].event.as_deref(), Some("node.started"));
    assert_eq!(frames[2].event.as_deref(), Some("node.finished"));
    assert_eq!(
        frames.last().and_then(|f| f.event.as_deref()),
        Some("execution.finished")
    );
    assert_eq!(frames.last().and_then(|f| f.id), Some(8));

    // 3. Resume SSE stream using `Last-Event-ID: 5` -> strictly events 6, 7, 8
    let mut hdrs_resume = hdrs_a.clone();
    hdrs_resume.insert("Last-Event-ID".to_string(), "5".to_string());
    let sse_resume = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/executions/{exec_id}/stream", srv.base_url()),
        headers: hdrs_resume,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("sse resume");
    assert_eq!(sse_resume.status, 200);
    let resumed_frames = parse_sse_frames(&sse_resume.body_text);
    assert_eq!(resumed_frames.len(), 3);
    assert_eq!(resumed_frames[0].id, Some(6));
    assert_eq!(resumed_frames[1].id, Some(7));
    assert_eq!(resumed_frames[2].id, Some(8));
    assert_eq!(
        resumed_frames[2].event.as_deref(),
        Some("execution.finished")
    );

    // 4. Cross-tenant isolation: tenant-b MUST get 404
    let mut hdrs_b = BTreeMap::new();
    hdrs_b.insert("X-N8N-API-KEY".to_string(), api_key_b.to_string());
    let cross_resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/executions/{exec_id}/stream", srv.base_url()),
        headers: hdrs_b,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("cross-tenant sse");
    assert_eq!(cross_resp.status, 404);

    // 5. Real-time in-flight streaming: publish live events from a background thread while client streams
    let bus = srv.event_bus();
    let live_exec = "exec-live-inflight-1";
    let empty_creds = BTreeMap::new();
    bus.publish(
        "tenant-a",
        live_exec,
        "wf-sse-demo",
        "SSE Stream Workflow",
        "execution.started",
        json!({"status": "running"}),
        &empty_creds,
        None,
    );
    let bus_bg = Arc::clone(&bus);
    let bg_pub = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        bus_bg.publish(
            "tenant-a",
            live_exec,
            "wf-sse-demo",
            "SSE Stream Workflow",
            "node.started",
            json!({"nodeName": "SlowStep", "authorization": format!("Bearer {bearer_secret}")}),
            &BTreeMap::new(),
            None,
        );
        thread::sleep(Duration::from_millis(60));
        bus_bg.publish(
            "tenant-a",
            live_exec,
            "wf-sse-demo",
            "SSE Stream Workflow",
            "execution.finished",
            json!({"status": "success"}),
            &BTreeMap::new(),
            None,
        );
    });
    let live_stream_resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/executions/{live_exec}/stream", srv.base_url()),
        headers: hdrs_a,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("live in-flight sse");
    let _ = bg_pub.join();
    assert_eq!(live_stream_resp.status, 200);
    assert!(!live_stream_resp.body_text.contains(bearer_secret));
    let live_frames = parse_sse_frames(&live_stream_resp.body_text);
    assert_eq!(live_frames.len(), 3);
    assert_eq!(live_frames[0].event.as_deref(), Some("execution.started"));
    assert_eq!(live_frames[1].event.as_deref(), Some("node.started"));
    assert_eq!(live_frames[2].event.as_deref(), Some("execution.finished"));

    srv.shutdown();
}

#[test]
fn webhook_capture_redaction_and_replay_against_updated_workflow() {
    let wf_v1: Workflow = serde_json::from_value(json!({
        "id": "wf-wh-replay",
        "name": "Orders Hook v1",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "orders-cap"}},
            {"id": "2", "name": "Calc", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [
                    {"id": "a1", "name": "version", "value": "v1", "type": "string"},
                    {"id": "a2", "name": "total", "value": "={{ $json.body.amount * 1 }}", "type": "number"}
                ]}
            }},
            {"id": "3", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "json", "responseBody": "={{ $json }}"}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Calc", "type": "main", "index": 0}]]},
            "Calc": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    }))
    .expect("wf_v1");

    let srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        inline_workflows: vec![wf_v1],
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .expect("start srv");

    let secret_hdr = "bearer_capture_secret_773311";
    let mut wh_hdrs = BTreeMap::new();
    wh_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    wh_hdrs.insert("Authorization".to_string(), format!("Bearer {secret_hdr}"));
    wh_hdrs.insert(
        "X-Api-Key".to_string(),
        "api_secret_header_value_99".to_string(),
    );

    let r1 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/webhook/orders-cap?env=prod&api_key=query_secret_55",
            srv.base_url()
        ),
        headers: wh_hdrs,
        query: BTreeMap::new(),
        body: Some(json!({"amount": 100, "customer": "acme"}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("post webhook");
    assert_eq!(r1.status, 200);
    assert_eq!(r1.body_json["version"], json!("v1"));
    assert_eq!(r1.body_json["total"], json!(100));
    let capture_id = r1
        .headers
        .get("x-webhook-capture-id")
        .cloned()
        .expect("capture id header");

    // Inspect captured webhook via REST API -> verify auth/api-key headers strictly redacted!
    let cap_get = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/webhooks/captures/{capture_id}", srv.base_url()),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("get capture");
    assert_eq!(cap_get.status, 200);
    assert!(!cap_get.body_text.contains(secret_hdr));
    assert!(!cap_get.body_text.contains("api_secret_header_value_99"));
    assert!(!cap_get.body_text.contains("query_secret_55"));
    assert_eq!(
        cap_get.body_json["headers"]["authorization"],
        json!("[REDACTED]")
    );
    assert_eq!(
        cap_get.body_json["headers"]["x-api-key"],
        json!("[REDACTED]")
    );
    assert_eq!(cap_get.body_json["query"]["api_key"], json!("[REDACTED]"));
    assert_eq!(cap_get.body_json["query"]["env"], json!("prod"));

    // Update workflow to v2 (applies 2x multiplier) via PUT /api/v1/workflows/{id}
    let wf_v2 = json!({
        "id": "wf-wh-replay",
        "name": "Orders Hook v2",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "orders-cap"}},
            {"id": "2", "name": "Calc", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [
                    {"id": "a1", "name": "version", "value": "v2", "type": "string"},
                    {"id": "a2", "name": "total", "value": "={{ $json.body.amount * 2 }}", "type": "number"}
                ]}
            }},
            {"id": "3", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "json", "responseBody": "={{ $json }}"}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Calc", "type": "main", "index": 0}]]},
            "Calc": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    });
    let put_resp = execute_http_request(&HttpRequestSpec {
        method: "PUT".into(),
        url: format!("{}/api/v1/workflows/wf-wh-replay", srv.base_url()),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: Some(wf_v2.to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("update wf");
    assert_eq!(put_resp.status, 200);

    // Dry-run replay against v2: previews v2 output (total=200) without incrementing replay_count
    let dry_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/webhooks/captures/{capture_id}/replay",
            srv.base_url()
        ),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: Some(json!({"dryRun": true}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("dry run replay");
    assert_eq!(dry_resp.status, 200);
    assert_eq!(dry_resp.body_json["dry_run"], json!(true));
    assert_eq!(dry_resp.body_json["status"], json!("dry_run_ok"));
    assert_eq!(dry_resp.body_json["replay_count"], json!(0));
    assert_eq!(
        dry_resp.body_json["node_outputs"]["Calc"][0][0]["version"],
        json!("v2")
    );
    assert_eq!(
        dry_resp.body_json["node_outputs"]["Calc"][0][0]["total"],
        json!(200)
    );

    // Apply replay against v2: persists execution & increments replay_count to 1
    let apply_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/webhooks/captures/{capture_id}/replay",
            srv.base_url()
        ),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: Some(json!({"dryRun": false}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("apply replay");
    assert_eq!(apply_resp.status, 200);
    assert_eq!(apply_resp.body_json["dry_run"], json!(false));
    assert_eq!(apply_resp.body_json["status"], json!("replayed"));
    assert_eq!(apply_resp.body_json["replay_count"], json!(1));
    assert!(apply_resp.body_json["execution_id"].as_str().is_some());

    srv.shutdown();
}

#[test]
fn external_secrets_vault_kv2_aws_sigv4_env_ttl_cache_and_redaction() {
    let vault_token = "hvs_demo_vault_token_8842";
    let aws_akid = "DEMOACCESSKEYID12345";
    let aws_secret = "demoAwsSecretSigningKey9988776655";
    let vault_db_pw = "vault_super_db_password_4421";
    let aws_prod_key = "aws_super_prod_api_key_7755";
    let env_api_key = "env_super_secret_token_3319";

    // Mock Vault KV v2 HTTP server
    let vt_check = vault_token.to_string();
    let vpw = vault_db_pw.to_string();
    let vault_srv = MockVaultAwsServer::start(move |method, path, hdrs, _body| {
        if hdrs.get("x-vault-token").map(String::as_str) != Some(vt_check.as_str()) {
            return (403, json!({"errors": ["permission denied"]}).to_string());
        }
        if method == "GET" && path == "/v1/secret/data/app" {
            return (
                200,
                json!({
                    "data": {
                        "data": {
                            "db_password": vpw,
                            "region": "eu-west-1"
                        },
                        "metadata": {"version": 3}
                    }
                })
                .to_string(),
            );
        }
        (404, json!({"errors": ["not found"]}).to_string())
    });

    // Mock AWS Secrets Manager HTTP server with real SigV4 verification!
    let ak_check = aws_akid.to_string();
    let sk_check = aws_secret.to_string();
    let apk = aws_prod_key.to_string();
    let aws_srv =
        MockVaultAwsServer::start(move |method, path, hdrs, body| {
            if hdrs.get("x-amz-target").map(String::as_str) != Some("secretsmanager.GetSecretValue")
            {
                return (
                    400,
                    json!({"__type": "UnknownOperationException"}).to_string(),
                );
            }
            let sig_ok = verify_aws_v4_authorization(
                method,
                path,
                &[],
                hdrs,
                body.as_bytes(),
                &ak_check,
                &sk_check,
            )
            .unwrap_or(false);
            if !sig_ok {
                return (
                    403,
                    json!({"__type": "InvalidSignatureException", "message": "bad sigv4"})
                        .to_string(),
                );
            }
            let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            match parsed.get("SecretId").and_then(Value::as_str) {
            Some("prod_key") => (200, json!({"Name": "prod_key", "SecretString": apk}).to_string()),
            Some("prod_bundle") => (
                200,
                json!({
                    "Name": "prod_bundle",
                    "SecretString": json!({"stripe_token": "stripe_bundle_secret_5544"}).to_string()
                })
                .to_string(),
            ),
            _ => (404, json!({"__type": "ResourceNotFoundException"}).to_string()),
        }
        });

    // Target HTTP sink verifying real wire delivery of resolved secrets
    let sink_srv = MockVaultAwsServer::start(|_m, _p, hdrs, _b| {
        let auth = hdrs.get("authorization").cloned().unwrap_or_default();
        let xk = hdrs.get("x-vault-db").cloned().unwrap_or_default();
        let envk = hdrs.get("x-env-key").cloned().unwrap_or_default();
        (
            200,
            json!({
                "ok": true,
                "auth_len": auth.len(),
                "vault_len": xk.len(),
                "env_len": envk.len(),
                "echo_secret": format!("leaked {auth} {xk} {envk}")
            })
            .to_string(),
        )
    });

    let secrets_mgr = Arc::new(SecretsManager::new(SecretsConfig {
        ttl_ms: 5_000,
        env: EnvSecretsConfig {
            overrides: BTreeMap::from([("API_KEY".to_string(), env_api_key.to_string())]),
            allow_process_env: false,
            prefix: None,
        },
        vault: Some(VaultKv2Config {
            addr: vault_srv.base_url.clone(),
            token: vault_token.to_string(),
            mount: "secret".to_string(),
            default_path: "app".to_string(),
            namespace: Some("prod-ns".to_string()),
            timeout_ms: 3_000,
        }),
        aws: Some(AwsSecretsManagerConfig {
            endpoint: aws_srv.base_url.clone(),
            region: "us-east-1".to_string(),
            access_key_id: aws_akid.to_string(),
            secret_access_key: aws_secret.to_string(),
            session_token: None,
            prefix: None,
            amz_date_override: Some("20261210T080000Z".to_string()),
            timeout_ms: 3_000,
        }),
        custom: BTreeMap::new(),
        http_security_policy: allow_loopback_policy(),
    }));
    secrets_mgr.set_clock_ms(Some(1_000_000));

    // Verify TTL caching on Vault & AWS providers
    assert_eq!(
        secrets_mgr
            .resolve("vault", "db_password")
            .expect("vault 1"),
        json!(vault_db_pw)
    );
    assert_eq!(vault_srv.hits(), 1);
    assert_eq!(
        secrets_mgr
            .resolve("vault", "db_password")
            .expect("vault 2 cached"),
        json!(vault_db_pw)
    );
    assert_eq!(vault_srv.hits(), 1, "second call within TTL must hit cache");
    assert_eq!(secrets_mgr.stats().hits, 1);

    // Expire TTL -> forces fresh fetch
    secrets_mgr.advance_clock_ms(6_000);
    assert_eq!(
        secrets_mgr
            .resolve("vault", "db_password")
            .expect("vault 3 refreshed"),
        json!(vault_db_pw)
    );
    assert_eq!(vault_srv.hits(), 2, "expired TTL must refetch from Vault");
    assert_eq!(secrets_mgr.stats().expired_evictions, 1);

    // Verify AWS SigV4 resolution + JSON bundle field
    assert_eq!(
        secrets_mgr
            .resolve("aws", "prod_key")
            .expect("aws prod_key"),
        json!(aws_prod_key)
    );
    assert_eq!(
        secrets_mgr
            .resolve("aws", "prod_bundle")
            .expect("aws bundle")["stripe_token"],
        json!("stripe_bundle_secret_5544")
    );
    assert_eq!(aws_srv.hits(), 2);

    // Run workflow referencing {{$secrets.vault.db_password}}, {{$secrets.aws.prod_key}}, {{$secrets.env.API_KEY}}
    let wf: Workflow = serde_json::from_value(json!({
        "id": "wf-ext-secrets",
        "name": "External Secrets Workflow",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "CallSink",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "method": "GET",
                    "url": format!("{}/sink", sink_srv.base_url),
                    "headers": {
                        "Authorization": "Bearer {{$secrets.aws.prod_key}}",
                        "X-Vault-Db": "{{$secrets.vault.db_password}}",
                        "X-Env-Key": "{{$secrets.env.API_KEY}}"
                    }
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "CallSink", "type": "main", "index": 0}]]}
        }
    }))
    .expect("valid wf");

    let bus = Arc::new(ExecutionEventBus::new());
    let opts = ExecutionOptions {
        execution_id: Some("exec-ext-sec-1".to_string()),
        http_security_policy: allow_loopback_policy(),
        secrets: Some(Arc::clone(&secrets_mgr)),
        event_bus: Some(Arc::clone(&bus)),
        ..ExecutionOptions::default()
    };
    let res = execute_workflow_with_options(&wf, vec![json!({})], &opts).expect("exec wf");

    // Verify real secrets reached the wire
    let sink_hdrs = sink_srv.captured_headers.lock().expect("hdrs");
    assert_eq!(sink_hdrs.len(), 1);
    assert_eq!(
        sink_hdrs[0].get("authorization").map(String::as_str),
        Some(format!("Bearer {aws_prod_key}").as_str())
    );
    assert_eq!(
        sink_hdrs[0].get("x-vault-db").map(String::as_str),
        Some(vault_db_pw)
    );
    assert_eq!(
        sink_hdrs[0].get("x-env-key").map(String::as_str),
        Some(env_api_key)
    );

    // Verify ZERO secret leak in recorded HTTP logs and SSE frames!
    let http_dump = serde_json::to_string(&res.http_requests).expect("http dump");
    let (sse_events, completed) = bus
        .snapshot_events(DEFAULT_TENANT_ID, "exec-ext-sec-1", 0)
        .expect("sse events");
    assert!(completed);
    let sse_dump = serde_json::to_string(&sse_events).expect("sse dump");

    for secret in [
        vault_token,
        aws_secret,
        vault_db_pw,
        aws_prod_key,
        env_api_key,
    ] {
        assert!(
            !http_dump.contains(secret),
            "HTTP log leaked secret '{secret}'"
        );
        assert!(
            !sse_dump.contains(secret),
            "SSE frame leaked secret '{secret}'"
        );
    }
}

#[test]
fn atomic_secrets_rotate_and_wrong_key_rollback() {
    let storage = Storage::open_in_memory().expect("open mem db");
    let old_cipher = CredentialCipher::from_passphrase("old-envelope-master-v1").expect("old");
    let new_cipher = CredentialCipher::from_passphrase("new-envelope-master-v2").expect("new");
    let wrong_cipher = CredentialCipher::from_passphrase("wrong-key-should-fail").expect("wrong");

    storage
        .save_credential_for_tenant(
            "default",
            &old_cipher,
            "c1",
            "Default API",
            "httpBearerAuth",
            &json!({"token": "tok_default_rotate_111"}),
        )
        .expect("save c1");
    storage
        .save_credential_for_tenant(
            "acme",
            &old_cipher,
            "c2",
            "Acme PG",
            "postgres",
            &json!({"password": "pg_acme_rotate_222"}),
        )
        .expect("save c2");

    let before_c1 = storage
        .raw_credential_ciphertext_for_tenant("default", "c1")
        .expect("raw c1")
        .expect("some c1");
    let before_c2 = storage
        .raw_credential_ciphertext_for_tenant("acme", "c2")
        .expect("raw c2")
        .expect("some c2");

    // Wrong old key MUST fail and rollback atomically leaving all blobs untouched!
    let bad_res = storage.rotate_credentials_atomic(&wrong_cipher, &new_cipher);
    assert!(bad_res.is_err());
    let after_fail_c1 = storage
        .raw_credential_ciphertext_for_tenant("default", "c1")
        .expect("raw c1")
        .expect("some c1");
    let after_fail_c2 = storage
        .raw_credential_ciphertext_for_tenant("acme", "c2")
        .expect("raw c2")
        .expect("some c2");
    assert_eq!(before_c1, after_fail_c1, "rollback must keep c1 untouched");
    assert_eq!(before_c2, after_fail_c2, "rollback must keep c2 untouched");

    // Valid atomic rotation succeeds across all tenants with fresh nonces & verified roundtrip
    let report = storage
        .rotate_credentials_atomic(&old_cipher, &new_cipher)
        .expect("atomic rotate");
    assert_eq!(report.rotated_count, 2);
    assert_eq!(
        report.tenants_rotated,
        vec!["acme".to_string(), "default".to_string()]
    );
    assert!(report.verified);
    assert_ne!(report.old_key_fingerprint, report.new_key_fingerprint);

    let after_ok_c1 = storage
        .raw_credential_ciphertext_for_tenant("default", "c1")
        .expect("raw c1")
        .expect("some c1");
    assert_ne!(before_c1.0, after_ok_c1.0, "rotation must use fresh nonce");

    // Old key can no longer decrypt; new key decrypts exact payloads
    assert!(storage
        .load_credential_for_tenant("default", &old_cipher, "c1")
        .is_err());
    assert_eq!(
        storage
            .load_credential_for_tenant("default", &new_cipher, "c1")
            .expect("load c1")
            .expect("some")
            .data["token"],
        json!("tok_default_rotate_111")
    );
    assert_eq!(
        storage
            .load_credential_for_tenant("acme", &new_cipher, "c2")
            .expect("load c2")
            .expect("some")
            .data["password"],
        json!("pg_acme_rotate_222")
    );
}

#[test]
fn cron_schedule_5_6_field_dst_spring_gap_fall_overlap_and_misfire_policies() {
    // 1. 6-field seconds cron + named days/months
    let sched6 = CronSchedule::parse("*/15 30 9 * JAN-DEC MON-FRI").expect("parse 6-field");
    assert!(sched6.has_seconds_field());
    let fri_start = Utc
        .with_ymd_and_hms(2026, 3, 6, 9, 29, 50)
        .single()
        .expect("dt");
    let occs = sched6
        .next_n(fri_start, 5, &ScheduleTimezone::utc())
        .expect("next_n");
    assert_eq!(occs.len(), 5);
    assert_eq!(occs[0].utc_rfc3339, "2026-03-06T09:30:00Z");
    assert_eq!(occs[1].utc_rfc3339, "2026-03-06T09:30:15Z");
    assert_eq!(occs[2].utc_rfc3339, "2026-03-06T09:30:30Z");
    assert_eq!(occs[3].utc_rfc3339, "2026-03-06T09:30:45Z");
    // Skips Saturday/Sunday -> jumps directly to Monday 2026-03-09 09:30:00Z
    assert_eq!(occs[4].utc_rfc3339, "2026-03-09T09:30:00Z");

    // 2. Macros (@hourly, @daily, @weekly, @monthly)
    let hourly = CronSchedule::parse("@hourly").expect("hourly");
    let h_next = hourly
        .next_after(
            Utc.with_ymd_and_hms(2026, 5, 1, 10, 15, 0)
                .single()
                .expect("dt"),
            &ScheduleTimezone::utc(),
        )
        .expect("next")
        .expect("some");
    assert_eq!(h_next.utc_rfc3339, "2026-05-01T11:00:00Z");

    // 3. DST Spring-Forward Gap in America/New_York (2026-03-08 02:00 EST -> 03:00 EDT)
    let ny = ScheduleTimezone::parse("America/New_York").expect("ny");
    let gap_local = chrono::NaiveDate::from_ymd_opt(2026, 3, 8)
        .expect("d")
        .and_hms_opt(2, 30, 0)
        .expect("t");
    assert!(matches!(
        ny.resolve_local(gap_local),
        LocalTimeResolution::Gap { .. }
    ));

    let cron_230 = CronSchedule::parse("30 2 * * *").expect("2:30");
    let before_spring = Utc
        .with_ymd_and_hms(2026, 3, 8, 6, 0, 0)
        .single()
        .expect("dt"); // 01:00 EST
    let spring_occ = cron_230
        .next_after(before_spring, &ny)
        .expect("next")
        .expect("some");
    assert!(
        spring_occ.dst_adjusted,
        "nonexistent 02:30 must adjust to gap exit"
    );
    assert_eq!(spring_occ.utc_rfc3339, "2026-03-08T07:00:00Z");
    assert_eq!(spring_occ.local_rfc3339, "2026-03-08T03:00:00-04:00");
    assert!(spring_occ.is_dst);

    // 4. DST Fall-Back Overlap in America/New_York (2026-11-01 01:30 occurs twice: EDT & EST)
    // Cron 30 1 * * * MUST fire STRICTLY ONCE (at 01:30-04:00 = 05:30Z), never double-fire!
    let cron_130 = CronSchedule::parse("30 1 * * *").expect("1:30");
    let before_fall = Utc
        .with_ymd_and_hms(2026, 11, 1, 5, 0, 0)
        .single()
        .expect("dt"); // 01:00 EDT
    let fall_occs = cron_130.next_n(before_fall, 2, &ny).expect("fall occs");
    assert_eq!(fall_occs.len(), 2);
    assert_eq!(fall_occs[0].utc_rfc3339, "2026-11-01T05:30:00Z");
    assert_eq!(fall_occs[0].local_rfc3339, "2026-11-01T01:30:00-04:00");
    assert!(fall_occs[0].is_dst);
    // Next firing is the following day 2026-11-02 01:30 EST (06:30Z), NOT a second 2026-11-01 firing!
    assert_eq!(fall_occs[1].utc_rfc3339, "2026-11-02T06:30:00Z");
    assert_eq!(fall_occs[1].local_rfc3339, "2026-11-02T01:30:00-05:00");
    assert!(!fall_occs[1].is_dst);

    // 5. Misfire recovery policies: skip, run-once, catch-up (with max_catch_up cap)
    let every_5m = CronSchedule::parse("*/5 * * * *").expect("every 5m");
    let last_run = Utc
        .with_ymd_and_hms(2026, 6, 1, 10, 0, 0)
        .single()
        .expect("dt");
    let now = Utc
        .with_ymd_and_hms(2026, 6, 1, 10, 32, 0)
        .single()
        .expect("dt");
    // Missed slots: 10:05, 10:10, 10:15, 10:20, 10:25, 10:30 (6 missed)

    let dec_skip = every_5m
        .evaluate_misfire_window(&ScheduleTimezone::utc(), last_run, now, MisfirePolicy::Skip)
        .expect("skip");
    assert_eq!(dec_skip.missed_total, 6);
    assert_eq!(dec_skip.to_fire.len(), 0);
    assert_eq!(dec_skip.skipped_count, 6);

    let dec_once = every_5m
        .evaluate_misfire_window(
            &ScheduleTimezone::utc(),
            last_run,
            now,
            MisfirePolicy::RunOnce,
        )
        .expect("run-once");
    assert_eq!(dec_once.missed_total, 6);
    assert_eq!(dec_once.to_fire.len(), 1);
    assert_eq!(dec_once.to_fire[0].utc_rfc3339, "2026-06-01T10:30:00Z");
    assert_eq!(dec_once.skipped_count, 5);

    let dec_catch = every_5m
        .evaluate_misfire_window(
            &ScheduleTimezone::utc(),
            last_run,
            now,
            MisfirePolicy::CatchUp { max_catch_up: 3 },
        )
        .expect("catch-up");
    assert_eq!(dec_catch.missed_total, 6);
    assert_eq!(dec_catch.to_fire.len(), 3);
    assert_eq!(dec_catch.skipped_count, 3);
    assert_eq!(dec_catch.to_fire[0].utc_rfc3339, "2026-06-01T10:05:00Z");
    assert_eq!(dec_catch.to_fire[1].utc_rfc3339, "2026-06-01T10:10:00Z");
    assert_eq!(dec_catch.to_fire[2].utc_rfc3339, "2026-06-01T10:15:00Z");
}

proptest! {
    #[test]
    fn prop_malformed_cron_never_panics(raw in ".{0,64}") {
        let _ = CronSchedule::parse(&raw);
    }

    #[test]
    fn prop_valid_cron_next_n_strictly_increasing(
        min in 0u32..60,
        hour in 0u32..24,
        tz_idx in 0usize..5,
        epoch_offset in 0i64..(365 * 24 * 3600)
    ) {
        let tzs = ["UTC", "America/New_York", "Europe/Paris", "+05:30", "-04:00"];
        let tz = ScheduleTimezone::parse(tzs[tz_idx]).expect("valid tz");
        let expr = format!("{min} {hour} * * *");
        let sched = CronSchedule::parse(&expr).expect("valid cron");
        let base: DateTime<Utc> = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().expect("dt")
            + chrono::Duration::seconds(epoch_offset);
        let occs = sched.next_n(base, 4, &tz).expect("next_n");
        prop_assert_eq!(occs.len(), 4);
        for w in occs.windows(2) {
            prop_assert!(w[1].utc > w[0].utc, "occurrences must strictly increase");
        }
        for o in &occs {
            prop_assert!(o.utc > base);
            if !o.dst_adjusted {
                prop_assert!(sched.matches_in_timezone(o.utc, &tz));
            }
        }
    }

    #[test]
    fn prop_misfire_conservation_and_bounds(
        step_mins in 1u32..=30,
        gap_mins in 1i64..=180,
        cap in 1usize..=20
    ) {
        let expr = format!("*/{step_mins} * * * *");
        let sched = CronSchedule::parse(&expr).expect("valid");
        let tz = ScheduleTimezone::utc();
        let last = Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0).single().expect("dt");
        let now = last + chrono::Duration::minutes(gap_mins);

        let d_skip = sched.evaluate_misfire_window(&tz, last, now, MisfirePolicy::Skip).expect("skip");
        prop_assert_eq!(d_skip.to_fire.len() + d_skip.skipped_count, d_skip.missed_total);
        prop_assert!(d_skip.to_fire.len() <= 1);

        let d_once = sched.evaluate_misfire_window(&tz, last, now, MisfirePolicy::RunOnce).expect("once");
        prop_assert_eq!(d_once.to_fire.len() + d_once.skipped_count, d_once.missed_total);
        prop_assert!(d_once.to_fire.len() <= 1);

        let d_catch = sched.evaluate_misfire_window(&tz, last, now, MisfirePolicy::CatchUp { max_catch_up: cap }).expect("catch");
        prop_assert_eq!(d_catch.to_fire.len() + d_catch.skipped_count, d_catch.missed_total);
        prop_assert!(d_catch.to_fire.len() <= cap);
    }

    #[test]
    fn prop_sse_frame_roundtrip_and_zero_secret_leak(
        seq in 1u64..100_000,
        secret in "[A-Za-z0-9]{10,24}",
        msg in "[A-Za-z0-9 _-]{0,30}"
    ) {
        let mut creds = BTreeMap::new();
        creds.insert(
            "c1".to_string(),
            CredentialRecord {
                id: "c1".to_string(),
                name: "Test".to_string(),
                cred_type: "httpBearerAuth".to_string(),
                data: json!({"token": secret}),
            },
        );
        let ev = ExecutionStreamEvent {
            seq,
            event_type: "node.finished".to_string(),
            execution_id: "exec-prop-1".to_string(),
            workflow_id: "wf-1".to_string(),
            workflow_name: format!("WF {secret}"),
            tenant_id: "default".to_string(),
            timestamp: "2026-12-10T08:00:00Z".to_string(),
            data: json!({"note": format!("{msg} Bearer {secret}")}),
        };
        let redacted = redact_stream_event(ev, &creds, None);
        let frame = format_sse_frame(&redacted);
        prop_assert!(!frame.contains(&secret), "SSE frame leaked secret!");
        let parsed = parse_sse_frames(&frame);
        prop_assert_eq!(parsed.len(), 1);
        prop_assert_eq!(parsed[0].id, Some(seq));
        prop_assert_eq!(parsed[0].event.as_deref(), Some("node.finished"));
    }
}
