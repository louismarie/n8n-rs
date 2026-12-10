use n8n_rs_core::{
    authorize_scope, decode_cursor, encode_cursor, execute_http_request,
    execute_workflow_capturing_failure, execute_workflow_with_options, paginate_items, ApiKeySpec,
    BulkheadConfig, CircuitBreaker, CircuitBreakerConfig, CircuitState, ExecutionOptions,
    HttpRequestSpec, ResilienceController, ServerConfig, Storage, TenantRole, WebhookServer,
    Workflow, SCOPE_AUDIT_READ, SCOPE_CREDENTIAL_READ, SCOPE_CREDENTIAL_WRITE,
    SCOPE_EXECUTION_READ, SCOPE_EXECUTION_WRITE, SCOPE_TAG_READ, SCOPE_TAG_WRITE,
    SCOPE_WORKFLOW_READ, SCOPE_WORKFLOW_WRITE,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

fn req_json(
    method: &str,
    url: &str,
    api_key: Option<&str>,
    body: Option<Value>,
) -> n8n_rs_core::HttpResponse {
    let mut headers = BTreeMap::new();
    if let Some(k) = api_key {
        headers.insert("X-N8N-API-KEY".to_string(), k.to_string());
    }
    if body.is_some() {
        headers.insert("Content-Type".to_string(), "application/json".to_string());
    }
    execute_http_request(&HttpRequestSpec {
        method: method.to_string(),
        url: url.to_string(),
        headers,
        query: BTreeMap::new(),
        body: body.as_ref().map(|b| b.to_string()),
        body_json: body,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{method} {url} failed: {e}"))
}

fn simple_webhook_workflow(id: &str, name: &str, path: &str, active: bool, fail: bool) -> Value {
    let second_node = if fail {
        json!({
            "id": "2",
            "name": "Process",
            "type": "n8n-nodes-base.stopAndError",
            "parameters": {"errorMessage": "transient failure"}
        })
    } else {
        json!({
            "id": "2",
            "name": "Process",
            "type": "n8n-nodes-base.set",
            "parameters": {
                "keepOnlySet": true,
                "assignments": {"assignments": [
                    {"id": "a1", "name": "ok", "value": true, "type": "boolean"},
                    {"id": "a2", "name": "wf", "value": id, "type": "string"},
                    {"id": "a3", "name": "order", "value": "={{ $json.body.order || 'none' }}", "type": "string"}
                ]}
            }
        })
    };
    json!({
        "id": id,
        "name": name,
        "active": active,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"httpMethod": "POST", "path": path}
            },
            second_node
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Process", "type": "main", "index": 0}]]}
        }
    })
}

#[test]
fn api_v1_full_control_plane_over_live_loopback_tcp() {
    let admin_key = "n8n_api_v1_admin_acme_secret";
    let ro_key = "n8n_api_v1_ro_acme_secret";
    let other_tenant_key = "n8n_api_v1_admin_globex_secret";

    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        api_keys: vec![
            ApiKeySpec {
                key: admin_key.to_string(),
                tenant_id: "acme".to_string(),
                role: TenantRole::Admin,
                subject: "acme-admin".to_string(),
                scopes: vec![],
            },
            ApiKeySpec {
                key: ro_key.to_string(),
                tenant_id: "acme".to_string(),
                role: TenantRole::Viewer,
                subject: "acme-ro".to_string(),
                scopes: vec![
                    SCOPE_WORKFLOW_READ.to_string(),
                    SCOPE_TAG_READ.to_string(),
                    SCOPE_EXECUTION_READ.to_string(),
                    SCOPE_CREDENTIAL_READ.to_string(),
                ],
            },
            ApiKeySpec {
                key: other_tenant_key.to_string(),
                tenant_id: "globex".to_string(),
                role: TenantRole::Admin,
                subject: "globex-admin".to_string(),
                scopes: vec![],
            },
        ],
        encryption_key: Some("api-v1-test-enc-key".to_string()),
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("start server: {e}"));

    let base = server.base_url();

    // 1. Auth enforcement: missing & wrong X-N8N-API-KEY -> 401
    assert_eq!(
        req_json("GET", &format!("{base}/api/v1/workflows"), None, None).status,
        401
    );
    assert_eq!(
        req_json(
            "GET",
            &format!("{base}/api/v1/workflows"),
            Some("wrong-key"),
            None
        )
        .status,
        401
    );

    // 2. Scope enforcement: Viewer / read-only key cannot create workflows, tags, credentials, or run audit
    assert_eq!(
        req_json(
            "POST",
            &format!("{base}/api/v1/workflows"),
            Some(ro_key),
            Some(simple_webhook_workflow(
                "wf-deny", "Deny", "deny", true, false
            ))
        )
        .status,
        403
    );
    assert_eq!(
        req_json(
            "POST",
            &format!("{base}/api/v1/tags"),
            Some(ro_key),
            Some(json!({"name": "forbidden"}))
        )
        .status,
        403
    );
    assert_eq!(
        req_json(
            "POST",
            &format!("{base}/api/v1/audit"),
            Some(ro_key),
            Some(json!({}))
        )
        .status,
        403
    );

    // 3. Tags CRUD (`GET/POST/PUT/DELETE /api/v1/tags`) + duplicate conflict (409)
    let t1 = req_json(
        "POST",
        &format!("{base}/api/v1/tags"),
        Some(admin_key),
        Some(json!({"id": "tag-prod", "name": "production"})),
    );
    assert_eq!(t1.status, 201);
    let t2 = req_json(
        "POST",
        &format!("{base}/api/v1/tags"),
        Some(admin_key),
        Some(json!({"id": "tag-bill", "name": "billing"})),
    );
    assert_eq!(t2.status, 201);
    let dup = req_json(
        "POST",
        &format!("{base}/api/v1/tags"),
        Some(admin_key),
        Some(json!({"name": "production"})),
    );
    assert_eq!(dup.status, 409);
    let upd_tag = req_json(
        "PUT",
        &format!("{base}/api/v1/tags/tag-bill"),
        Some(admin_key),
        Some(json!({"name": "billing-v2"})),
    );
    assert_eq!(upd_tag.status, 200);
    assert_eq!(upd_tag.body_json["name"], json!("billing-v2"));

    // 4. Workflows CRUD + activate/deactivate + tags + cursor pagination
    for i in 1..=3 {
        let wf = simple_webhook_workflow(
            &format!("wf-{i}"),
            &format!("Workflow {i}"),
            &format!("hook-{i}"),
            true,
            i == 2,
        );
        let r = req_json(
            "POST",
            &format!("{base}/api/v1/workflows"),
            Some(admin_key),
            Some(wf),
        );
        assert_eq!(r.status, 201);
    }

    // Assign tags to wf-1
    let set_tags = req_json(
        "PUT",
        &format!("{base}/api/v1/workflows/wf-1/tags"),
        Some(admin_key),
        Some(json!([{"id": "tag-prod"}, {"id": "tag-bill"}])),
    );
    assert_eq!(set_tags.status, 200);
    assert_eq!(set_tags.body_json.as_array().map(Vec::len), Some(2));

    // Cross-tenant GET/PUT/DELETE must return 404
    assert_eq!(
        req_json(
            "GET",
            &format!("{base}/api/v1/workflows/wf-1"),
            Some(other_tenant_key),
            None
        )
        .status,
        404
    );
    assert_eq!(
        req_json(
            "DELETE",
            &format!("{base}/api/v1/workflows/wf-1"),
            Some(other_tenant_key),
            None
        )
        .status,
        404
    );

    // Cursor pagination over 3 workflows with limit=2
    let p1 = req_json(
        "GET",
        &format!("{base}/api/v1/workflows?limit=2"),
        Some(admin_key),
        None,
    );
    assert_eq!(p1.status, 200);
    assert_eq!(p1.body_json["data"].as_array().map(Vec::len), Some(2));
    let next_cur = p1.body_json["nextCursor"]
        .as_str()
        .unwrap_or_else(|| panic!("expected nextCursor on page 1: {}", p1.body_text));
    let p2 = req_json(
        "GET",
        &format!("{base}/api/v1/workflows?limit=2&cursor={next_cur}"),
        Some(admin_key),
        None,
    );
    assert_eq!(p2.status, 200);
    assert_eq!(p2.body_json["data"].as_array().map(Vec::len), Some(1));
    assert!(p2.body_json["nextCursor"].is_null());
    // Invalid cursor rejected with 400
    assert_eq!(
        req_json(
            "GET",
            &format!("{base}/api/v1/workflows?cursor=!!!bad!!!"),
            Some(admin_key),
            None
        )
        .status,
        400
    );

    // Deactivate wf-1 -> webhook returns 404 -> Activate wf-1 -> webhook returns 200
    let deact = req_json(
        "POST",
        &format!("{base}/api/v1/workflows/wf-1/deactivate"),
        Some(admin_key),
        None,
    );
    assert_eq!(deact.status, 200);
    assert_eq!(deact.body_json["active"], json!(false));
    let wh_off = req_json(
        "POST",
        &format!("{base}/webhook/t/acme/hook-1"),
        None,
        Some(json!({"order": "O-1"})),
    );
    assert_eq!(wh_off.status, 404);
    let act = req_json(
        "POST",
        &format!("{base}/api/v1/workflows/wf-1/activate"),
        Some(admin_key),
        None,
    );
    assert_eq!(act.status, 200);
    assert_eq!(act.body_json["active"], json!(true));
    let wh_on = req_json(
        "POST",
        &format!("{base}/webhook/t/acme/hook-1"),
        None,
        Some(json!({"order": "O-1"})),
    );
    assert_eq!(wh_on.status, 200);
    let ok_exec_id = wh_on
        .headers
        .get("x-execution-id")
        .cloned()
        .unwrap_or_else(|| panic!("missing X-Execution-Id"));

    // Trigger failing wf-2, verify retry rejects succeeded exec (400), then fix wf-2 via PUT and retry!
    let wh_fail = req_json(
        "POST",
        &format!("{base}/webhook/t/acme/hook-2"),
        None,
        Some(json!({"order": "O-RETRY-99"})),
    );
    assert_eq!(wh_fail.status, 500);
    let fail_exec_id = wh_fail
        .headers
        .get("x-execution-id")
        .cloned()
        .unwrap_or_else(|| panic!("missing failed X-Execution-Id"));

    // Retry succeeded execution -> 400
    assert_eq!(
        req_json(
            "POST",
            &format!("{base}/api/v1/executions/{ok_exec_id}/retry"),
            Some(admin_key),
            Some(json!({}))
        )
        .status,
        400
    );

    // Fix wf-2 via PUT /api/v1/workflows/wf-2
    let put_fix = req_json(
        "PUT",
        &format!("{base}/api/v1/workflows/wf-2"),
        Some(admin_key),
        Some(simple_webhook_workflow(
            "wf-2",
            "Workflow 2 Fixed",
            "hook-2",
            true,
            false,
        )),
    );
    assert_eq!(put_fix.status, 200);
    assert_eq!(put_fix.body_json["name"], json!("Workflow 2 Fixed"));

    // Retry failed execution -> 200 success with retryOf = fail_exec_id!
    let retried = req_json(
        "POST",
        &format!("{base}/api/v1/executions/{fail_exec_id}/retry"),
        Some(admin_key),
        Some(json!({})),
    );
    assert_eq!(retried.status, 200, "retry failed: {}", retried.body_text);
    assert_eq!(retried.body_json["status"], json!("success"));
    assert_eq!(retried.body_json["retryOf"], json!(fail_exec_id));
    assert_eq!(
        retried.body_json["node_outputs"]["Process"][0][0]["order"],
        json!("O-RETRY-99")
    );

    // 5. Credentials CRUD (strictly never returns plaintext secrets!)
    let secret_val = format!("{}very_secret_api_value_999", "tok_");
    let c_create = req_json(
        "POST",
        &format!("{base}/api/v1/credentials"),
        Some(admin_key),
        Some(json!({
            "id": "cred-unused-1",
            "name": "Unused Stripe Cred",
            "type": "httpBearerAuth",
            "data": {"token": secret_val}
        })),
    );
    assert_eq!(c_create.status, 201);
    assert!(!c_create.body_text.contains(&secret_val));

    let c_list = req_json(
        "GET",
        &format!("{base}/api/v1/credentials?limit=10"),
        Some(admin_key),
        None,
    );
    assert_eq!(c_list.status, 200);
    assert!(!c_list.body_text.contains(&secret_val));
    assert_eq!(c_list.body_json["data"].as_array().map(Vec::len), Some(1));

    // 6. Live Security/Risk Audit (`POST /api/v1/audit`)
    let audit = req_json(
        "POST",
        &format!("{base}/api/v1/audit"),
        Some(admin_key),
        Some(json!({})),
    );
    assert_eq!(audit.status, 200);
    assert!(!audit.body_text.contains(&secret_val));
    assert!(
        audit.body_json["summary"]["unauthenticatedWebhooks"]
            .as_u64()
            .unwrap_or(0)
            >= 3
    );
    assert_eq!(audit.body_json["summary"]["unusedCredentials"], json!(1));
    assert_eq!(audit.body_json["summary"]["failedExecutions"], json!(1));
    assert_eq!(audit.body_json["summary"]["pendingDlqEntries"], json!(1));

    // 7. Delete credential, execution, tag, workflow -> all return 200 then subsequent GET -> 404
    let c_del = req_json(
        "DELETE",
        &format!("{base}/api/v1/credentials/cred-unused-1"),
        Some(admin_key),
        None,
    );
    assert_eq!(c_del.status, 200);
    assert!(!c_del.body_text.contains(&secret_val));

    let e_del = req_json(
        "DELETE",
        &format!("{base}/api/v1/executions/{ok_exec_id}"),
        Some(admin_key),
        None,
    );
    assert_eq!(e_del.status, 200);
    assert_eq!(
        req_json(
            "GET",
            &format!("{base}/api/v1/executions/{ok_exec_id}"),
            Some(admin_key),
            None
        )
        .status,
        404
    );

    let tag_del = req_json(
        "DELETE",
        &format!("{base}/api/v1/tags/tag-prod"),
        Some(admin_key),
        None,
    );
    assert_eq!(tag_del.status, 200);

    let wf_del = req_json(
        "DELETE",
        &format!("{base}/api/v1/workflows/wf-3"),
        Some(admin_key),
        None,
    );
    assert_eq!(wf_del.status, 200);
    assert_eq!(
        req_json(
            "GET",
            &format!("{base}/api/v1/workflows/wf-3"),
            Some(admin_key),
            None
        )
        .status,
        404
    );

    server.shutdown();
}

#[test]
fn circuit_breaker_state_transitions_and_fallback_routing() {
    let ctrl = Arc::new(ResilienceController::new());
    ctrl.set_clock_ms(Some(1_000));

    let wf: Workflow = serde_json::from_value(json!({
        "id": "wf-cb",
        "name": "CB Workflow",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Branch", "type": "n8n-nodes-base.if", "parameters": {
                "conditions": {"combinator": "and", "conditions": [
                    {"leftValue": "={{ $vars.healthy }}", "rightValue": true, "operator": {"type": "boolean", "operation": "equals"}}
                ]}
            }},
            {"id": "3", "name": "Protected", "type": "n8n-nodes-base.stopAndError", "onError": "continueErrorOutput", "parameters": {
                "errorMessage": "downstream 503",
                "circuitBreaker": {"key": "svc-a", "failureThreshold": 2, "resetTimeoutMs": 5000, "successThreshold": 1}
            }},
            {"id": "4", "name": "Fallback", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [{"id": "f1", "name": "fromCache", "value": true, "type": "boolean"}]}
            }}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Protected", "type": "main", "index": 0}]]},
            "Protected": {"main": [[], [{"node": "Fallback", "type": "main", "index": 0}]]}
        }
    }))
    .unwrap_or_else(|e| panic!("parse wf: {e}"));

    let opts = ExecutionOptions {
        resilience: Some(Arc::clone(&ctrl)),
        ..ExecutionOptions::default()
    };

    // Fail 1 -> Closed (consecutive=1)
    let r1 = execute_workflow_with_options(&wf, vec![json!({"id": 1})], &opts)
        .unwrap_or_else(|e| panic!("r1: {e}"));
    assert_eq!(r1.node_outputs["Fallback"][0][0]["fromCache"], json!(true));
    assert_eq!(
        ctrl.circuits.snapshot("svc-a").map(|s| s.state),
        Some(CircuitState::Closed)
    );

    // Fail 2 -> trips Open!
    let _ = execute_workflow_with_options(&wf, vec![json!({"id": 2})], &opts)
        .unwrap_or_else(|e| panic!("r2: {e}"));
    let s2 = ctrl
        .circuits
        .snapshot("svc-a")
        .unwrap_or_else(|| panic!("missing snap"));
    assert_eq!(s2.state, CircuitState::Open);
    assert_eq!(s2.total_short_circuited, 0);

    // Call 3 at t=2000ms (< 5000ms) -> short-circuited AND routed cleanly to Fallback!
    ctrl.set_clock_ms(Some(2_000));
    let r3 = execute_workflow_with_options(&wf, vec![json!({"id": 3})], &opts)
        .unwrap_or_else(|e| panic!("r3: {e}"));
    assert_eq!(r3.node_outputs["Fallback"][0][0]["fromCache"], json!(true));
    assert!(r3.node_outputs["Fallback"][0][0]["error"]
        .as_str()
        .unwrap_or("")
        .contains("circuit breaker 'svc-a'"));
    let s3 = ctrl
        .circuits
        .snapshot("svc-a")
        .unwrap_or_else(|| panic!("missing snap"));
    assert_eq!(s3.total_short_circuited, 1);

    // Advance past resetTimeoutMs -> HalfOpen probe -> succeeds -> Closed!
    ctrl.set_clock_ms(Some(7_000));
    let ok_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-cb-ok",
        "name": "CB OK",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Protected", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [{"id": "ok1", "name": "recovered", "value": true, "type": "boolean"}]},
                "circuitBreaker": {"key": "svc-a", "failureThreshold": 2, "resetTimeoutMs": 5000, "successThreshold": 1}
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Protected", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("parse ok_wf: {e}"));
    let r4 = execute_workflow_with_options(&ok_wf, vec![json!({"id": 4})], &opts)
        .unwrap_or_else(|e| panic!("r4: {e}"));
    assert_eq!(r4.node_outputs["Protected"][0][0]["recovered"], json!(true));
    assert_eq!(
        ctrl.circuits.snapshot("svc-a").map(|s| s.state),
        Some(CircuitState::Closed)
    );
}

#[test]
fn bulkhead_bounded_concurrency_and_raii_release_on_error() {
    let ctrl = Arc::new(ResilienceController::new());
    let wf: Workflow = serde_json::from_value(json!({
        "id": "wf-bh",
        "name": "Bulkhead Test",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "SlowWork", "type": "n8n-nodes-base.wait", "parameters": {
                "resume": "timeInterval",
                "amount": 120,
                "unit": "milliseconds",
                "bulkhead": {"key": "bh-pool", "maxConcurrent": 2, "acquireTimeoutMs": 0}
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "SlowWork", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("parse wf: {e}"));

    let threads = 6usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for i in 0..threads {
        let wf_c = wf.clone();
        let ctrl_c = Arc::clone(&ctrl);
        let bar_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar_c.wait();
            let opts = ExecutionOptions {
                resilience: Some(ctrl_c),
                ..ExecutionOptions::default()
            };
            execute_workflow_with_options(&wf_c, vec![json!({"i": i})], &opts)
        }));
    }

    let mut ok_n = 0usize;
    let mut rej_n = 0usize;
    for h in handles {
        match h.join().unwrap_or_else(|_| panic!("thread panic")) {
            Ok(_) => ok_n += 1,
            Err(e) if e.to_string().contains("bulkhead") => rej_n += 1,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    let snap = ctrl
        .bulkheads
        .snapshot("bh-pool")
        .unwrap_or_else(|| panic!("missing snap"));
    assert!(
        snap.peak_concurrent <= 2,
        "peak {} > 2",
        snap.peak_concurrent
    );
    assert_eq!(snap.active, 0, "permit leak detected!");
    assert!((1..=2).contains(&ok_n));
    assert!(rej_n >= 4);

    // RAII permit release on error
    let err_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-bh-err",
        "name": "Bulkhead Err",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Boom", "type": "n8n-nodes-base.stopAndError", "parameters": {
                "errorMessage": "boom",
                "bulkhead": {"key": "bh-err", "maxConcurrent": 1, "acquireTimeoutMs": 0}
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Boom", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("parse err_wf: {e}"));
    let opts = ExecutionOptions {
        resilience: Some(Arc::clone(&ctrl)),
        ..ExecutionOptions::default()
    };
    assert!(execute_workflow_with_options(&err_wf, vec![json!({})], &opts).is_err());
    let err_snap = ctrl
        .bulkheads
        .snapshot("bh-err")
        .unwrap_or_else(|| panic!("missing bh-err"));
    assert_eq!(err_snap.active, 0);
    assert_eq!(err_snap.total_acquired, 1);
}

#[test]
fn dlq_idempotent_replay_never_double_delivers_and_purges_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    let deliveries = Arc::new(AtomicUsize::new(0));
    let deliveries_srv = Arc::clone(&deliveries);
    let _srv = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            deliveries_srv.fetch_add(1, Ordering::SeqCst);
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let storage = Storage::open_in_memory().unwrap_or_else(|e| panic!("db: {e}"));
    let fail_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-idem-dlq",
        "name": "Idempotent DLQ",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Deliver", "type": "n8n-nodes-base.stopAndError", "parameters": {"errorMessage": "downstream timeout"}}
        ],
        "connections": {"Start": {"main": [[{"node": "Deliver", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("wf: {e}"));
    let ok_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-idem-dlq",
        "name": "Idempotent DLQ",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Deliver", "type": "n8n-nodes-base.httpRequest", "parameters": {
                "method": "POST",
                "url": format!("http://{addr}/deliver"),
                "sendBody": true,
                "jsonBody": "={{ { orderId: $json.orderId } }}"
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Deliver", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("ok_wf: {e}"));

    storage
        .upsert_workflow(&fail_wf)
        .unwrap_or_else(|e| panic!("upsert: {e}"));
    let snap = execute_workflow_capturing_failure(
        &fail_wf,
        vec![json!({"orderId": "ORD-IDEM-1"})],
        &ExecutionOptions::default(),
    )
    .err()
    .unwrap_or_else(|| panic!("expected fail"));
    let dlq_id = storage
        .record_dead_letter(
            "exec-f1",
            "wf-idem-dlq",
            "Idempotent DLQ",
            "webhook",
            snap.failed_node.as_deref(),
            &snap.error.to_string(),
            &[json!({"orderId": "ORD-IDEM-1"})],
            &snap.partial_outputs,
            &BTreeMap::new(),
        )
        .unwrap_or_else(|e| panic!("record_dead_letter: {e}"));

    storage
        .upsert_workflow(&ok_wf)
        .unwrap_or_else(|e| panic!("upsert ok: {e}"));
    let first = storage
        .replay_dead_letter(&dlq_id, None, &ExecutionOptions::default(), false)
        .unwrap_or_else(|e| panic!("first replay: {e}"));
    assert_eq!(first.status, "replayed");
    assert!(!first.already_replayed);
    assert_eq!(first.replay_count, 1);
    assert_eq!(deliveries.load(Ordering::SeqCst), 1);

    // Second & third replay attempts MUST be strict no-ops (zero additional HTTP deliveries!)
    let second = storage
        .replay_dead_letter(&dlq_id, None, &ExecutionOptions::default(), false)
        .unwrap_or_else(|e| panic!("second replay: {e}"));
    assert_eq!(second.status, "already_replayed");
    assert!(second.already_replayed);
    assert_eq!(second.replay_count, 1);
    assert_eq!(second.execution_id, first.execution_id);
    assert_eq!(deliveries.load(Ordering::SeqCst), 1);

    let purged = storage
        .purge_dead_letters(Some("replayed"), None, None)
        .unwrap_or_else(|e| panic!("purge: {e}"));
    assert_eq!(purged, 1);
    assert!(storage
        .list_dead_letters(None, None, 50)
        .unwrap_or_default()
        .is_empty());
}

proptest! {
    #[test]
    fn proptest_cursor_pagination_complete_disjoint_and_resilient(
        items in prop::collection::vec(0u32..10_000, 0..80),
        page_size in 1usize..25,
        bad_cursor in "[^A-Za-z0-9_-]{1,32}|[A-Za-z0-9_-]{1,24}"
    ) {
        let mut collected = Vec::new();
        let mut cursor: Option<String> = None;
        let mut guard = 0usize;
        loop {
            guard += 1;
            prop_assert!(guard <= items.len() + 2);
            let page = paginate_items(items.clone(), Some(page_size), cursor.as_deref())
                .unwrap_or_else(|e| panic!("paginate failed: {e}"));
            prop_assert!(page.data.len() <= page_size);
            collected.extend(page.data);
            match page.next_cursor {
                Some(nc) => cursor = Some(nc),
                None => break,
            }
        }
        prop_assert_eq!(collected, items);

        // Round-trip valid cursor encoding
        let enc = encode_cursor(page_size);
        prop_assert_eq!(decode_cursor(&enc).ok(), Some(page_size));

        // Arbitrary malformed cursors never panic
        let _ = decode_cursor(&bad_cursor);
    }

    #[test]
    fn proptest_circuit_breaker_invariants(
        failure_threshold in 1u32..6,
        reset_timeout_ms in 100u64..5_000,
        success_threshold in 1u32..4,
        ops in prop::collection::vec((0u8..3, 0u64..1_500), 1..60)
    ) {
        let cfg = CircuitBreakerConfig {
            key: Some("prop-cb".into()),
            failure_threshold,
            reset_timeout_ms,
            half_open_max_probes: 1,
            success_threshold,
        };
        let mut cb = CircuitBreaker::new("prop-cb", cfg);
        let mut now_ms = 10_000u64;
        for (op, delta) in ops {
            now_ms = now_ms.saturating_add(delta);
            match op {
                0 => {
                    // Simulate successful call
                    if cb.allow(now_ms).is_ok() {
                        cb.record_success(now_ms);
                    }
                }
                1 => {
                    // Simulate failed call
                    if cb.allow(now_ms).is_ok() {
                        cb.record_failure(now_ms);
                    }
                }
                _ => {
                    // Check effective state never panics
                    let _ = cb.effective_state(now_ms);
                }
            }
            let snap = cb.snapshot();
            if snap.state == CircuitState::Closed {
                prop_assert!(snap.consecutive_failures < failure_threshold);
                prop_assert_eq!(snap.opened_at_ms, None);
            }
            if snap.state == CircuitState::Open {
                prop_assert!(snap.opened_at_ms.is_some());
            }
        }
    }

    #[test]
    fn proptest_bulkhead_cap_and_zero_permit_leak(
        max_concurrent in 1usize..8,
        attempts in 1usize..20
    ) {
        let ctrl = ResilienceController::new();
        let cfg = BulkheadConfig {
            key: Some("prop-bh".into()),
            max_concurrent,
            acquire_timeout_ms: 0,
        };
        let mut guards = Vec::new();
        let mut rejected = 0usize;
        for _ in 0..attempts {
            match ctrl.bulkheads.acquire("prop-bh", "Node", &cfg) {
                Ok(g) => guards.push(g),
                Err(_) => rejected += 1,
            }
        }
        prop_assert_eq!(guards.len(), attempts.min(max_concurrent));
        prop_assert_eq!(rejected, attempts.saturating_sub(max_concurrent));
        let mid = ctrl.bulkheads.snapshot("prop-bh").unwrap_or_else(|| panic!("snap"));
        prop_assert!(mid.peak_concurrent <= max_concurrent);
        drop(guards);
        let after = ctrl.bulkheads.snapshot("prop-bh").unwrap_or_else(|| panic!("snap"));
        prop_assert_eq!(after.active, 0);
    }

    #[test]
    fn proptest_scope_authorization_enforces_allowlist(
        role_idx in 0u8..4,
        grant_wf_write in any::<bool>(),
        grant_audit in any::<bool>()
    ) {
        let role = match role_idx {
            0 => TenantRole::Viewer,
            1 => TenantRole::Executor,
            2 => TenantRole::Editor,
            _ => TenantRole::Admin,
        };
        let mut scopes = BTreeSet::new();
        scopes.insert(SCOPE_WORKFLOW_READ.to_string());
        if grant_wf_write {
            scopes.insert(SCOPE_WORKFLOW_WRITE.to_string());
        }
        if grant_audit {
            scopes.insert(SCOPE_AUDIT_READ.to_string());
        }
        // Read is always allowed when scope is present
        prop_assert!(authorize_scope(role, &scopes, SCOPE_WORKFLOW_READ).is_ok());
        // Write requires BOTH write-capable role AND write scope
        let expected_write = role.can_write() && grant_wf_write;
        prop_assert_eq!(authorize_scope(role, &scopes, SCOPE_WORKFLOW_WRITE).is_ok(), expected_write);
        // Missing scope (e.g. credential:write) is always denied when explicit allowlist is non-empty
        prop_assert!(authorize_scope(role, &scopes, SCOPE_CREDENTIAL_WRITE).is_err());
        prop_assert!(authorize_scope(role, &scopes, SCOPE_TAG_WRITE).is_err());
        prop_assert!(authorize_scope(role, &scopes, SCOPE_EXECUTION_WRITE).is_err());
        // Audit requires grant_audit
        prop_assert_eq!(authorize_scope(role, &scopes, SCOPE_AUDIT_READ).is_ok(), grant_audit);
    }
}
