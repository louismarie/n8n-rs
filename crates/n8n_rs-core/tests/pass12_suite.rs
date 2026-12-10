use base64::Engine as _;
use n8n_rs_core::{
    builtin_lint_rules, decode_protobuf_schemaless, decode_protobuf_with_schema,
    decode_raw_wire_fields, decode_varint, decode_zigzag_i32, decode_zigzag_i64,
    encode_protobuf_schemaless, encode_protobuf_with_schema, encode_raw_wire_fields, encode_varint,
    encode_zigzag_i32, encode_zigzag_i64, execute_http_request, execute_workflow_with_options,
    inspect_protobuf_wire, lint_workflow, lint_workflow_json, period_ym_from_unix,
    seconds_until_next_month, ApiKeySpec, CredentialRecord, ExecutionOptions, HttpRequestSpec,
    HttpSecurityPolicy, LintOptions, ProtoDecodeOptions, ProtoEncodeOptions, ProtoFieldDescriptor,
    ProtoFieldType, ProtoMessageDescriptor, ProtoSchema, ProtoUnknownField, ProtoWireType,
    ProtobufLimits, QuotaRejection, RawWireField, RawWireValue, ServerConfig,
    TenantMeteringController, TenantQuotaConfig, TenantRole, WebhookServer, Workflow,
    RULE_HARDCODED_SECRET, RULE_MISSING_HTTP_RETRY, RULE_MISSING_HTTP_TIMEOUT, RULE_SSRF_TARGET,
    RULE_UNAUTHENTICATED_WEBHOOK, RULE_UNBOUNDED_CYCLE, RULE_UNREACHABLE_NODE, SARIF_2_1_0_SCHEMA,
    SARIF_2_1_0_VERSION,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn parse_wf(v: Value) -> Workflow {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

type CapturedHttpLog = Arc<Mutex<Vec<(String, String)>>>;

fn spawn_loopback_http(
    responses: Vec<(u16, Value)>,
) -> (String, CapturedHttpLog, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_bg = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        for (status, body_val) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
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
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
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
            let head = String::from_utf8_lossy(&raw[..hend]).to_string();
            let body = String::from_utf8_lossy(&raw[(hend + 4).min(raw.len())..]).to_string();
            if let Ok(mut g) = cap_bg.lock() {
                g.push((head, body));
            }
            let body_s = serde_json::to_string(&body_val).unwrap_or_else(|_| "{}".into());
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_s}",
                body_s.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    (base_url, captured, handle)
}

// ============================================================================
// 1. GraphQL Client Node Tests (Pagination, OAuth2 401 Refresh, Errors, SSRF)
// ============================================================================

#[test]
fn graphql_cursor_pagination_fetches_all_pages_and_flattens() {
    let (base, captured, handle) = spawn_loopback_http(vec![
        (
            200,
            json!({
                "data": {
                    "orders": {
                        "nodes": [{"id": "O-1", "total": 10}, {"id": "O-2", "total": 20}],
                        "pageInfo": {"hasNextPage": true, "endCursor": "cur_1"}
                    }
                }
            }),
        ),
        (
            200,
            json!({
                "data": {
                    "orders": {
                        "nodes": [{"id": "O-3", "total": 30}],
                        "pageInfo": {"hasNextPage": true, "endCursor": "cur_2"}
                    }
                }
            }),
        ),
        (
            200,
            json!({
                "data": {
                    "orders": {
                        "nodes": [{"id": "O-4", "total": 40}],
                        "pageInfo": {"hasNextPage": false, "endCursor": "cur_3"}
                    }
                }
            }),
        ),
    ]);

    let wf = parse_wf(json!({
        "name": "GraphQL Cursor Pagination",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "FetchOrders",
                "type": "n8n-nodes-base.graphql",
                "parameters": {
                    "endpoint": format!("{base}/graphql"),
                    "operationName": "ListOrders",
                    "query": "query ListOrders($status: String!, $after: String) { orders(status: $status, after: $after) { nodes { id total } pageInfo { hasNextPage endCursor } } }",
                    "variables": {"status": "={{ $json.status }}"},
                    "headers": {"X-Trace": "gql-page-test"},
                    "pagination": {
                        "enabled": true,
                        "cursorVariable": "after",
                        "nodesPath": "data.orders.nodes",
                        "pageInfoPath": "data.orders.pageInfo",
                        "maxPages": 10
                    }
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "FetchOrders", "type": "main", "index": 0}]]}}
    }));

    let res = execute_workflow_with_options(
        &wf,
        vec![json!({"status": "PAID"})],
        &ExecutionOptions::default(),
    )
    .expect("execute paginated graphql");
    let _ = handle.join();

    let out = &res.node_outputs["FetchOrders"][0][0];
    assert_eq!(out["pagesFetched"], json!(3));
    assert_eq!(out["totalItems"], json!(4));
    assert_eq!(out["truncated"], json!(false));
    assert_eq!(out["stopReason"], json!("complete"));
    assert_eq!(out["items"].as_array().map(Vec::len), Some(4));

    let reqs = captured.lock().expect("captured lock");
    assert_eq!(reqs.len(), 3);
    assert!(reqs[0].1.contains("\"status\":\"PAID\""));
    assert!(!reqs[0].1.contains("\"after\""));
    assert!(reqs[1].1.contains("\"after\":\"cur_1\""));
    assert!(reqs[2].1.contains("\"after\":\"cur_2\""));
}

#[test]
fn graphql_duplicate_cursor_loop_guard_stops_safely() {
    let (base, _cap, handle) = spawn_loopback_http(vec![
        (
            200,
            json!({
                "data": {
                    "items": {
                        "nodes": [{"id": 1}],
                        "pageInfo": {"hasNextPage": true, "endCursor": "stuck_cursor"}
                    }
                }
            }),
        ),
        (
            200,
            json!({
                "data": {
                    "items": {
                        "nodes": [{"id": 2}],
                        "pageInfo": {"hasNextPage": true, "endCursor": "stuck_cursor"}
                    }
                }
            }),
        ),
    ]);

    let wf = parse_wf(json!({
        "name": "GraphQL Duplicate Cursor Guard",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Fetch",
                "type": "n8n-nodes-base.graphql",
                "parameters": {
                    "endpoint": format!("{base}/graphql"),
                    "query": "query($after: String) { items(after: $after) { nodes { id } pageInfo { hasNextPage endCursor } } }",
                    "pagination": {
                        "enabled": true,
                        "nodesPath": "data.items.nodes",
                        "maxPages": 10
                    }
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "Fetch", "type": "main", "index": 0}]]}}
    }));

    let res = execute_workflow_with_options(&wf, vec![json!({})], &ExecutionOptions::default())
        .expect("execute duplicate cursor guard");
    let _ = handle.join();

    let out = &res.node_outputs["Fetch"][0][0];
    assert_eq!(out["pagesFetched"], json!(2));
    assert_eq!(out["truncated"], json!(true));
    assert_eq!(out["stopReason"], json!("duplicateCursor"));
}

#[test]
fn graphql_oauth2_401_auto_refresh_and_zero_leak_redaction() {
    let (base, captured, handle) = spawn_loopback_http(vec![
        (401, json!({"error": "invalid_token"})),
        (
            200,
            json!({
                "access_token": "fresh_gql_oauth_access_9999",
                "refresh_token": "rotated_gql_refresh_8888",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
        ),
        (
            200,
            json!({
                "data": {"viewer": {"login": "ada", "echo": "fresh_gql_oauth_access_9999"}}
            }),
        ),
    ]);

    let wf = parse_wf(json!({
        "name": "GraphQL OAuth2 Refresh",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Viewer",
                "type": "n8n-nodes-base.graphql",
                "credentials": {"oAuth2Api": {"id": "gql-oauth", "name": "GQL OAuth"}},
                "parameters": {
                    "endpoint": format!("{base}/graphql"),
                    "query": "query { viewer { login echo } }"
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "Viewer", "type": "main", "index": 0}]]}}
    }));

    let mut creds = BTreeMap::new();
    creds.insert(
        "gql-oauth".to_string(),
        CredentialRecord {
            id: "gql-oauth".into(),
            name: "GQL OAuth".into(),
            cred_type: "oAuth2Api".into(),
            data: json!({
                "access_token": "stale_gql_access_1111",
                "refresh_token": "orig_gql_refresh_2222",
                "tokenUrl": format!("{base}/oauth/token"),
                "clientId": "gql-app",
                "clientSecret": "gql_client_secret_3333"
            }),
        },
    );

    let res = execute_workflow_with_options(
        &wf,
        vec![json!({})],
        &ExecutionOptions {
            credentials: creds,
            ..ExecutionOptions::default()
        },
    )
    .expect("execute graphql oauth2 refresh");
    let _ = handle.join();

    assert_eq!(
        res.node_outputs["Viewer"][0][0]["data"]["viewer"]["login"],
        json!("ada")
    );
    let dumped = serde_json::to_string(&res).expect("serialize result");
    for secret in [
        "stale_gql_access_1111",
        "fresh_gql_oauth_access_9999",
        "orig_gql_refresh_2222",
        "rotated_gql_refresh_8888",
        "gql_client_secret_3333",
    ] {
        assert!(!dumped.contains(secret), "leaked secret {secret}");
    }
    let reqs = captured.lock().expect("cap");
    assert_eq!(reqs.len(), 3);
    assert!(reqs[0].0.contains("Bearer stale_gql_access_1111"));
    assert!(reqs[2].0.contains("Bearer fresh_gql_oauth_access_9999"));
}

#[test]
fn graphql_ssrf_blocks_cloud_metadata() {
    let wf = parse_wf(json!({
        "name": "GraphQL SSRF Block",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "EvilGql",
                "type": "n8n-nodes-base.graphql",
                "parameters": {
                    "endpoint": "http://169.254.169.254/latest/meta-data/",
                    "query": "query { meta }"
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "EvilGql", "type": "main", "index": 0}]]}}
    }));

    let err = execute_workflow_with_options(
        &wf,
        vec![json!({})],
        &ExecutionOptions {
            http_security_policy: HttpSecurityPolicy::strict(),
            ..ExecutionOptions::default()
        },
    )
    .expect_err("SSRF must block metadata endpoint");
    assert!(err.to_string().contains("SSRF blocked"));
}

// ============================================================================
// 2. Pure-Rust Protobuf v3 Wire-Format Codec Unit + Proptest Fuzzing
// ============================================================================

#[test]
fn protobuf_canonical_wire_vectors_and_unknown_field_preservation() {
    // Official protobuf spec vector: field 1 varint = 150 -> bytes [0x08, 0x96, 0x01]
    let mut vbuf = Vec::new();
    encode_varint(150, &mut vbuf);
    assert_eq!(vbuf, vec![0x96, 0x01]);
    let mut pos = 0;
    assert_eq!(decode_varint(&vbuf, &mut pos).expect("decode 150"), 150);

    // Zig-zag vectors from Google Protobuf spec
    assert_eq!(encode_zigzag_i32(0), 0);
    assert_eq!(encode_zigzag_i32(-1), 1);
    assert_eq!(encode_zigzag_i32(1), 2);
    assert_eq!(encode_zigzag_i32(-2), 3);
    assert_eq!(encode_zigzag_i32(i32::MAX), 4_294_967_294);
    assert_eq!(encode_zigzag_i32(i32::MIN), 4_294_967_295);
    assert_eq!(decode_zigzag_i32(encode_zigzag_i32(i32::MIN)), i32::MIN);
    assert_eq!(decode_zigzag_i64(encode_zigzag_i64(i64::MIN)), i64::MIN);
    assert_eq!(decode_zigzag_i64(encode_zigzag_i64(i64::MAX)), i64::MAX);

    // Full v2 schema (has extra fields 99 & 100 unknown to v1 reader)
    let schema_v2 = ProtoSchema {
        fields: vec![
            ProtoFieldDescriptor {
                number: 1,
                name: "id".into(),
                field_type: ProtoFieldType::Uint64,
                repeated: false,
                packed: None,
                message: None,
                fields: vec![],
                enum_values: BTreeMap::new(),
            },
            ProtoFieldDescriptor {
                number: 2,
                name: "delta".into(),
                field_type: ProtoFieldType::Sint32,
                repeated: false,
                packed: None,
                message: None,
                fields: vec![],
                enum_values: BTreeMap::new(),
            },
            ProtoFieldDescriptor {
                number: 99,
                name: "futureTag".into(),
                field_type: ProtoFieldType::String,
                repeated: false,
                packed: None,
                message: None,
                fields: vec![],
                enum_values: BTreeMap::new(),
            },
            ProtoFieldDescriptor {
                number: 100,
                name: "futureFixed".into(),
                field_type: ProtoFieldType::Fixed32,
                repeated: false,
                packed: None,
                message: None,
                fields: vec![],
                enum_values: BTreeMap::new(),
            },
        ],
        messages: BTreeMap::new(),
    };
    let schema_v1 = ProtoSchema {
        fields: schema_v2.fields[0..2].to_vec(),
        messages: BTreeMap::new(),
    };

    let v2_msg =
        json!({"id": 42, "delta": -77, "futureTag": "v2-ext", "futureFixed": 0x12345678u32});
    let wire_v2 = encode_protobuf_with_schema(&v2_msg, &schema_v2, ProtoEncodeOptions::default())
        .expect("encode v2");

    // Decode with v1 schema -> preserves fields 99 & 100 in `_unknownFields`
    let mut decoded_v1 =
        decode_protobuf_with_schema(&wire_v2, &schema_v1, ProtoDecodeOptions::default())
            .expect("decode v1");
    assert_eq!(decoded_v1["id"], json!(42));
    assert_eq!(decoded_v1["delta"], json!(-77));
    assert_eq!(
        decoded_v1["_unknownFields"].as_array().map(Vec::len),
        Some(2)
    );

    // Mutate known field and re-encode with v1 schema -> v2 reader still recovers future fields!
    decoded_v1["delta"] = json!(-88);
    let reencoded =
        encode_protobuf_with_schema(&decoded_v1, &schema_v1, ProtoEncodeOptions::default())
            .expect("reencode v1");
    let recovered_v2 =
        decode_protobuf_with_schema(&reencoded, &schema_v2, ProtoDecodeOptions::default())
            .expect("decode v2 again");
    assert_eq!(recovered_v2["id"], json!(42));
    assert_eq!(recovered_v2["delta"], json!(-88));
    assert_eq!(recovered_v2["futureTag"], json!("v2-ext"));
    assert_eq!(recovered_v2["futureFixed"], json!(0x12345678u32));
}

#[test]
fn protobuf_rejects_malformed_varint_invalid_wire_type_and_depth_cap() {
    // 1. Overlong 11-byte varint
    let overlong = [
        0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
    ];
    assert!(decode_raw_wire_fields(&overlong, ProtobufLimits::default()).is_err());

    // 2. 10th byte > 0x01 overflow
    let overflow_10 = [
        0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02,
    ];
    assert!(decode_raw_wire_fields(&overflow_10, ProtobufLimits::default()).is_err());

    // 3. Truncated varint
    let trunc_varint = [0x08, 0x81];
    assert!(decode_raw_wire_fields(&trunc_varint, ProtobufLimits::default()).is_err());

    // 4. Truncated length-delimited
    let trunc_len = [0x0a, 0x05, b'a', b'b'];
    assert!(decode_raw_wire_fields(&trunc_len, ProtobufLimits::default()).is_err());

    // 5. Invalid wire type 6 / field number 0
    assert!(decode_raw_wire_fields(&[0x0e, 0x01], ProtobufLimits::default()).is_err());
    assert!(decode_raw_wire_fields(&[0x00, 0x01], ProtobufLimits::default()).is_err());

    // 6. Depth cap rejection on recursive nested message
    let mut messages = BTreeMap::new();
    messages.insert(
        "Node".to_string(),
        ProtoMessageDescriptor {
            fields: vec![ProtoFieldDescriptor {
                number: 1,
                name: "child".into(),
                field_type: ProtoFieldType::Message,
                repeated: false,
                packed: None,
                message: Some("Node".into()),
                fields: vec![],
                enum_values: BTreeMap::new(),
            }],
        },
    );
    let schema = ProtoSchema {
        fields: vec![ProtoFieldDescriptor {
            number: 1,
            name: "child".into(),
            field_type: ProtoFieldType::Message,
            repeated: false,
            packed: None,
            message: Some("Node".into()),
            fields: vec![],
            enum_values: BTreeMap::new(),
        }],
        messages,
    };

    // Build depth-5 nested payload
    let mut payload = Vec::new();
    for _ in 0..5 {
        let mut next = Vec::new();
        next.push(0x0a);
        encode_varint(payload.len() as u64, &mut next);
        next.extend_from_slice(&payload);
        payload = next;
    }
    let tight_limits = ProtobufLimits {
        max_bytes: 1024,
        max_depth: 3,
        max_fields: 100,
    };
    let err = decode_protobuf_with_schema(
        &payload,
        &schema,
        ProtoDecodeOptions {
            limits: tight_limits,
            ..ProtoDecodeOptions::default()
        },
    )
    .expect_err("depth 5 must fail max_depth=3");
    assert!(err.to_string().contains("depth"));

    // Schemaless & inspect sanity
    let raw_bytes =
        encode_protobuf_schemaless(&json!({"1": 7, "2": "hello"}), ProtobufLimits::default())
            .expect("schemaless encode");
    let dec = decode_protobuf_schemaless(&raw_bytes, ProtobufLimits::default())
        .expect("schemaless decode");
    assert_eq!(dec, json!({"1": 7, "2": "hello"}));
    let insp = inspect_protobuf_wire(&raw_bytes, ProtobufLimits::default()).expect("inspect");
    assert_eq!(insp["fieldCount"], json!(2));
}

// ============================================================================
// 3. Multi-Tenant Metering, Quotas, Concurrency & Usage API Tests
// ============================================================================

#[test]
fn tenant_metering_enforces_concurrency_cap_across_threads_with_raii_cleanup() {
    let mut quotas = BTreeMap::new();
    quotas.insert(
        "acme".to_string(),
        TenantQuotaConfig {
            monthly_execution_quota: Some(100),
            max_concurrent_executions: Some(2),
            webhook_rate_limit_per_min: None,
            webhook_burst: None,
            api_rate_limit_per_min: None,
            api_burst: None,
        },
    );
    let ctrl = Arc::new(TenantMeteringController::new(
        None,
        quotas,
        Some(1_765_000_000),
    ));
    let barrier = Arc::new(Barrier::new(6));
    let admitted = Arc::new(Mutex::new(0usize));
    let rejected = Arc::new(Mutex::new(0usize));

    let mut handles = Vec::new();
    for _ in 0..6 {
        let c = Arc::clone(&ctrl);
        let b = Arc::clone(&barrier);
        let adm = Arc::clone(&admitted);
        let rej = Arc::clone(&rejected);
        handles.push(thread::spawn(move || {
            b.wait();
            match c.acquire_execution_slot("acme", None) {
                Ok(_guard) => {
                    assert!(c.active_concurrent("acme") <= 2);
                    if let Ok(mut g) = adm.lock() {
                        *g += 1;
                    }
                    thread::sleep(Duration::from_millis(30));
                }
                Err(QuotaRejection::ConcurrencyLimitExceeded { limit, .. }) => {
                    assert_eq!(limit, 2);
                    if let Ok(mut g) = rej.lock() {
                        *g += 1;
                    }
                }
                Err(other) => panic!("unexpected rejection: {other:?}"),
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    assert_eq!(*admitted.lock().expect("adm"), 2);
    assert_eq!(*rejected.lock().expect("rej"), 4);
    assert_eq!(ctrl.active_concurrent("acme"), 0);
}

#[test]
fn live_server_usage_api_prometheus_and_restart_persistence() {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("n8n-rs-p12-usage-{ts}.db"));

    let wf = parse_wf(json!({
        "id": "wf-meter-1",
        "name": "Metered Flow",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "meter"}},
            {"id": "2", "name": "Tag", "type": "n8n-nodes-base.set", "parameters": {"assignments": {"assignments": [{"id": "a1", "name": "ok", "value": true, "type": "boolean"}]}}}
        ],
        "connections": {"Hook": {"main": [[{"node": "Tag", "type": "main", "index": 0}]]}}
    }));

    let mut quotas = BTreeMap::new();
    quotas.insert(
        "tenant-a".to_string(),
        TenantQuotaConfig {
            monthly_execution_quota: Some(2),
            max_concurrent_executions: Some(2),
            webhook_rate_limit_per_min: Some(60),
            webhook_burst: Some(5),
            api_rate_limit_per_min: Some(120),
            api_burst: Some(10),
        },
    );
    let mut tw = BTreeMap::new();
    tw.insert("tenant-a".to_string(), vec![wf]);

    let start_ts = 1_798_761_540i64; // 2026-12-31T23:59:00Z
    let api_keys = vec![ApiKeySpec {
        key: "p12_key_tenant_a".into(),
        tenant_id: "tenant-a".into(),
        role: TenantRole::Viewer,
        subject: "viewer-a".into(),
        scopes: vec!["usage:read".into()],
    }];

    let srv1 = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        tenant_workflows: tw.clone(),
        api_keys: api_keys.clone(),
        tenant_quotas: quotas.clone(),
        db_path: Some(db_path.clone()),
        now_override_unix: Some(start_ts),
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .expect("start srv1");

    let mut wh_hdrs = BTreeMap::new();
    wh_hdrs.insert("Content-Type".into(), "application/json".into());

    for expected_status in [200u16, 200u16, 429u16] {
        let r = execute_http_request(&HttpRequestSpec {
            method: "POST".into(),
            url: format!("{}/webhook/t/tenant-a/meter", srv1.base_url()),
            headers: wh_hdrs.clone(),
            query: BTreeMap::new(),
            body: Some("{}".into()),
            body_json: None,
            timeout_ms: 5_000,
        })
        .expect("webhook call");
        assert_eq!(r.status, expected_status);
        if expected_status == 429 {
            assert!(r.headers.contains_key("retry-after"));
            assert_eq!(
                r.headers.get("x-quota-remaining").map(String::as_str),
                Some("0")
            );
        }
    }

    let metrics_body = srv1.render_prometheus();
    assert!(metrics_body.contains("n8n_rs_tenant_executions_total{tenant=\"tenant-a\",workflow_id=\"wf-meter-1\",status=\"success\"} 2"));
    assert!(metrics_body.contains(
        "n8n_rs_tenant_node_steps_total{tenant=\"tenant-a\",workflow_id=\"wf-meter-1\"} 4"
    ));
    assert!(metrics_body.contains(
        "n8n_rs_tenant_rate_limited_total{tenant=\"tenant-a\",kind=\"monthly_quota\"} 1"
    ));
    srv1.shutdown();

    // Restart server against the SAME SQLite file: monthly quota remains enforced in 2026-12,
    // and GET /api/v1/usage reflects persisted counters!
    let srv2 = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        tenant_workflows: tw,
        api_keys,
        tenant_quotas: quotas,
        db_path: Some(db_path.clone()),
        now_override_unix: Some(start_ts + 10),
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .expect("start srv2");

    let r_still_blocked = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/t/tenant-a/meter", srv2.base_url()),
        headers: wh_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("post-restart blocked");
    assert_eq!(r_still_blocked.status, 429);

    let mut api_hdrs = BTreeMap::new();
    api_hdrs.insert("X-N8N-API-KEY".into(), "p12_key_tenant_a".into());
    let usage_dec = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/usage?period=2026-12", srv2.base_url()),
        headers: api_hdrs,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("get usage");
    assert_eq!(usage_dec.status, 200);
    assert_eq!(usage_dec.body_json["period"], json!("2026-12"));
    assert_eq!(usage_dec.body_json["totals"]["executionsTotal"], json!(2));
    assert_eq!(usage_dec.body_json["totals"]["nodeStepsTotal"], json!(4));
    assert_eq!(usage_dec.body_json["totals"]["quotaRejected"], json!(2));
    assert_eq!(
        usage_dec.body_json["quota"]["monthlyExecutionsRemaining"],
        json!(0)
    );

    // Advance clock into 2027-01 -> fresh monthly quota succeeds!
    srv2.set_clock_override_unix(Some(start_ts + 120));
    let r_jan = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/t/tenant-a/meter", srv2.base_url()),
        headers: wh_hdrs,
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("jan call");
    assert_eq!(r_jan.status, 200);

    srv2.shutdown();
    let _ = std::fs::remove_file(&db_path);
}

// ============================================================================
// 4. Workflow Security & Reliability SARIF 2.1.0 Linter Tests
// ============================================================================

#[test]
fn sarif_linter_detects_all_seven_rules_and_redacts_secrets() {
    let synth_tok = format!("{}{}UnitTestSecret9988", "gh", "p_");
    let synth_key = format!("{}{}UnitTestKey7766", "sk_", "live_");
    let synth_hook = format!(
        "https://hooks.example.test{}/T1/B2/SecretPart99",
        "/services"
    );

    let wf_json = serde_json::to_string_pretty(&json!({
        "name": "Vulnerable Sample",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "OpenHook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"httpMethod": "POST", "path": "open-hook"}
            },
            {
                "id": "2",
                "name": "MetaHttp",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "url": "http://169.254.169.254/latest/meta-data/",
                    "headers": {
                        "Authorization": format!("Bearer {synth_tok}"),
                        "X-Custom": synth_key
                    }
                }
            },
            {
                "id": "3",
                "name": "LoopA",
                "type": "n8n-nodes-base.set",
                "parameters": {"webhook": synth_hook}
            },
            {
                "id": "4",
                "name": "LoopB",
                "type": "n8n-nodes-base.noOp",
                "parameters": {}
            },
            {
                "id": "5",
                "name": "OrphanNode",
                "type": "n8n-nodes-base.set",
                "parameters": {}
            }
        ],
        "connections": {
            "OpenHook": {"main": [[{"node": "MetaHttp", "type": "main", "index": 0}]]},
            "MetaHttp": {"main": [[{"node": "LoopA", "type": "main", "index": 0}]]},
            "LoopA": {"main": [[{"node": "LoopB", "type": "main", "index": 0}]]},
            "LoopB": {"main": [[{"node": "LoopA", "type": "main", "index": 0}]]}
        }
    }))
    .expect("serialize wf");

    let report = lint_workflow_json(&wf_json, &LintOptions::default()).expect("lint");
    assert!(!report.valid);
    let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in [
        RULE_HARDCODED_SECRET,
        RULE_SSRF_TARGET,
        RULE_UNAUTHENTICATED_WEBHOOK,
        RULE_MISSING_HTTP_TIMEOUT,
        RULE_MISSING_HTTP_RETRY,
        RULE_UNREACHABLE_NODE,
        RULE_UNBOUNDED_CYCLE,
    ] {
        assert!(
            rules.contains(expected),
            "missing rule {expected} in {rules:?}"
        );
    }

    let sarif = report.to_sarif_json("workflows/vulnerable.json");
    assert_eq!(sarif["$schema"], json!(SARIF_2_1_0_SCHEMA));
    assert_eq!(sarif["version"], json!(SARIF_2_1_0_VERSION));
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .map(Vec::len),
        Some(builtin_lint_rules().len())
    );
    assert_eq!(
        sarif["runs"][0]["results"].as_array().map(Vec::len),
        Some(report.findings.len())
    );

    // Zero secret leakage in BOTH JSON and SARIF outputs
    let s1 = serde_json::to_string(&report).expect("rep json");
    let s2 = serde_json::to_string(&sarif).expect("sarif json");
    for sec in [&synth_tok, &synth_key, &synth_hook] {
        assert!(!s1.contains(sec));
        assert!(!s2.contains(sec));
    }
}

// ============================================================================
// 5. Property-Based Fuzzing Suites (`PROPTEST_CASES=1000`)
// ============================================================================

proptest! {
    #[test]
    fn prop_zigzag_and_varint_exact_roundtrip(
        v_u64 in any::<u64>(),
        v_i32 in any::<i32>(),
        v_i64 in any::<i64>(),
    ) {
        let mut buf = Vec::new();
        encode_varint(v_u64, &mut buf);
        prop_assert!(buf.len() <= 10);
        let mut pos = 0usize;
        let dec = decode_varint(&buf, &mut pos).expect("decode varint");
        prop_assert_eq!(dec, v_u64);
        prop_assert_eq!(pos, buf.len());

        prop_assert_eq!(decode_zigzag_i32(encode_zigzag_i32(v_i32)), v_i32);
        prop_assert_eq!(decode_zigzag_i64(encode_zigzag_i64(v_i64)), v_i64);
    }

    #[test]
    fn prop_protobuf_schema_message_lossless_roundtrip(
        id in any::<u64>(),
        s32 in any::<i32>(),
        s64 in any::<i64>(),
        flag in any::<bool>(),
        f32_bits in any::<u32>(),
        f64_bits in any::<u64>(),
        name in "[A-Za-z0-9 _-]{0,32}",
        raw_bytes in prop::collection::vec(any::<u8>(), 0..24),
        packed_vals in prop::collection::vec(any::<i32>(), 1..12),
        unk_varint in any::<u64>(),
    ) {
        let schema = ProtoSchema {
            fields: vec![
                ProtoFieldDescriptor { number: 1, name: "id".into(), field_type: ProtoFieldType::Uint64, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 2, name: "s32".into(), field_type: ProtoFieldType::Sint32, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 3, name: "s64".into(), field_type: ProtoFieldType::Sint64, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 4, name: "flag".into(), field_type: ProtoFieldType::Bool, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 5, name: "f32".into(), field_type: ProtoFieldType::Fixed32, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 6, name: "f64".into(), field_type: ProtoFieldType::Fixed64, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 7, name: "name".into(), field_type: ProtoFieldType::String, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 8, name: "raw".into(), field_type: ProtoFieldType::Bytes, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 9, name: "nums".into(), field_type: ProtoFieldType::Sint32, repeated: true, packed: Some(true), message: None, fields: vec![], enum_values: BTreeMap::new() },
            ],
            messages: BTreeMap::new(),
        };

        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_bytes);
        let msg = json!({
            "id": id,
            "s32": s32,
            "s64": s64,
            "flag": flag,
            "f32": f32_bits,
            "f64": f64_bits,
            "name": name,
            "raw": b64,
            "nums": packed_vals,
            "_unknownFields": [
                ProtoUnknownField { number: 77, wire_type: ProtoWireType::Varint as u8, value: Value::from(unk_varint) }
            ]
        });

        let wire = encode_protobuf_with_schema(&msg, &schema, ProtoEncodeOptions::default())
            .expect("encode");
        let decoded = decode_protobuf_with_schema(&wire, &schema, ProtoDecodeOptions::default())
            .expect("decode");
        prop_assert_eq!(&decoded, &msg);

        // Deterministic re-encoding produces byte-identical wire bytes
        let wire2 = encode_protobuf_with_schema(&decoded, &schema, ProtoEncodeOptions::default())
            .expect("reencode");
        prop_assert_eq!(wire2, wire);
    }

    #[test]
    fn prop_protobuf_arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..256)) {
        let limits = ProtobufLimits { max_bytes: 512, max_depth: 8, max_fields: 256 };
        let _ = decode_raw_wire_fields(&data, limits);
        let _ = decode_protobuf_schemaless(&data, limits);
        let _ = inspect_protobuf_wire(&data, limits);
        let schema = ProtoSchema {
            fields: vec![
                ProtoFieldDescriptor { number: 1, name: "a".into(), field_type: ProtoFieldType::Sint64, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 2, name: "b".into(), field_type: ProtoFieldType::String, repeated: false, packed: None, message: None, fields: vec![], enum_values: BTreeMap::new() },
                ProtoFieldDescriptor { number: 3, name: "c".into(), field_type: ProtoFieldType::Int32, repeated: true, packed: Some(true), message: None, fields: vec![], enum_values: BTreeMap::new() },
            ],
            messages: BTreeMap::new(),
        };
        let _ = decode_protobuf_with_schema(&data, &schema, ProtoDecodeOptions { limits, ..ProtoDecodeOptions::default() });

        // Round-trip valid raw fields when decoding succeeded
        if let Ok(raw) = decode_raw_wire_fields(&data, limits) {
            let re = encode_raw_wire_fields(&raw, limits).expect("reencode valid raw");
            let dec2 = decode_raw_wire_fields(&re, limits).expect("redecode valid raw");
            prop_assert_eq!(dec2, raw);
        }
    }

    #[test]
    fn prop_metering_quota_and_concurrency_conservation(
        monthly_cap in 1u64..12,
        conc_cap in 1usize..5,
        ops in prop::collection::vec(0u8..4, 1..40),
        start_unix in 1_700_000_000i64..1_850_000_000i64,
    ) {
        let mut quotas = BTreeMap::new();
        quotas.insert(
            "t1".to_string(),
            TenantQuotaConfig {
                monthly_execution_quota: Some(monthly_cap),
                max_concurrent_executions: Some(conc_cap),
                webhook_rate_limit_per_min: Some(60),
                webhook_burst: Some(3),
                api_rate_limit_per_min: Some(60),
                api_burst: Some(3),
            },
        );
        let ctrl = TenantMeteringController::new(None, quotas, Some(start_unix));
        let mut guards = Vec::new();
        let mut admitted_in_period: BTreeMap<String, u64> = BTreeMap::new();

        for op in ops {
            match op {
                0 => {
                    let cur_period = ctrl.current_period();
                    match ctrl.acquire_execution_slot("t1", None) {
                        Ok(g) => {
                            let c = admitted_in_period.entry(cur_period).or_insert(0);
                            *c += 1;
                            prop_assert!(*c <= monthly_cap);
                            prop_assert!(ctrl.active_concurrent("t1") <= conc_cap);
                            guards.push(g);
                        }
                        Err(QuotaRejection::ConcurrencyLimitExceeded { active, limit, .. }) => {
                            prop_assert!(active >= limit);
                        }
                        Err(QuotaRejection::MonthlyQuotaExceeded { used, limit, retry_after_secs, .. }) => {
                            prop_assert!(used >= limit);
                            prop_assert!(retry_after_secs >= 1);
                        }
                        Err(_) => {}
                    }
                }
                1 => {
                    let _ = guards.pop();
                    prop_assert_eq!(ctrl.active_concurrent("t1"), guards.len());
                }
                2 => {
                    let _ = ctrl.check_webhook_rate_limit("t1");
                }
                _ => {
                    ctrl.advance_clock_secs(400_000);
                }
            }
        }
        drop(guards);
        prop_assert_eq!(ctrl.active_concurrent("t1"), 0);
        prop_assert!(seconds_until_next_month(start_unix) >= 1);
        prop_assert_eq!(period_ym_from_unix(start_unix).len(), 7);
    }

    #[test]
    fn prop_lint_arbitrary_graphs_never_panic_and_emit_valid_sarif(
        edges in prop::collection::vec((0usize..6, 0usize..6), 0..16),
        active in any::<bool>(),
        auth_enabled in any::<bool>(),
    ) {
        let mut nodes = vec![json!({
            "id": "0",
            "name": "N0",
            "type": "n8n-nodes-base.webhook",
            "parameters": {
                "path": "fuzz",
                "authentication": if auth_enabled { "headerAuth" } else { "none" }
            }
        })];
        for i in 1..6 {
            let nt = match i % 3 {
                0 => "n8n-nodes-base.httpRequest",
                1 => "n8n-nodes-base.set",
                _ => "n8n-nodes-base.if",
            };
            nodes.push(json!({
                "id": i.to_string(),
                "name": format!("N{i}"),
                "type": nt,
                "parameters": {"url": "https://api.example.com/items"}
            }));
        }
        let mut conns_map = serde_json::Map::new();
        for (src, dst) in edges {
            let key = format!("N{src}");
            let entry = conns_map
                .entry(key)
                .or_insert_with(|| json!({"main": [[]]}));
            if let Some(arr) = entry["main"][0].as_array_mut() {
                arr.push(json!({"node": format!("N{dst}"), "type": "main", "index": 0}));
            }
        }
        let wf = parse_wf(json!({
            "name": "FuzzGraph",
            "active": active,
            "nodes": nodes,
            "connections": conns_map
        }));
        let rep1 = lint_workflow(&wf, &LintOptions::default());
        let rep2 = lint_workflow(&wf, &LintOptions::default());
        prop_assert_eq!(&rep1, &rep2);

        let sarif = rep1.to_sarif_json("fuzz.json");
        prop_assert_eq!(sarif["version"].as_str(), Some(SARIF_2_1_0_VERSION));
        prop_assert_eq!(
            sarif["runs"][0]["results"].as_array().map(Vec::len),
            Some(rep1.findings.len())
        );
    }
}

#[test]
fn raw_wire_field_helper_encodes_all_wire_types() {
    let fields = vec![
        RawWireField {
            number: 1,
            wire_type: ProtoWireType::Varint,
            value: RawWireValue::Varint(300),
        },
        RawWireField {
            number: 2,
            wire_type: ProtoWireType::Fixed64,
            value: RawWireValue::Fixed64(0x0102030405060708),
        },
        RawWireField {
            number: 3,
            wire_type: ProtoWireType::LengthDelimited,
            value: RawWireValue::LengthDelimited(b"abc".to_vec()),
        },
        RawWireField {
            number: 4,
            wire_type: ProtoWireType::Fixed32,
            value: RawWireValue::Fixed32(0x11223344),
        },
    ];
    let bytes = encode_raw_wire_fields(&fields, ProtobufLimits::default()).expect("encode raw");
    let decoded = decode_raw_wire_fields(&bytes, ProtobufLimits::default()).expect("decode raw");
    assert_eq!(decoded, fields);
}
