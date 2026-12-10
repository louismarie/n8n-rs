use n8n_rs_core::{
    compute_canary_bucket, escape_json_pointer_segment, execute_http_request,
    execute_workflow_with_options, join_json_pointer, run_sql_transform, validate_json_schema,
    validate_json_schema_with_options, validate_sql_transform_query, ApiKeySpec, CanaryController,
    CanaryPolicyConfig, CanaryState, CanaryTrack, ExecutionOptions, HttpRequestSpec,
    SchemaValidateOptions, ServerConfig, SqlTransformOptions, Storage, TenantRole, Workflow,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tid = format!("{:?}", thread::current().id());
        let tid_clean: String = tid.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        let p = std::env::temp_dir().join(format!("n8n_rs_p14_{prefix}_{tid_clean}_{nanos}.db"));
        Self(p)
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(format!("{}-wal", self.0.display()));
        let _ = fs::remove_file(format!("{}-shm", self.0.display()));
    }
}

fn webhook_wf_versioned(id: &str, path: &str, version_tag: &str, fail: bool) -> Workflow {
    let body_node = if fail {
        json!({
            "id": "2",
            "name": "Handle",
            "type": "n8n-nodes-base.stopAndError",
            "parameters": { "errorMessage": format!("canary {version_tag} exploded") }
        })
    } else {
        json!({
            "id": "2",
            "name": "Handle",
            "type": "n8n-nodes-base.respondToWebhook",
            "parameters": {
                "respondWith": "json",
                "responseCode": 200,
                "responseBody": format!("={{{{ {{ \"version\": \"{version_tag}\", \"orderId\": $json.body.orderId }} }}}}")
            }
        })
    };
    serde_json::from_value(json!({
        "id": id,
        "name": format!("Canary WF {version_tag}"),
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "path": path, "httpMethod": "POST" }
            },
            body_node
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Handle", "type": "main", "index": 0 }]] }
        }
    }))
    .expect("valid versioned webhook workflow")
}

// ============================================================================
// 1. Canary Traffic Splitter & Auto-Rollback Controller Tests
// ============================================================================

#[test]
fn canary_controller_deterministic_stickiness_windows_and_auto_rollback() {
    let ctrl = CanaryController::new();
    let policy = CanaryPolicyConfig {
        stable_version: 1,
        canary_version: 2,
        weight_pct: 50,
        max_error_rate_pct: 20.0,
        min_samples: 5,
        window_size: 20,
        max_p95_latency_us: None,
        auto_rollback: true,
    };
    let rec = ctrl
        .configure("default", "wf-orders", &policy, None, None)
        .expect("configure canary");
    assert_eq!(rec.state, CanaryState::Active);
    assert_eq!(rec.weight_pct, 50);

    // Sticky routing: same key ALWAYS hits same track & bucket
    let (d1, _) = ctrl
        .route("default", "wf-orders", "idem-retry-key-42")
        .expect("route");
    for _ in 0..10 {
        let (d_again, _) = ctrl
            .route("default", "wf-orders", "idem-retry-key-42")
            .expect("route again");
        assert_eq!(d1, d_again);
    }

    // Track separate stable & canary latency/error windows
    for i in 0..4u64 {
        let (rep, _) = ctrl
            .record_outcome(
                "default",
                "wf-orders",
                CanaryTrack::Stable,
                true,
                100 + i * 10,
                1000,
            )
            .expect("record stable")
            .expect("exists");
        assert!(!rep.auto_rolled_back);
    }

    // First 4 canary samples: 2 errors, 2 successes -> 50% error rate, but min_samples=5 NOT reached yet!
    for (idx, ok) in [(0u64, false), (1, true), (2, false), (3, true)] {
        let (rep, _) = ctrl
            .record_outcome(
                "default",
                "wf-orders",
                CanaryTrack::Canary,
                ok,
                500 + idx * 50,
                1001,
            )
            .expect("record canary")
            .expect("exists");
        assert!(
            !rep.auto_rolled_back,
            "must not rollback before min_samples"
        );
        assert_eq!(rep.state, CanaryState::Active);
    }

    // 5th canary sample (success): 2/5 = 40% > 20% with min_samples=5 reached -> TRIPS AUTO-ROLLBACK!
    let (rep5, _) = ctrl
        .record_outcome("default", "wf-orders", CanaryTrack::Canary, true, 900, 1002)
        .expect("record 5th canary")
        .expect("exists");
    assert!(rep5.auto_rolled_back);
    assert_eq!(rep5.state, CanaryState::RolledBack);
    assert_eq!(rep5.weight_pct, 0);
    assert_eq!(rep5.canary_error_rate_pct, 40.0);
    assert!(rep5
        .rollback_reason
        .as_deref()
        .unwrap_or("")
        .contains("auto-rollback"));

    // After auto-rollback, 100% of routing keys route to Stable v1
    for i in 0..50 {
        let (dec, _) = ctrl
            .route("default", "wf-orders", &format!("post-rollback-key-{i}"))
            .expect("route");
        assert_eq!(dec.track, CanaryTrack::Stable);
        assert_eq!(dec.version, 1);
    }

    let status = ctrl.status("default", "wf-orders").expect("status");
    assert_eq!(status.stable_stats.total_requests, 4);
    assert_eq!(status.stable_stats.error_rate_pct, 0.0);
    assert_eq!(status.stable_stats.p95_latency_us, 130);
    assert_eq!(status.canary_stats.total_requests, 5);
    assert_eq!(status.canary_stats.total_errors, 2);
    assert_eq!(status.canary_stats.p95_latency_us, 900);
}

#[test]
fn canary_live_webhook_server_split_auto_rollback_promote_and_restart() {
    let tmp = TempFileGuard::new("canary_live_http");
    let wf_v1 = webhook_wf_versioned("wf-checkout", "checkout", "v1-stable", false);
    let wf_v2_bad = webhook_wf_versioned("wf-checkout", "checkout", "v2-bad", true);
    let wf_v3_good = webhook_wf_versioned("wf-checkout", "checkout", "v3-good", false);

    let api_key = "p14-canary-admin-key";
    let srv = n8n_rs_core::WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        inline_workflows: vec![wf_v1],
        db_path: Some(tmp.0.clone()),
        api_keys: vec![ApiKeySpec {
            key: api_key.into(),
            tenant_id: "default".into(),
            role: TenantRole::Admin,
            subject: "release-bot".into(),
            scopes: vec!["*".into()],
        }],
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .expect("start server");

    let mut api_hdrs = BTreeMap::new();
    api_hdrs.insert("X-N8N-API-KEY".to_string(), api_key.to_string());
    api_hdrs.insert("Content-Type".to_string(), "application/json".to_string());

    // 1. Stage buggy canary v2 inline at 100% with max_error_rate_pct=10, min_samples=3
    let cfg_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/workflows/wf-checkout/canary", srv.base_url()),
        headers: api_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "canaryWorkflow": wf_v2_bad,
            "weightPct": 100,
            "maxErrorRatePct": 10.0,
            "minSamples": 3,
            "windowSize": 20
        })),
        timeout_ms: 5_000,
    })
    .expect("configure canary");
    assert_eq!(cfg_resp.status, 200, "body={}", cfg_resp.body_text);
    assert_eq!(cfg_resp.body_json["stable_version"], json!(1));
    assert_eq!(cfg_resp.body_json["canary_version"], json!(2));
    assert_eq!(cfg_resp.body_json["weight_pct"], json!(100));

    // 2. Send 3 requests to webhook -> all 3 hit canary v2 & fail -> 3rd trips auto-rollback!
    for i in 1..=3 {
        let mut wh_hdrs = BTreeMap::new();
        wh_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
        wh_hdrs.insert("Idempotency-Key".to_string(), format!("ord-fail-{i}"));
        let r = execute_http_request(&HttpRequestSpec {
            method: "POST".into(),
            url: format!("{}/webhook/checkout", srv.base_url()),
            headers: wh_hdrs,
            query: BTreeMap::new(),
            body: None,
            body_json: Some(json!({ "orderId": format!("ORD-{i}") })),
            timeout_ms: 5_000,
        })
        .expect("webhook fail call");
        assert_eq!(r.status, 500);
        assert_eq!(
            r.headers.get("x-canary-track").map(String::as_str),
            Some("canary")
        );
        assert_eq!(
            r.headers.get("x-workflow-version").map(String::as_str),
            Some("2")
        );
        if i == 3 {
            assert_eq!(
                r.headers
                    .get("x-canary-auto-rolled-back")
                    .map(String::as_str),
                Some("true")
            );
        }
    }

    // 3. Retry with SAME Idempotency-Key ("ord-fail-3") -> automatically recovers on stable v1!
    let mut retry_hdrs = BTreeMap::new();
    retry_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    retry_hdrs.insert("Idempotency-Key".to_string(), "ord-fail-3".to_string());
    let recovered = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/checkout", srv.base_url()),
        headers: retry_hdrs,
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({ "orderId": "ORD-3" })),
        timeout_ms: 5_000,
    })
    .expect("recovered call");
    assert_eq!(recovered.status, 200);
    assert_eq!(
        recovered.headers.get("x-canary-track").map(String::as_str),
        Some("stable")
    );
    assert_eq!(
        recovered
            .headers
            .get("x-workflow-version")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(recovered.body_json["version"], json!("v1-stable"));

    // 4. Verify GET /api/v1/workflows/wf-checkout/canary reflects rolled_back state & weight 0
    let st_resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/workflows/wf-checkout/canary", srv.base_url()),
        headers: api_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("get canary status");
    assert_eq!(st_resp.status, 200);
    assert_eq!(st_resp.body_json["state"], json!("rolled_back"));
    assert_eq!(st_resp.body_json["weight_pct"], json!(0));
    assert_eq!(st_resp.body_json["canary_stats"]["total_errors"], json!(3));
    assert_eq!(
        st_resp.body_json["stable_stats"]["total_requests"],
        json!(1)
    );

    // 5. Stage fixed v3 canary at 50%, send deterministic traffic, then promote!
    let cfg_v3 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/workflows/wf-checkout/canary", srv.base_url()),
        headers: api_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "stableVersion": 1,
            "canaryWorkflow": wf_v3_good,
            "weightPct": 50,
            "maxErrorRatePct": 5.0,
            "minSamples": 5
        })),
        timeout_ms: 5_000,
    })
    .expect("configure v3 canary");
    assert_eq!(cfg_v3.status, 200);
    assert_eq!(cfg_v3.body_json["canary_version"], json!(3));

    let prom_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/workflows/wf-checkout/canary/promote",
            srv.base_url()
        ),
        headers: api_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("promote v3");
    assert_eq!(prom_resp.status, 200);
    assert_eq!(prom_resp.body_json["state"], json!("promoted"));
    assert_eq!(prom_resp.body_json["stable_version"], json!(3));
    assert_eq!(prom_resp.body_json["weight_pct"], json!(0));

    let post_prom = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/checkout", srv.base_url()),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({ "orderId": "ORD-99" })),
        timeout_ms: 5_000,
    })
    .expect("post promote webhook");
    assert_eq!(post_prom.status, 200);
    assert_eq!(post_prom.body_json["version"], json!("v3-good"));

    let prom_text = srv.render_prometheus();
    assert!(prom_text.contains("n8n_rs_canary_requests_total"));
    assert!(prom_text.contains("n8n_rs_canary_rollbacks_total"));
    assert!(prom_text.contains("n8n_rs_canary_weight_pct"));

    srv.shutdown();

    // 6. Verify SQLite persistence survives restart
    let storage = Storage::open(&tmp.0).expect("reopen storage");
    let persisted = storage
        .get_canary_bundle("wf-checkout")
        .expect("get bundle")
        .expect("persisted canary exists");
    assert_eq!(persisted.record.state, CanaryState::Promoted);
    assert_eq!(persisted.record.stable_version, 3);
}

// ============================================================================
// 2. SqlTransform Node & Sandbox Tests
// ============================================================================

#[test]
fn sql_transform_group_by_window_join_typed_rows_and_sandbox() {
    let items = vec![
        json!({"id": 1, "region": "EU", "amount": 120.5, "active": true, "meta": {"tier": "gold"}}),
        json!({"id": 2, "region": "EU", "amount": 80.0, "active": false, "meta": {"tier": "silver"}}),
        json!({"id": 3, "region": "US", "amount": 300.0, "active": true, "meta": {"tier": "gold"}}),
    ];

    // Window function + typed numeric/string output
    let ranked = run_sql_transform(
        &items,
        "SELECT id, region, amount, active, meta, \
         ROW_NUMBER() OVER (PARTITION BY region ORDER BY amount DESC) AS rn, \
         SUM(amount) OVER (PARTITION BY region) AS region_total, \
         json_extract(_raw_json, '$.meta.tier') AS tier \
         FROM items ORDER BY id ASC",
        &SqlTransformOptions::default(),
    )
    .expect("window query");
    assert_eq!(ranked.len(), 3);
    assert_eq!(ranked[0]["rn"], json!(1));
    assert_eq!(ranked[0]["region_total"], json!(200.5));
    assert_eq!(ranked[0]["active"], json!(true));
    assert_eq!(ranked[0]["tier"], json!("gold"));
    assert_eq!(ranked[0]["meta"], json!({"tier": "gold"}));
    assert_eq!(ranked[1]["active"], json!(false));

    // Safe string literals containing forbidden words + REPLACE() scalar function MUST work!
    let safe_lit = run_sql_transform(
        &items,
        "SELECT REPLACE(region, 'E', 'e') AS reg, 'ATTACH PRAGMA DROP' AS note FROM items WHERE id = 1",
        &SqlTransformOptions::default(),
    )
    .expect("string literal + REPLACE() must succeed");
    assert_eq!(
        safe_lit,
        vec![json!({"reg": "eU", "note": "ATTACH PRAGMA DROP"})]
    );

    // Strictly block ATTACH, DETACH, PRAGMA, load_extension, multi-statement, and DML/DDL
    let malicious = [
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
        "SELECT * FROM items; ATTACH DATABASE ':memory:' AS x",
        "PRAGMA table_info(items)",
        "PRAGMA query_only = OFF",
        "SELECT load_extension('/tmp/evil.so')",
        "SELECT \"load_extension\"('/tmp/evil.so')",
        "DELETE FROM items",
        "UPDATE items SET amount = 0",
        "INSERT INTO items (id) VALUES (99)",
        "DROP TABLE items",
        "CREATE TABLE hacked (x INT)",
        "REPLACE INTO items (id) VALUES (99)",
        "VACUUM",
    ];
    for bad_sql in malicious {
        let err = run_sql_transform(&items, bad_sql, &SqlTransformOptions::default())
            .expect_err(&format!("expected sandbox rejection for: {bad_sql}"));
        assert!(
            !err.to_string().is_empty(),
            "error must be descriptive for {bad_sql}"
        );
    }
}

// ============================================================================
// 3. SchemaValidate Draft-2020-12 Node & Validator Tests
// ============================================================================

#[test]
fn schema_validate_draft2020_12_dual_output_and_json_pointers() {
    let wf: Workflow = serde_json::from_value(json!({
        "name": "Schema Contract Gate",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "ValidateOrder",
                "type": "n8n-nodes-base.schemaValidate",
                "parameters": {
                    "schema": {
                        "$defs": {
                            "line": {
                                "type": "object",
                                "required": ["sku", "qty"],
                                "additionalProperties": false,
                                "properties": {
                                    "sku": { "type": "string", "pattern": "^SKU-[0-9]{3}$" },
                                    "qty": { "type": "integer", "minimum": 1, "maximum": 100 }
                                }
                            }
                        },
                        "type": "object",
                        "required": ["id", "currency", "lines"],
                        "additionalProperties": false,
                        "properties": {
                            "id": { "type": "string", "minLength": 3, "maxLength": 16 },
                            "currency": { "enum": ["EUR", "USD"] },
                            "tag/a~b": { "const": "ok" },
                            "lines": {
                                "type": "array",
                                "minItems": 1,
                                "items": { "$ref": "#/$defs/line" }
                            }
                        }
                    }
                }
            },
            { "id": "3", "name": "ValidSink", "type": "n8n-nodes-base.noOp", "parameters": {} },
            { "id": "4", "name": "InvalidSink", "type": "n8n-nodes-base.noOp", "parameters": {} }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "ValidateOrder", "type": "main", "index": 0 }]] },
            "ValidateOrder": {
                "main": [
                    [{ "node": "ValidSink", "type": "main", "index": 0 }],
                    [{ "node": "InvalidSink", "type": "main", "index": 0 }]
                ]
            }
        }
    }))
    .expect("valid schema wf");

    let input = vec![
        json!({
            "id": "ORD-01",
            "currency": "EUR",
            "tag/a~b": "ok",
            "lines": [{ "sku": "SKU-123", "qty": 2 }]
        }),
        json!({
            "id": "X",
            "currency": "GBP",
            "tag/a~b": "wrong",
            "extra": true,
            "lines": [{ "sku": "BAD", "qty": 0 }]
        }),
    ];

    let res = execute_workflow_with_options(&wf, input, &ExecutionOptions::default())
        .expect("execute schema gate");
    let valid_items = &res.node_outputs["ValidSink"][0];
    let invalid_items = &res.node_outputs["InvalidSink"][0];
    assert_eq!(valid_items.len(), 1);
    assert_eq!(valid_items[0]["id"], json!("ORD-01"));
    assert_eq!(invalid_items.len(), 1);
    assert_eq!(invalid_items[0]["valid"], json!(false));

    let err_paths: Vec<&str> = invalid_items[0]["errors"]
        .as_array()
        .expect("errors array")
        .iter()
        .filter_map(|e| e.get("instancePath").and_then(Value::as_str))
        .collect();
    assert!(err_paths.contains(&"/id"));
    assert!(err_paths.contains(&"/currency"));
    assert!(err_paths.contains(&"/tag~1a~0b"));
    assert!(err_paths.contains(&"/extra"));
    assert!(err_paths.contains(&"/lines/0/sku"));
    assert!(err_paths.contains(&"/lines/0/qty"));
}

#[test]
fn schema_validate_oneof_anyof_allof_and_depth_guard() {
    let schema = json!({
        "oneOf": [
            { "type": "object", "required": ["card"], "properties": { "card": { "type": "string" } } },
            { "type": "object", "required": ["iban"], "properties": { "iban": { "type": "string" } } }
        ]
    });
    assert!(
        validate_json_schema(&json!({"card": "4242"}), &schema)
            .expect("ok")
            .valid
    );
    assert!(
        validate_json_schema(&json!({"iban": "FR76"}), &schema)
            .expect("ok")
            .valid
    );
    // Ambiguous (matches 2) -> invalid!
    let both = validate_json_schema(&json!({"card": "4242", "iban": "FR76"}), &schema).expect("ok");
    assert!(!both.valid);
    assert_eq!(both.errors[0].keyword, "oneOf");
    // Matches 0 -> invalid!
    let neither = validate_json_schema(&json!({"cash": true}), &schema).expect("ok");
    assert!(!neither.valid);

    // Cyclic $ref must hit max_depth cleanly (no stack overflow!)
    let cyclic = json!({ "$defs": { "loop": { "$ref": "#/$defs/loop" } }, "$ref": "#/$defs/loop" });
    let err = validate_json_schema_with_options(
        &json!({}),
        &cyclic,
        &SchemaValidateOptions {
            max_depth: 16,
            ..SchemaValidateOptions::default()
        },
    )
    .expect_err("cyclic ref must fail cleanly");
    assert!(err.to_string().contains("recursion depth"));
}

// ============================================================================
// 4. Proptest Fuzzing Suites (verified at PROPTEST_CASES=1000)
// ============================================================================

proptest! {
    #[test]
    fn proptest_canary_bucket_deterministic_bounded_and_monotonic(
        tenant in "[a-z0-9_-]{0,16}",
        wf_id in "[a-z0-9_-]{1,24}",
        key in ".*",
        w1 in 0u8..=100,
        w2 in 0u8..=100,
    ) {
        let (b1, h1) = compute_canary_bucket(&tenant, &wf_id, &key);
        let (b2, h2) = compute_canary_bucket(&tenant, &wf_id, &key);
        prop_assert_eq!(b1, b2);
        prop_assert_eq!(h1, h2);
        prop_assert!(b1 < 100);

        let lo = w1.min(w2);
        let hi = w1.max(w2);
        let in_lo = lo > 0 && b1 < lo;
        let in_hi = hi > 0 && b1 < hi;
        if in_lo {
            prop_assert!(in_hi, "monotonicity violated: bucket {b1} in {lo}% but not {hi}%");
        }
        let zero_w = 0u8;
        let full_w = 100u8;
        prop_assert!(!(zero_w > 0 && b1 < zero_w));
        prop_assert!(b1 < full_w);
    }

    #[test]
    fn proptest_canary_auto_rollback_invariants(
        outcomes in proptest::collection::vec((any::<bool>(), any::<bool>(), 1u64..50_000), 1..40),
        max_err_pct in 0u8..=100,
        min_samples in 1u64..=12,
        window_size in 1usize..=20,
    ) {
        let ctrl = CanaryController::new();
        let policy = CanaryPolicyConfig {
            stable_version: 1,
            canary_version: 2,
            weight_pct: 50,
            max_error_rate_pct: f64::from(max_err_pct),
            min_samples,
            window_size,
            max_p95_latency_us: None,
            auto_rollback: true,
        };
        ctrl.configure("t", "wf", &policy, None, None).expect("cfg");

        let mut canary_seen = 0u64;
        let mut rolled_back = false;
        for (is_canary, ok, dur) in outcomes {
            let track = if is_canary { CanaryTrack::Canary } else { CanaryTrack::Stable };
            if is_canary {
                canary_seen += 1;
            }
            let (rep, _) = ctrl
                .record_outcome("t", "wf", track, ok, dur, 1_700_000_000)
                .expect("record")
                .expect("exists");
            if rep.auto_rolled_back {
                prop_assert!(!rolled_back, "auto-rollback should only fire once");
                prop_assert!(is_canary);
                prop_assert!(canary_seen >= min_samples);
                prop_assert!(rep.canary_error_rate_pct > f64::from(max_err_pct));
                prop_assert_eq!(rep.weight_pct, 0);
                prop_assert_eq!(rep.state, CanaryState::RolledBack);
                rolled_back = true;
            }
            if rolled_back {
                let (dec, _) = ctrl.route("t", "wf", "any-key").expect("route");
                prop_assert_eq!(dec.track, CanaryTrack::Stable);
                prop_assert_eq!(dec.version, 1);
            }
        }
    }

    #[test]
    fn proptest_sql_transform_sandbox_blocks_dangerous_queries_and_never_panics(
        raw in ".{0,160}",
        kw in prop_oneof![
            Just("ATTACH"),
            Just("DETACH"),
            Just("PRAGMA"),
            Just("LOAD_EXTENSION"),
            Just("DROP"),
            Just("DELETE"),
            Just("INSERT"),
            Just("UPDATE"),
            Just("CREATE"),
            Just("ALTER"),
            Just("VACUUM"),
        ]
    ) {
        // Arbitrary fuzz input must never panic
        let _ = validate_sql_transform_query(&raw);
        let _ = run_sql_transform(&[json!({"a": 1})], &raw, &SqlTransformOptions::default());

        // Direct forbidden statement & smuggled multi-statement must ALWAYS be rejected
        let direct = format!("{kw} DATABASE 'x' AS y");
        prop_assert!(validate_sql_transform_query(&direct).is_err());
        let smuggled = format!("SELECT 1; {kw} TABLE items");
        prop_assert!(validate_sql_transform_query(&smuggled).is_err());
    }

    #[test]
    fn proptest_schema_validate_never_panics_and_emits_valid_rfc6901_pointers(
        key_raw in "[a-zA-Z0-9_/~]{1,12}",
        num in -1000i64..1000,
        text in ".{0,24}",
        flag in any::<bool>(),
    ) {
        let schema = json!({
            "type": "object",
            "required": ["id", "score"],
            "additionalProperties": false,
            "properties": {
                "id": { "type": "string", "minLength": 2, "maxLength": 10 },
                "score": { "type": "integer", "minimum": 0, "maximum": 100 },
                "active": { "type": "boolean" }
            }
        });
        let mut map = serde_json::Map::new();
        map.insert("id".to_string(), Value::String(text));
        map.insert("score".to_string(), Value::from(num));
        map.insert(key_raw.clone(), Value::Bool(flag));
        let inst = Value::Object(map);

        let res = validate_json_schema(&inst, &schema).expect("validator never panics");
        prop_assert_eq!(res.valid, res.errors.is_empty());
        for err in &res.errors {
            prop_assert!(
                err.instance_path.is_empty() || err.instance_path.starts_with('/'),
                "invalid RFC 6901 instancePath: {}",
                err.instance_path
            );
            prop_assert!(err.schema_path.starts_with('#'));
            prop_assert!(!err.keyword.is_empty());
        }

        // Verify pointer escaping invariants
        let esc = escape_json_pointer_segment(&key_raw);
        prop_assert!(!esc.contains('/'));
        let joined = join_json_pointer("", &key_raw);
        prop_assert!(joined.starts_with('/'));
    }
}
