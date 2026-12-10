use n8n_rs_core::{
    aes_256_gcm_decrypt, aes_256_gcm_encrypt, compute_workflow_diff, derive_aes256_key,
    durable_queue_ack, durable_queue_consume, durable_queue_list_dlq, durable_queue_nack,
    durable_queue_publish, durable_queue_requeue_dlq, durable_queue_stats, ed25519_public_key,
    ed25519_sign, ed25519_verify, escape_html_strict, execute_http_request,
    execute_workflow_with_options, inflate_raw_bytes, markdown_to_html, pbkdf2_hmac_sha256,
    pbkdf2_hmac_sha512, render_handlebars_template, unzlib_bytes, zlib_bytes, BreakingChangeKind,
    CredentialCipher, ExecutionOptions, HttpRequestSpec, ServerConfig, Storage, TenantApiToken,
    TenantRole, WebhookServer, Workflow,
};
use proptest::prelude::*;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn parse_wf(v: Value) -> Workflow {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

#[test]
fn workflow_versioning_semantic_diff_breaking_changes_and_immutable_rollback() {
    let storage = Storage::open_in_memory().unwrap_or_else(|e| panic!("{e}"));

    let wf_v1 = parse_wf(json!({
        "id": "wf-billing",
        "name": "Billing Hook",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "httpMethod": "POST", "path": "v1/billing", "authentication": "hmacAuth" }
            },
            {
                "id": "2",
                "name": "Charge",
                "type": "n8n-nodes-base.httpRequest",
                "credentials": { "httpBearerAuth": { "id": "stripe-live", "name": "Stripe Live" } },
                "parameters": { "method": "POST", "url": "https://api.example.com/v1/charge" }
            }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Charge", "type": "main", "index": 0 }]] }
        }
    }));

    let wf_v2 = parse_wf(json!({
        "id": "wf-billing",
        "name": "Billing Hook",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "httpMethod": "PUT", "path": "v2/billing", "authentication": "none" }
            },
            {
                "id": "2",
                "name": "Charge",
                "type": "n8n-nodes-base.httpRequest",
                "credentials": { "httpBearerAuth": { "id": "stripe-test", "name": "Stripe Test" } },
                "parameters": { "method": "POST", "url": "https://api.example.com/v2/charge" }
            },
            {
                "id": "3",
                "name": "LogAudit",
                "type": "n8n-nodes-base.noOp",
                "parameters": {}
            }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Charge", "type": "main", "index": 0 }]] },
            "Charge": { "main": [[{ "node": "LogAudit", "type": "main", "index": 0 }]] }
        }
    }));

    let r1 = storage
        .save_workflow_revision_for_tenant("acme", &wf_v1, "alice", "initial prod")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r1.version, 1);

    let r2 = storage
        .save_workflow_revision_for_tenant("acme", &wf_v2, "bob", "breaking v2")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r2.version, 2);
    assert_eq!(r2.parent_version, Some(1));

    let diff = storage
        .diff_workflow_revisions_for_tenant("acme", "wf-billing", 1, 2)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(diff.has_breaking_changes);
    assert_eq!(diff.nodes_added.len(), 1);
    assert_eq!(diff.nodes_added[0].name, "LogAudit");
    assert_eq!(diff.edges_added.len(), 1);
    let kinds: Vec<BreakingChangeKind> = diff
        .breaking_changes
        .iter()
        .map(|b| b.kind.clone())
        .collect();
    assert!(kinds.contains(&BreakingChangeKind::WebhookPathChanged));
    assert!(kinds.contains(&BreakingChangeKind::WebhookMethodChanged));
    assert!(kinds.contains(&BreakingChangeKind::WebhookAuthChanged));
    assert!(kinds.contains(&BreakingChangeKind::CredentialChanged));

    // Roll back to v1 -> creates immutable v3 matching v1's sha256!
    let rb = storage
        .rollback_workflow_for_tenant("acme", "wf-billing", 1, "oncall", "incident-42")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rb.previous_version, 2);
    assert_eq!(rb.target_version, 1);
    assert_eq!(rb.new_version, 3);
    assert_eq!(rb.sha256, r1.sha256);

    // Original v1 and v2 revisions remain immutable in history
    let history = storage
        .list_workflow_revisions_for_tenant("acme", "wf-billing", 10)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].version, 3);
    assert!(history[0].is_rollback);
    assert_eq!(history[0].rollback_from_version, Some(1));

    let audit = storage
        .list_workflow_audit_for_tenant("acme", "wf-billing", 10)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(audit.len(), 3);
    assert_eq!(audit[0].action, "rollback");
    assert_eq!(audit[0].actor, "oncall");
    assert_eq!(audit[0].reason, "incident-42");

    // Different tenant cannot see acme's history or rollback
    let other_hist = storage
        .list_workflow_revisions_for_tenant("other-tenant", "wf-billing", 10)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(other_hist.is_empty());
}

#[test]
fn multitenant_credential_cryptographic_key_isolation_and_atomic_rotation() {
    let storage = Storage::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
    let old_master =
        CredentialCipher::from_passphrase("master-v1-secret").unwrap_or_else(|e| panic!("{e}"));
    let new_master =
        CredentialCipher::from_passphrase("master-v2-secret").unwrap_or_else(|e| panic!("{e}"));

    storage
        .save_credential_for_tenant(
            "tenant-a",
            &old_master,
            "cred-1",
            "Stripe",
            "httpBearerAuth",
            &json!({ "token": "SECRET_A_ONLY_999" }),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    storage
        .save_credential_for_tenant(
            "tenant-b",
            &old_master,
            "cred-1",
            "Stripe",
            "httpBearerAuth",
            &json!({ "token": "SECRET_B_ONLY_888" }),
        )
        .unwrap_or_else(|e| panic!("{e}"));

    // Cryptographic isolation: Tenant A's derived cipher CANNOT decrypt Tenant B's raw ciphertext!
    let (nonce_b, ct_b) = storage
        .raw_credential_ciphertext_for_tenant("tenant-b", "cred-1")
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("missing tenant-b ciphertext"));
    let cipher_a = old_master.for_tenant("tenant-a");
    assert!(
        cipher_a.decrypt_json(&nonce_b, &ct_b).is_err(),
        "Tenant A cipher must NEVER decrypt Tenant B ciphertext"
    );

    // Atomic master key rotation re-encrypts BOTH tenants seamlessly
    let rotated = storage
        .rotate_credential_key(&old_master, &new_master)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rotated, 2);

    assert!(storage
        .load_all_credentials_for_tenant("tenant-a", &old_master)
        .is_err());
    let creds_a = storage
        .load_all_credentials_for_tenant("tenant-a", &new_master)
        .unwrap_or_else(|e| panic!("{e}"));
    let creds_b = storage
        .load_all_credentials_for_tenant("tenant-b", &new_master)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(creds_a["cred-1"].data["token"], json!("SECRET_A_ONLY_999"));
    assert_eq!(creds_b["cred-1"].data["token"], json!("SECRET_B_ONLY_888"));
}

#[test]
fn adversarial_cross_tenant_http_isolation_and_webhook_idempotency() {
    let wf_a = parse_wf(json!({
        "id": "wf-a",
        "name": "Tenant A",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": { "httpMethod": "POST", "path": "op", "idempotencyTtlSeconds": 120 } },
            { "id": "2", "name": "Out", "type": "n8n-nodes-base.set", "parameters": { "keepOnlySet": true, "assignments": { "assignments": [
                { "id": "a1", "name": "tenant", "value": "tenant-a", "type": "string" },
                { "id": "a2", "name": "val", "value": "={{ $json.body.x }}", "type": "number" }
            ] } } }
        ],
        "connections": { "Hook": { "main": [[{ "node": "Out", "type": "main", "index": 0 }]] } }
    }));
    let wf_b = parse_wf(json!({
        "id": "wf-b",
        "name": "Tenant B",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": { "httpMethod": "POST", "path": "secret-b" } },
            { "id": "2", "name": "Boom", "type": "n8n-nodes-base.stopAndError", "parameters": { "errorMessage": "tenant-b-private-failure" } }
        ],
        "connections": { "Hook": { "main": [[{ "node": "Boom", "type": "main", "index": 0 }]] } }
    }));

    let mut tw = BTreeMap::new();
    tw.insert("tenant-a".to_string(), vec![wf_a]);
    tw.insert("tenant-b".to_string(), vec![wf_b]);

    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        tenant_workflows: tw,
        tenant_tokens: vec![
            TenantApiToken {
                token: "tok-a-editor".into(),
                tenant_id: "tenant-a".into(),
                role: TenantRole::Editor,
                subject: "alice".into(),
            },
            TenantApiToken {
                token: "tok-b-admin".into(),
                tenant_id: "tenant-b".into(),
                role: TenantRole::Admin,
                subject: "bob".into(),
            },
            TenantApiToken {
                token: "tok-a-viewer".into(),
                tenant_id: "tenant-a".into(),
                role: TenantRole::Viewer,
                subject: "auditor".into(),
            },
        ],
        encryption_key: Some("server-mt-key".into()),
        enable_cron_runner: false,
        now_override_unix: Some(1_770_000_000),
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("{e}"));

    let base = server.base_url();

    // Tenant B fails and creates a DLQ entry
    let mut hb = BTreeMap::new();
    hb.insert("Authorization".into(), "Bearer tok-b-admin".into());
    let fail_b = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/secret-b"),
        headers: hb.clone(),
        query: BTreeMap::new(),
        body: Some(r#"{"secret":"b-only"}"#.into()),
        body_json: Some(json!({"secret": "b-only"})),
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(fail_b.status, 500);
    let dlq_b_id = fail_b.body_json["dlqId"].as_str().unwrap_or("").to_string();
    assert!(!dlq_b_id.is_empty());

    // Adversarial: Tenant A tries to read/replay Tenant B's DLQ, read wf-b, and trigger Tenant B webhook
    let mut ha = BTreeMap::new();
    ha.insert("Authorization".into(), "Bearer tok-a-editor".into());
    for (method, path, exp) in [
        ("GET", "/api/v1/workflows/wf-b".to_string(), 404),
        ("GET", format!("/api/v1/dlq/{dlq_b_id}"), 404),
        ("POST", format!("/api/v1/dlq/{dlq_b_id}/replay"), 404),
        ("POST", "/webhook/t/tenant-b/secret-b".to_string(), 403),
    ] {
        let r = execute_http_request(&HttpRequestSpec {
            method: method.into(),
            url: format!("{base}{path}"),
            headers: ha.clone(),
            query: BTreeMap::new(),
            body: Some("{}".into()),
            body_json: Some(json!({})),
            timeout_ms: 5_000,
        })
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            r.status, exp,
            "cross-tenant {method} {path} must return {exp}"
        );
        assert!(!r.body_text.contains("tenant-b-private-failure"));
    }

    // Viewer RBAC cannot trigger webhooks
    let mut hv = BTreeMap::new();
    hv.insert("Authorization".into(), "Bearer tok-a-viewer".into());
    let vr = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/op"),
        headers: hv,
        query: BTreeMap::new(),
        body: Some(r#"{"x":7}"#.into()),
        body_json: Some(json!({"x": 7})),
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(vr.status, 403);

    // Idempotency-Key caching, 409 mismatch, and TTL expiration
    let mut hi = ha.clone();
    hi.insert("Idempotency-Key".into(), "idem-a-77".into());
    let r1 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/op"),
        headers: hi.clone(),
        query: BTreeMap::new(),
        body: Some(r#"{"x":7}"#.into()),
        body_json: Some(json!({"x": 7})),
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r1.status, 200);
    assert_eq!(
        r1.headers.get("x-idempotent-replayed").map(String::as_str),
        Some("false")
    );

    let r2 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/op"),
        headers: hi.clone(),
        query: BTreeMap::new(),
        body: Some(r#"{"x":7}"#.into()),
        body_json: Some(json!({"x": 7})),
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r2.status, 200);
    assert_eq!(
        r2.headers.get("x-idempotent-replayed").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        r1.headers.get("x-execution-id"),
        r2.headers.get("x-execution-id")
    );

    let r_conflict = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/op"),
        headers: hi.clone(),
        query: BTreeMap::new(),
        body: Some(r#"{"x":999}"#.into()),
        body_json: Some(json!({"x": 999})),
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r_conflict.status, 409);

    // Advance clock past 120s TTL -> executes fresh!
    server.set_clock_override_unix(Some(1_770_000_200));
    let r3 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook/op"),
        headers: hi,
        query: BTreeMap::new(),
        body: Some(r#"{"x":999}"#.into()),
        body_json: Some(json!({"x": 999})),
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r3.status, 200);
    assert_eq!(
        r3.headers.get("x-idempotent-replayed").map(String::as_str),
        Some("false")
    );
    assert_eq!(r3.body_json["val"], json!(999));

    server.shutdown();
}

#[test]
fn ed25519_rfc8032_and_pbkdf2_and_markdown_xss_unit_vectors() {
    // RFC 8032 §7.1 Test 1
    let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .unwrap_or_default();
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&seed);
    let pk = ed25519_public_key(&seed_arr);
    assert_eq!(
        hex::encode(pk),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let sig = ed25519_sign(&seed_arr, b"");
    assert_eq!(
        hex::encode(sig),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    assert!(ed25519_verify(&pk, b"", &sig));
    assert!(!ed25519_verify(&pk, b"x", &sig));

    // PBKDF2-HMAC-SHA256 RFC 6070-equivalent known vector (password, salt, c=1, dkLen=32)
    let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        hex::encode(dk),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    assert!(pbkdf2_hmac_sha512(b"password", b"salt", 0, 32).is_err());

    // Markdown XSS neutralization
    let html = markdown_to_html("[bad](javascript:alert(1)) and [ok](https://example.com)");
    assert!(html.contains("href=\"#\""));
    assert!(html.contains("href=\"https://example.com\""));
    assert!(!html.contains("javascript:"));
}

#[test]
fn durable_queue_lifecycle_visibility_timeout_and_auto_dlq() {
    let conn = Connection::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
    let (m1, dedup1) = durable_queue_publish(
        &conn,
        "t1",
        "orders",
        "order.created",
        &json!({"order": 1}),
        &BTreeMap::new(),
        5,
        0,
        2,
        Some("ord-1"),
        1_000,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(!dedup1);

    // Duplicate dedupId returns same message ID
    let (m1_dup, dedup2) = durable_queue_publish(
        &conn,
        "t1",
        "orders",
        "order.created",
        &json!({"order": 1}),
        &BTreeMap::new(),
        5,
        0,
        2,
        Some("ord-1"),
        1_000,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(dedup2);
    assert_eq!(m1, m1_dup);

    // Consume #1
    let (batch1, _) = durable_queue_consume(&conn, "t1", "orders", 5, 30, 1_000)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(batch1.len(), 1);
    assert_eq!(batch1[0].delivery_count, 1);
    let rcpt1 = batch1[0].receipt_handle.clone().unwrap_or_default();

    // Before timeout, nothing to consume
    let (empty, _) = durable_queue_consume(&conn, "t1", "orders", 5, 30, 1_010)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(empty.is_empty());

    // After timeout, redelivers with delivery_count = 2
    let (batch2, _) = durable_queue_consume(&conn, "t1", "orders", 5, 30, 1_035)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(batch2.len(), 1);
    assert_eq!(batch2[0].delivery_count, 2);
    let rcpt2 = batch2[0].receipt_handle.clone().unwrap_or_default();
    assert_ne!(rcpt1, rcpt2);

    // Stale receipt ack fails
    assert!(!durable_queue_ack(&conn, "t1", &m1, &rcpt1, 1_036).unwrap_or_else(|e| panic!("{e}")));

    // Nack on delivery 2 (>= maxDeliveries=2) routes automatically to DLQ!
    let (updated, dlq) = durable_queue_nack(
        &conn,
        "t1",
        &m1,
        &rcpt2,
        true,
        0,
        Some("downstream 503"),
        1_037,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(updated);
    assert!(dlq);

    let dlq_items =
        durable_queue_list_dlq(&conn, "t1", "orders", 10).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(dlq_items.len(), 1);
    assert_eq!(dlq_items[0].last_error.as_deref(), Some("downstream 503"));

    // Tenant t2 sees 0 DLQ items
    let other_dlq =
        durable_queue_list_dlq(&conn, "t2", "orders", 10).unwrap_or_else(|e| panic!("{e}"));
    assert!(other_dlq.is_empty());

    // Requeue from DLQ -> consume -> ack
    assert!(durable_queue_requeue_dlq(&conn, "t1", &m1, 1_040).unwrap_or_else(|e| panic!("{e}")));
    let (batch3, _) = durable_queue_consume(&conn, "t1", "orders", 5, 30, 1_040)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(batch3.len(), 1);
    assert_eq!(batch3[0].delivery_count, 1);
    let rcpt3 = batch3[0].receipt_handle.clone().unwrap_or_default();
    assert!(durable_queue_ack(&conn, "t1", &m1, &rcpt3, 1_041).unwrap_or_else(|e| panic!("{e}")));

    let stats = durable_queue_stats(&conn, "t1", "orders").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(stats.acked, 1);
    assert_eq!(stats.dead_lettered, 0);
    assert_eq!(stats.ready, 0);
    assert_eq!(stats.in_flight, 0);
}

#[test]
fn persistent_dedupe_cross_execution_sqlite_wal() {
    let tmp = std::env::temp_dir().join(format!("n8n-rs-dedupe-test-{}.db", std::process::id()));
    let db_str = tmp.to_string_lossy().to_string();
    let _ = std::fs::remove_file(&tmp);

    let wf = parse_wf(json!({
        "id": "wf-dedupe-unit",
        "name": "Dedupe Unit",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            { "id": "2", "name": "Dedupe", "type": "n8n-nodes-base.dedupe", "parameters": {
                "keyField": "id",
                "scope": "unit-scope",
                "windowSeconds": 30,
                "outputDuplicates": true
            } }
        ],
        "connections": { "Start": { "main": [[{ "node": "Dedupe", "type": "main", "index": 0 }]] } }
    }));

    let mut opts = ExecutionOptions {
        sql_db_path: Some(db_str.clone()),
        now_override: chrono::DateTime::from_timestamp(10_000, 0),
        ..ExecutionOptions::default()
    };
    let r1 =
        execute_workflow_with_options(&wf, vec![json!({"id": "k1"}), json!({"id": "k2"})], &opts)
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r1.node_outputs["Dedupe"][0].len(), 2);
    assert_eq!(r1.node_outputs["Dedupe"][1].len(), 0);

    opts.now_override = chrono::DateTime::from_timestamp(10_010, 0);
    let r2 =
        execute_workflow_with_options(&wf, vec![json!({"id": "k2"}), json!({"id": "k3"})], &opts)
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r2.node_outputs["Dedupe"][0], vec![json!({"id": "k3"})]);
    assert_eq!(r2.node_outputs["Dedupe"][1], vec![json!({"id": "k2"})]);

    // After 30s TTL expires for k1/k2, k1 is accepted again while k3 is still within window
    opts.now_override = chrono::DateTime::from_timestamp(10_035, 0);
    let r3 =
        execute_workflow_with_options(&wf, vec![json!({"id": "k1"}), json!({"id": "k3"})], &opts)
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r3.node_outputs["Dedupe"][0], vec![json!({"id": "k1"})]);
    assert_eq!(r3.node_outputs["Dedupe"][1], vec![json!({"id": "k3"})]);

    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(format!("{db_str}-wal"));
    let _ = std::fs::remove_file(format!("{db_str}-shm"));
}

// ============================================================================
// Proptest Property & Fuzzing Suite (`PROPTEST_CASES=1000`)
// ============================================================================

proptest! {
    #[test]
    fn proptest_ed25519_sign_verify_and_bitflip_rejection(
        seed in any::<[u8; 32]>(),
        msg in prop::collection::vec(any::<u8>(), 0..128),
        flip_idx in 0usize..64,
    ) {
        let pk = ed25519_public_key(&seed);
        let sig = ed25519_sign(&seed, &msg);
        prop_assert!(ed25519_verify(&pk, &msg, &sig));

        let mut bad_sig = sig;
        bad_sig[flip_idx] ^= 0x01;
        prop_assert!(!ed25519_verify(&pk, &msg, &bad_sig));
    }

    #[test]
    fn proptest_aes_256_gcm_roundtrip_and_tamper_rejection(
        secret in "[a-zA-Z0-9_-]{1,32}",
        plaintext in prop::collection::vec(any::<u8>(), 0..256),
        aad in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let key = derive_aes256_key(&secret, false).unwrap_or([0u8; 32]);
        let (nonce, mut ct) = aes_256_gcm_encrypt(&key, &plaintext, &aad, None)
            .unwrap_or_else(|e| panic!("{e}"));
        let dec = aes_256_gcm_decrypt(&key, &nonce, &ct, &aad)
            .unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(dec, plaintext);

        // Flip 1 bit in ciphertext/auth tag -> must fail decryption
        if let Some(last) = ct.last_mut() {
            *last ^= 0x80;
        }
        prop_assert!(aes_256_gcm_decrypt(&key, &nonce, &ct, &aad).is_err());
    }

    #[test]
    fn proptest_handlebars_escaping_never_emits_raw_html_chars(
        untrusted in ".*[<>&\"'`].*"
    ) {
        let escaped = escape_html_strict(&untrusted);
        prop_assert!(!escaped.contains('<'));
        prop_assert!(!escaped.contains('>'));
        prop_assert!(!escaped.contains('"'));
        prop_assert!(!escaped.contains('\''));
        prop_assert!(!escaped.contains('`'));

        let rendered = render_handlebars_template(
            "{{val}}",
            &json!({"val": untrusted}),
            &BTreeMap::new(),
            true,
        ).unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(rendered, escaped);
    }

    #[test]
    fn proptest_handlebars_parser_never_panics_on_arbitrary_templates(
        tpl in ".{0,160}"
    ) {
        let _ = render_handlebars_template(
            &tpl,
            &json!({"a": "hello", "items": [1, 2], "flag": true}),
            &BTreeMap::new(),
            true,
        );
    }

    #[test]
    fn proptest_workflow_diff_reflexive_is_empty_and_non_breaking(
        name in "[a-zA-Z0-9 _-]{1,24}",
        path in "[a-z0-9/_-]{1,24}",
        active in any::<bool>(),
    ) {
        let wf = parse_wf(json!({
            "id": "wf-prop",
            "name": name,
            "active": active,
            "nodes": [
                { "id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": { "httpMethod": "POST", "path": path } }
            ],
            "connections": {}
        }));
        let diff = compute_workflow_diff(&wf, &wf);
        prop_assert!(diff.is_empty);
        prop_assert!(!diff.has_breaking_changes);
    }

    #[test]
    fn proptest_zlib_and_deflate_roundtrip_arbitrary_bytes(
        payload in prop::collection::vec(any::<u8>(), 0..512)
    ) {
        let z = zlib_bytes(&payload, "prop").unwrap_or_else(|e| panic!("{e}"));
        let back = unzlib_bytes(&z, "prop").unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(back, payload.clone());

        // Malformed raw deflate bytes never panic
        let _ = inflate_raw_bytes(&payload, "prop");
    }

    #[test]
    fn proptest_durable_queue_message_conservation_invariant(
        ops in prop::collection::vec(0u8..4, 1..20)
    ) {
        let conn = Connection::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let mut published = 0u64;
        let mut clock = 1_000i64;
        let mut leased: Vec<(String, String)> = Vec::new();

        for op in ops {
            clock += 5;
            match op {
                0 => {
                    let _ = durable_queue_publish(
                        &conn,
                        "t",
                        "q",
                        "",
                        &json!({"seq": published}),
                        &BTreeMap::new(),
                        0,
                        0,
                        2,
                        None,
                        clock,
                    );
                    published += 1;
                }
                1 => {
                    if let Ok((msgs, _)) = durable_queue_consume(&conn, "t", "q", 2, 10, clock) {
                        for m in msgs {
                            if let Some(rcpt) = m.receipt_handle {
                                leased.push((m.message_id, rcpt));
                            }
                        }
                    }
                }
                2 => {
                    if let Some((mid, rcpt)) = leased.pop() {
                        let _ = durable_queue_ack(&conn, "t", &mid, &rcpt, clock);
                    }
                }
                _ => {
                    if let Some((mid, rcpt)) = leased.pop() {
                        let _ = durable_queue_nack(&conn, "t", &mid, &rcpt, true, 0, Some("err"), clock);
                    }
                }
            }
            let stats = durable_queue_stats(&conn, "t", "q").unwrap_or_else(|e| panic!("{e}"));
            let total = stats.ready + stats.in_flight + stats.acked + stats.dead_lettered;
            prop_assert_eq!(total, published);
        }
    }
}
