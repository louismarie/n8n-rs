use n8n_rs_core::{
    execute_workflow_with_options, format_traceparent, generate_span_id, generate_trace_id,
    now_unix_ms, parse_traceparent, redact_telemetry_string, redact_url_for_telemetry,
    run_chaos_experiment, run_competing_cluster_workers, validate_otlp_span_tree,
    verify_lock_free_sql_invariants, verify_zero_double_execution, ChaosController,
    ChaosExpectations, ChaosExperimentConfig, ChaosFaultKind, ChaosFaultRule, ClusterQueueStore,
    ClusterWorkerConfig, ClusterWorkerRunner, CompleteOutcome, CredentialRecord, EnqueueClusterJob,
    EnvSecretsConfig, ExecutionOptions, FailOutcome, HeartbeatOutcome, OtlpAnyValue, OtlpSpan,
    OtlpSpanKind, OtlpStatusCode, SecretsConfig, SecretsManager, SqliteClusterStore,
    TraceCollector, TraceContext, WorkerJobOutcome, Workflow, CLUSTER_SQL_TEMPLATES,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tid = format!("{:?}", thread::current().id());
        let tid_clean: String = tid.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        let p = std::env::temp_dir().join(format!("n8n_rs_p13_{prefix}_{tid_clean}_{nanos}.db"));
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

fn simple_workflow() -> Workflow {
    serde_json::from_value(json!({
        "id": "wf-p13-test",
        "name": "Pass 13 Unit WF",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Transform",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            { "name": "ok", "value": true, "type": "boolean" },
                            { "name": "seq", "value": "={{ $json.seq }}", "type": "number" }
                        ]
                    }
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Transform", "type": "main", "index": 0 }]] } }
    }))
    .expect("valid test workflow")
}

#[test]
fn cluster_sql_templates_are_strictly_lock_free() {
    verify_lock_free_sql_invariants().expect("cluster SQL must be strictly lock-free");
    assert!(CLUSTER_SQL_TEMPLATES.len() >= 7);
    for sql in CLUSTER_SQL_TEMPLATES {
        let upper = sql.to_ascii_uppercase();
        assert!(!upper.contains("FOR UPDATE"));
        assert!(!upper.contains("FOR SHARE"));
        assert!(!upper.contains("SKIP LOCKED"));
        assert!(!upper.contains("ADVISORY"));
        assert!(!upper.contains("LOCK TABLE"));
    }
}

#[test]
fn cluster_sqlite_concurrent_workers_zero_double_execution_and_takeover() {
    let tmp = TempFileGuard::new("concurrent_takeover");
    let seed = SqliteClusterStore::open(&tmp.0).expect("open seed db");
    let wf = simple_workflow();
    let now = now_unix_ms();
    let total_jobs = 36usize;

    for i in 0..total_jobs {
        let mut req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": i + 1})], 3)
            .expect("enqueue req");
        req.job_id = Some(format!("p13-u-{i:03}"));
        req.traceparent = Some(TraceContext::new_root(true).to_traceparent());
        seed.enqueue(req, now).expect("enqueue");
    }

    // Dead worker claims 4 jobs with short 75ms lease and crashes
    let dead = SqliteClusterStore::open(&tmp.0).expect("open dead conn");
    let mut zombie_leases = Vec::new();
    for _ in 0..4 {
        let c = dead
            .claim_next("worker-dead", now, 75)
            .expect("dead claim")
            .expect("job available");
        zombie_leases.push(c);
    }
    thread::sleep(Duration::from_millis(120));

    let collector = Arc::new(TraceCollector::new("n8n-rs-p13-unit"));
    let mut workers: Vec<(String, Arc<dyn ClusterQueueStore>)> = Vec::new();
    for w in 0..8 {
        let st = SqliteClusterStore::open(&tmp.0).expect("open worker conn");
        workers.push((format!("worker-live-{w}"), Arc::new(st)));
    }

    let reports = run_competing_cluster_workers(
        workers,
        5_000,
        500,
        ExecutionOptions::default(),
        Some(Arc::clone(&collector)),
        Duration::from_secs(20),
    )
    .expect("workers finished");

    let owners = verify_zero_double_execution(&reports, total_jobs).expect("zero double exec");
    assert_eq!(owners.len(), total_jobs);

    // Every dead worker stale lease must be rejected on renew and complete
    for z in &zombie_leases {
        let tok = z.lease_token.as_deref().unwrap_or("");
        assert_eq!(
            dead.renew_lease(
                &z.job_id,
                "worker-dead",
                tok,
                z.lease_version,
                now_unix_ms(),
                5_000
            )
            .expect("renew"),
            HeartbeatOutcome::LostLease
        );
        let stale = dead
            .complete_job(
                &z.job_id,
                "worker-dead",
                tok,
                z.lease_version,
                now_unix_ms(),
                "exec-stale",
                &json!({"stale": true}),
            )
            .expect("complete");
        assert!(matches!(stale, CompleteOutcome::StaleLease { .. }));
    }

    let stats = seed.stats(now_unix_ms()).expect("stats");
    assert_eq!(stats.completed, total_jobs as u64);
    assert!(stats.total_takeovers >= 4);

    let otlp = collector.export_otlp_json();
    let val = validate_otlp_span_tree(&otlp, None);
    assert!(val.valid, "OTLP tree invalid: {:?}", val.errors);
    assert_eq!(val.distinct_trace_ids.len(), total_jobs);
}

#[test]
fn cluster_live_heartbeat_keeps_lease_alive_longer_than_ttl() {
    let store = Arc::new(SqliteClusterStore::open_in_memory().expect("mem db"));
    let wf = simple_workflow();
    let mut req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 7})], 3).expect("req");
    req.job_id = Some("job-long-hb".into());
    store.enqueue(req, now_unix_ms()).expect("enqueue");

    let runner = ClusterWorkerRunner::new(
        store.clone(),
        ClusterWorkerConfig {
            worker_id: "worker-long".into(),
            lease_ttl_ms: 140,
            heartbeat_interval_ms: 35,
            ..ClusterWorkerConfig::default()
        },
    );

    // Work sleeps 220ms (> 140ms TTL) while heartbeat renews every 35ms -> rival cannot steal!
    let store_rival = store.clone();
    let outcome = runner
        .process_one_job_with_hook(move |_| {
            thread::sleep(Duration::from_millis(160));
            let rival_claim = store_rival
                .claim_next("worker-rival", now_unix_ms(), 5_000)
                .expect("rival claim");
            assert!(
                rival_claim.is_none(),
                "rival must NOT steal lease kept alive by heartbeats"
            );
            thread::sleep(Duration::from_millis(60));
        })
        .expect("process");

    match outcome {
        WorkerJobOutcome::Completed {
            heartbeats_renewed, ..
        } => {
            assert!(
                heartbeats_renewed >= 2,
                "expected >=2 heartbeats renewed, got {heartbeats_renewed}"
            );
        }
        other => panic!("expected Completed, got {:?}", other),
    }
}

#[test]
fn otlp_trace_secret_redaction_and_tree_validation() {
    let collector = Arc::new(TraceCollector::new("n8n-rs-unit"));
    let mut creds = BTreeMap::new();
    creds.insert(
        "c1".to_string(),
        CredentialRecord {
            id: "c1".to_string(),
            name: "Main Cred".to_string(),
            cred_type: "httpBearerAuth".to_string(),
            data: json!({"token": "super_secret_bearer_token_xyz123"}),
        },
    );
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert(
        "N8N_API_SECRET".to_string(),
        "external_secret_value_abc789".to_string(),
    );
    let secrets = SecretsManager::new(SecretsConfig {
        env: EnvSecretsConfig {
            allow_process_env: false,
            prefix: None,
            overrides: env_overrides,
        },
        ..SecretsConfig::default()
    });
    let _ = secrets
        .resolve("env", "N8N_API_SECRET")
        .expect("resolve external secret");

    let root = TraceContext::new_root(true);
    let child = root.new_child();

    let mut attrs = BTreeMap::new();
    attrs.insert(
        "url.full".to_string(),
        OtlpAnyValue::String(
            "http://alice:dbpass99@api.example.test/v1?api_key=query_secret_555&ok=1".to_string(),
        ),
    );
    attrs.insert(
        "http.header.authorization".to_string(),
        OtlpAnyValue::String("Bearer raw_header_token_444".to_string()),
    );
    attrs.insert(
        "custom.note".to_string(),
        OtlpAnyValue::String(
            "leaked super_secret_bearer_token_xyz123 and external_secret_value_abc789 and Bearer inline_tok_333"
                .to_string(),
        ),
    );

    collector.record_span(
        OtlpSpan {
            trace_id: root.trace_id.clone(),
            span_id: root.span_id.clone(),
            parent_span_id: None,
            name: "root".to_string(),
            kind: OtlpSpanKind::Internal,
            start_time_unix_nano: 1_000,
            end_time_unix_nano: 2_000,
            attributes: BTreeMap::new(),
            events: Vec::new(),
            status_code: OtlpStatusCode::Ok,
            status_message: String::new(),
        },
        &creds,
        Some(&secrets),
    );
    collector.record_span(
        OtlpSpan {
            trace_id: child.trace_id.clone(),
            span_id: child.span_id.clone(),
            parent_span_id: Some(root.span_id.clone()),
            name: "call with super_secret_bearer_token_xyz123".to_string(),
            kind: OtlpSpanKind::Client,
            start_time_unix_nano: 1_100,
            end_time_unix_nano: 1_900,
            attributes: attrs,
            events: Vec::new(),
            status_code: OtlpStatusCode::Error,
            status_message: "failed using postgres://pguser:pgpass_999@127.0.0.1:5432/db"
                .to_string(),
        },
        &creds,
        Some(&secrets),
    );

    let otlp = collector.export_otlp_json();
    let raw = serde_json::to_string(&otlp).expect("serialize");
    for forbidden in [
        "super_secret_bearer_token_xyz123",
        "external_secret_value_abc789",
        "query_secret_555",
        "dbpass99",
        "raw_header_token_444",
        "inline_tok_333",
        "pgpass_999",
    ] {
        assert!(
            !raw.contains(forbidden),
            "secret '{forbidden}' leaked into OTLP JSON: {raw}"
        );
    }
    let val = validate_otlp_span_tree(&otlp, None);
    assert!(val.valid, "expected valid tree, got {:?}", val.errors);
    assert_eq!(val.child_links_verified, 1);
}

#[test]
fn chaos_controller_probabilistic_determinism_and_caps() {
    let rule = ChaosFaultRule {
        node_name: "Flaky".to_string(),
        fault: ChaosFaultKind::Http500,
        after_calls: 1,
        max_injections: Some(3),
        retry_after_secs: 1,
        rate_percent: 60,
        seed: 42_4242,
    };
    let c1 = ChaosController::new(vec![rule.clone()]);
    let c2 = ChaosController::new(vec![rule]);

    let mut seq1 = Vec::new();
    let mut seq2 = Vec::new();
    for _ in 0..20 {
        seq1.push(
            c1.maybe_inject_http("Flaky", "n8n-nodes-base.httpRequest", 500)
                .is_some(),
        );
        seq2.push(
            c2.maybe_inject_http("Flaky", "n8n-nodes-base.httpRequest", 500)
                .is_some(),
        );
    }
    assert_eq!(
        seq1, seq2,
        "deterministic seed must yield identical fault sequence"
    );
    assert!(!seq1[0], "after_calls=1 must skip call #1");
    assert!(
        c1.total_injections() <= 3,
        "must never exceed max_injections=3"
    );
}

#[test]
fn otlp_workflow_execution_populates_trace_fields_and_redacts_url() {
    let wf = simple_workflow();
    let collector = Arc::new(TraceCollector::new("n8n-rs-exec"));
    let incoming =
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").expect("tp");
    let res = execute_workflow_with_options(
        &wf,
        vec![json!({"seq": 10})],
        &ExecutionOptions {
            trace_context: Some(incoming.clone()),
            trace_collector: Some(Arc::clone(&collector)),
            ..ExecutionOptions::default()
        },
    )
    .expect("exec");
    assert_eq!(res.trace_id.as_deref(), Some(incoming.trace_id.as_str()));
    assert!(res.traceparent.is_some());
    let otlp = collector.export_otlp_json();
    let val = validate_otlp_span_tree(&otlp, Some(&incoming.span_id));
    assert!(val.valid, "errors: {:?}", val.errors);
    assert_eq!(val.total_spans, 3);
}

proptest! {
    #[test]
    fn proptest_traceparent_arbitrary_strings_never_panic(raw in ".*") {
        let parsed = parse_traceparent(&raw);
        if let Ok(ctx) = parsed {
            prop_assert_ne!(ctx.version, 0xff);
            prop_assert_eq!(ctx.trace_id.len(), 32);
            prop_assert_eq!(ctx.span_id.len(), 16);
            prop_assert!(!ctx.trace_id.bytes().all(|b| b == b'0'));
            prop_assert!(!ctx.span_id.bytes().all(|b| b == b'0'));
            let formatted = format_traceparent(&ctx);
            let reparsed = parse_traceparent(&formatted).expect("formatted must always reparse");
            prop_assert_eq!(reparsed.trace_id, ctx.trace_id);
            prop_assert_eq!(reparsed.span_id, ctx.span_id);
            prop_assert_eq!(reparsed.trace_flags, ctx.trace_flags);
        }
    }

    #[test]
    fn proptest_valid_generated_w3c_traceparents_always_roundtrip(
        tid_bytes in prop::array::uniform16(any::<u8>()),
        sid_bytes in prop::array::uniform8(any::<u8>()),
        flags in any::<u8>(),
    ) {
        let tid_nonzero = tid_bytes.iter().any(|&b| b != 0);
        let sid_nonzero = sid_bytes.iter().any(|&b| b != 0);
        let raw = format!("00-{}-{}-{:02x}", hex::encode(tid_bytes), hex::encode(sid_bytes), flags);
        let res = parse_traceparent(&raw);
        if tid_nonzero && sid_nonzero {
            let ctx = res.expect("valid non-zero traceparent must parse");
            prop_assert_eq!(ctx.to_traceparent(), raw);
        } else {
            prop_assert!(res.is_err(), "all-zero trace_id or span_id must be rejected");
        }
    }

    #[test]
    fn proptest_telemetry_redaction_never_leaks_secret_or_panics(
        secret in "[A-Za-z0-9_]{8,24}",
        prefix in "[a-zA-Z0-9 /:-]{0,20}",
        suffix in "[a-zA-Z0-9 /:-]{0,20}",
    ) {
        let mut creds = BTreeMap::new();
        creds.insert(
            "c".to_string(),
            CredentialRecord {
                id: "c".to_string(),
                name: "C".to_string(),
                cred_type: "httpBearerAuth".to_string(),
                data: json!({"token": secret}),
            },
        );
        let msg = format!("{prefix}{secret}{suffix}");
        let scrubbed = redact_telemetry_string(&msg, &creds, None);
        prop_assert!(!scrubbed.contains(&secret));

        let url = format!("http://user:{secret}@api.example.test/path?api_key={secret}&ok=1");
        let scrubbed_url = redact_url_for_telemetry(&url, &creds, None);
        prop_assert!(!scrubbed_url.contains(&secret));
    }

    #[test]
    fn proptest_cluster_state_machine_fencing_and_monotonic_versions(
        ops in prop::collection::vec((0u8..6u8, 0u8..4u8, 10u64..400u64), 1..25),
    ) {
        let store = SqliteClusterStore::open_in_memory().expect("mem db");
        let wf = simple_workflow();
        let req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 1})], 5).expect("req");
        let init = store.enqueue(req, 1_000).expect("enqueue");
        let jid = init.job_id;
        let mut clock: i64 = 1_000;
        let mut max_seen_version: i64 = 0;
        let mut ever_completed = false;
        let mut active_leases: Vec<(String, String, i64)> = Vec::new();

        for (op, w_idx, dt) in ops {
            let wid = format!("w-{w_idx}");
            match op {
                0 => {
                    // Advance clock
                    clock = clock.saturating_add(dt as i64);
                }
                1 => {
                    // Claim next
                    if let Some(rec) = store.claim_next(&wid, clock, 150).expect("claim") {
                        prop_assert!(!ever_completed, "completed job must NEVER be re-claimed");
                        prop_assert!(rec.lease_version > max_seen_version);
                        max_seen_version = rec.lease_version;
                        active_leases.push((
                            wid,
                            rec.lease_token.unwrap_or_default(),
                            rec.lease_version,
                        ));
                    }
                }
                2 => {
                    // Attempt heartbeat on some historical lease
                    if let Some((lw, lt, lv)) = active_leases.get((w_idx as usize) % active_leases.len().max(1)).cloned() {
                        let out = store.renew_lease(&jid, &lw, &lt, lv, clock, 150).expect("renew");
                        if lv < max_seen_version || ever_completed {
                            prop_assert_eq!(out, HeartbeatOutcome::LostLease);
                        }
                    }
                }
                3 => {
                    // Attempt complete on some historical lease
                    if let Some((lw, lt, lv)) = active_leases.get((w_idx as usize) % active_leases.len().max(1)).cloned() {
                        let out = store.complete_job(&jid, &lw, &lt, lv, clock, "exec-prop", &json!({"ok": true})).expect("complete");
                        if lv < max_seen_version {
                            let is_stale = matches!(out, CompleteOutcome::StaleLease { .. });
                            prop_assert!(is_stale, "expected StaleLease, got {:?}", out);
                        } else if out == CompleteOutcome::Completed {
                            ever_completed = true;
                        }
                    }
                }
                4 => {
                    // Attempt fail on some historical lease
                    if let Some((lw, lt, lv)) = active_leases.get((w_idx as usize) % active_leases.len().max(1)).cloned() {
                        let out = store.fail_job(&jid, &lw, &lt, lv, clock, "err", 20).expect("fail");
                        if lv < max_seen_version || ever_completed {
                            prop_assert_eq!(out, FailOutcome::StaleLease);
                        }
                    }
                }
                _ => {
                    let _ = store.reap_exhausted_leases(clock).expect("reap");
                }
            }
            if let Some(cur) = store.get_job(&jid).expect("get") {
                prop_assert!(cur.lease_version >= max_seen_version);
                if ever_completed {
                    prop_assert_eq!(cur.status.as_str(), "completed");
                }
            }
        }
    }

    #[test]
    fn proptest_chaos_fault_rules_never_panic_and_respect_caps(
        fault_idx in 0usize..4usize,
        after_calls in 0usize..4usize,
        max_inj in 0usize..5usize,
        rate_percent in 0u8..=100u8,
        seed in any::<u64>(),
    ) {
        let fault = match fault_idx {
            0 => ChaosFaultKind::Http500,
            1 => ChaosFaultKind::Http429,
            2 => ChaosFaultKind::Timeout,
            _ => ChaosFaultKind::CorruptJson,
        };
        let rule = ChaosFaultRule {
            node_name: "Target".to_string(),
            fault,
            after_calls,
            max_injections: Some(max_inj),
            retry_after_secs: 1,
            rate_percent,
            seed,
        };
        let c = ChaosController::new(vec![rule]);
        for _ in 0..12 {
            let _ = c.maybe_inject_http("Target", "n8n-nodes-base.httpRequest", 100);
        }
        prop_assert!(c.total_injections() <= max_inj);
        prop_assert_eq!(c.events().len(), 12);
        let _ = generate_trace_id();
        let _ = generate_span_id();
    }
}

#[test]
fn chaos_experiment_end_to_end_dlq_and_otlp_verified() {
    let wf: Workflow = serde_json::from_value(json!({
        "id": "wf-chaos-u",
        "name": "Unit Chaos WF",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "API",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": { "method": "GET", "url": "http://127.0.0.1:1/x" }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "API", "type": "main", "index": 0 }]] } }
    }))
    .expect("wf");
    let rep = run_chaos_experiment(
        &wf,
        vec![json!({"id": 1})],
        &ChaosExperimentConfig {
            rules: vec![ChaosFaultRule::always("API", ChaosFaultKind::CorruptJson)],
            runs: 1,
            capture_dlq: true,
            collect_otlp_traces: true,
            expectations: ChaosExpectations {
                expect_dlq_capture: true,
                min_injections: Some(1),
                ..ChaosExpectations::default()
            },
            ..ChaosExperimentConfig::default()
        },
    )
    .expect("chaos experiment");
    assert!(rep.verdict.passed);
    assert_eq!(rep.dlq_records.len(), 1);
    let otlp: Value = rep.otlp_trace.expect("otlp trace");
    let val = validate_otlp_span_tree(&otlp, None);
    assert!(val.valid, "errors: {:?}", val.errors);
}
