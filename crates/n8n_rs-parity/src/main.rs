#![forbid(unsafe_code)]

mod mock_services;

use base64::Engine as _;
use clap::{Parser, Subcommand};
use mock_services::{spawn_mock_redis_server, spawn_mock_s3_server, MockRedisConfig, MockS3Config};
use n8n_rs_core::{
    build_multipart_form_data, compute_canary_bucket, compute_hmac_sha256_hex,
    compute_shopify_webhook_signature, debug_workflow, execute_http_request,
    execute_http_request_bytes_with_policy, execute_workflow_capturing_failure,
    execute_workflow_with_options, format_traceparent, lint_workflow_json, now_unix_ms,
    parse_sse_frames, parse_traceparent, profile_workflow, run_chaos_experiment,
    run_competing_cluster_workers, run_sql_transform, validate_json_schema,
    validate_otlp_span_tree, validate_workflow, verify_aws_v4_authorization,
    verify_lock_free_sql_invariants, verify_zero_double_execution, ApiKeySpec, CanaryController,
    CanaryPolicyConfig, CanaryState, CanaryTrack, ChaosController, ChaosExpectations,
    ChaosExperimentConfig, ChaosFaultKind, ChaosFaultRule, ClusterQueueStore, ClusterWorkerConfig,
    ClusterWorkerRunner, CompleteOutcome, CredentialCipher, CredentialRecord, CronSchedule,
    DebugOptions, EnqueueClusterJob, EnvSecretsConfig, ExecutionOptions, ExecutionQueue,
    ExecutionResult, FailOutcome, HeartbeatOutcome, HttpRequestSpec, HttpSecurityPolicy,
    LintOptions, MisfirePolicy, MultipartOutPart, PostgresClusterStore, QueueConfig,
    ResilienceController, ScheduleTimezone, SecretsConfig, SecretsManager, ServerConfig,
    SqlTransformOptions, SqliteClusterStore, Storage, TenantApiToken, TenantQuotaConfig,
    TenantRole, TraceCollector, TraceContext, WebhookRateLimitConfig, WebhookServer,
    WorkerJobOutcome, Workflow, DEFAULT_MULTIPART_BOUNDARY, DEFAULT_WEBHOOK_IDEMPOTENCY_TTL_SECS,
    SARIF_2_1_0_SCHEMA, SARIF_2_1_0_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Parser)]
#[command(name = "n8n_rs-parity")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Verify {
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        live_oracle: bool,
    },
    Bench,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    repo: String,
    upstream: String,
    cases: Vec<ManifestCase>,
}

#[derive(Debug, Deserialize)]
struct ManifestCase {
    id: String,
    #[serde(default = "default_category")]
    category: String,
    description: String,
    fixture: String,
}

fn default_category() -> String {
    "core".to_string()
}

#[derive(Debug, Deserialize, Clone)]
struct MockHttpStep {
    status: u16,
    #[serde(default = "default_status_text")]
    status_text: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Value,
    #[serde(default)]
    raw_body: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MockHttpRoute {
    method: String,
    path_prefix: String,
    #[serde(default = "default_status_code")]
    status: u16,
    #[serde(default = "default_status_text")]
    status_text: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Value,
    #[serde(default)]
    raw_body: Option<String>,
    #[serde(default)]
    raw_body_repeat_bytes: Option<usize>,
    #[serde(default)]
    sequence: Vec<MockHttpStep>,
}

fn default_status_code() -> u16 {
    200
}

fn default_status_text() -> String {
    "OK".to_string()
}

#[derive(Debug, Deserialize)]
struct FixtureCredentialSpec {
    id: String,
    name: String,
    cred_type: String,
    data: Value,
}

#[derive(Debug, Deserialize)]
struct FixtureEncryptedCredentials {
    encryption_key: String,
    #[serde(default)]
    rotate_to_key: Option<String>,
    #[serde(default)]
    assert_zero_leak_secrets: Vec<String>,
    items: Vec<FixtureCredentialSpec>,
}

#[derive(Debug, Deserialize)]
struct FixtureOptions {
    #[serde(default)]
    max_code_instructions: Option<usize>,
    #[serde(default)]
    max_subworkflow_depth: Option<usize>,
    #[serde(default)]
    strict_subworkflow_cycle_guard: Option<bool>,
    #[serde(default)]
    live_postgres: Option<bool>,
    #[serde(default)]
    http_security_policy: Option<HttpSecurityPolicy>,
    #[serde(default)]
    resume_webhook_token: Option<String>,
    #[serde(default)]
    resume_webhook_payload: Option<Value>,
    #[serde(default)]
    now_override: Option<String>,
    #[serde(default)]
    execution_id: Option<String>,
    #[serde(default)]
    execution_mode: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    vars: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
struct FixtureMultipartPart {
    name: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    file_name: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    content_base64: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LiveWebhookRequestSpec {
    method: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    use_prev_resume_url: bool,
    #[serde(default)]
    use_prev_dlq_get_url: bool,
    #[serde(default)]
    use_prev_dlq_replay_url: bool,
    #[serde(default)]
    use_prev_exec_id_get_url: bool,
    #[serde(default)]
    advance_clock_secs: Option<i64>,
    #[serde(default)]
    advance_resilience_clock_ms: Option<u64>,
    #[serde(default)]
    advance_secrets_clock_ms: Option<u64>,
    #[serde(default)]
    hold_concurrency_slots: BTreeMap<String, usize>,
    #[serde(default)]
    follow_redirects: Option<bool>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    query: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<Value>,
    #[serde(default)]
    raw_body: Option<String>,
    #[serde(default)]
    raw_body_repeat_bytes: Option<usize>,
    #[serde(default)]
    multipart_boundary: Option<String>,
    #[serde(default)]
    multipart_parts: Vec<FixtureMultipartPart>,
    expected_status: u16,
    #[serde(default)]
    expected_headers: BTreeMap<String, String>,
    #[serde(default)]
    expected_headers_present: Vec<String>,
    #[serde(default)]
    expected_binary_magic_hex: Option<String>,
    #[serde(default)]
    expected_body: Option<Value>,
    #[serde(default)]
    expected_body_contains: Vec<String>,
    #[serde(default)]
    expected_body_not_contains: Vec<String>,
    #[serde(default)]
    expected_json_eq: BTreeMap<String, Value>,
    #[serde(default)]
    expected_sse_events: Vec<String>,
    #[serde(default)]
    expected_sse_ids: Vec<u64>,
    #[serde(default)]
    capture_json: BTreeMap<String, String>,
    #[serde(default)]
    capture_header: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct CronTickSpec {
    timestamp: String,
    #[serde(default)]
    last_run: Option<String>,
    #[serde(default)]
    dry_run: bool,
    expected_triggered: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ExpectedEmailCheck {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    text_contains: Option<String>,
    #[serde(default)]
    html_contains: Option<String>,
    #[serde(default)]
    attachments: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ExpectedWebhookResponse {
    status_code: u16,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body_json: Option<Value>,
    #[serde(default)]
    body_contains: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExpectedHttpCheck {
    method: String,
    url_contains: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    wire_headers: BTreeMap<String, String>,
    #[serde(default)]
    query: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<Value>,
    #[serde(default)]
    wire_body_contains: Vec<String>,
    #[serde(default)]
    status: Option<u16>,
}

#[derive(Debug, Deserialize, Default)]
struct ExpectedTraceChecks {
    #[serde(default)]
    disabled_nodes: Vec<String>,
    #[serde(default)]
    pinned_nodes: Vec<String>,
    #[serde(default)]
    min_runs: BTreeMap<String, usize>,
}

#[derive(Debug, Deserialize, Default)]
struct ExpectedAssertions {
    #[serde(default)]
    node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    #[serde(default)]
    errors_count: Option<usize>,
    #[serde(default)]
    error_substrings: Vec<String>,
    #[serde(default)]
    http_requests: Vec<ExpectedHttpCheck>,
    #[serde(default)]
    sent_emails: Vec<ExpectedEmailCheck>,
    #[serde(default)]
    error_workflow_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    #[serde(default)]
    error_workflow_emails: Vec<ExpectedEmailCheck>,
    #[serde(default)]
    trace: ExpectedTraceChecks,
    #[serde(default)]
    webhook_response: Option<ExpectedWebhookResponse>,
    #[serde(default)]
    expect_error_contains: Option<String>,
}

#[derive(Debug, Serialize)]
struct CaseReport {
    id: String,
    category: String,
    description: String,
    passed: bool,
    elapsed_us: u128,
    nodes_executed: usize,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ParityReport {
    repo: String,
    upstream: String,
    passed: usize,
    total: usize,
    pass_rate_pct: f64,
    live_oracle: bool,
    cases: Vec<CaseReport>,
}

#[derive(Clone)]
struct CapturedServerRequest {
    raw_head: String,
    raw_body: String,
}

fn mock_json_route(method: &str, path_prefix: &str, status: u16, body: Value) -> MockHttpRoute {
    MockHttpRoute {
        method: method.to_string(),
        path_prefix: path_prefix.to_string(),
        status,
        status_text: if status == 200 {
            "OK".to_string()
        } else {
            "Error".to_string()
        },
        headers: BTreeMap::new(),
        body,
        raw_body: None,
        raw_body_repeat_bytes: None,
        sequence: Vec::new(),
    }
}

struct MockServerHandle {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedServerRequest>>>,
    handle: thread::JoinHandle<()>,
}

fn spawn_mock_http_server(
    routes: Vec<MockHttpRoute>,
    expected_count: usize,
) -> Result<MockServerHandle, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let base_url = format!("http://127.0.0.1:{port}");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let mut route_hits: Vec<usize> = vec![0; routes.len()];
        let deadline = Instant::now() + Duration::from_secs(25);
        for _ in 0..expected_count {
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => {
                        let _ = s.set_nonblocking(false);
                        break s;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];

            let mut header_end = None;
            let mut content_length = 0usize;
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
                                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if raw.len() >= hend + 4 + content_length {
                        break;
                    }
                }
            }

            let hend = header_end.unwrap_or(raw.len());
            let raw_head = String::from_utf8_lossy(&raw[..hend]).to_string();
            let body_start = (hend + 4).min(raw.len());
            let raw_body = String::from_utf8_lossy(&raw[body_start..]).to_string();

            let first_line = raw_head.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let req_method = parts.next().unwrap_or("");
            let req_target = parts.next().unwrap_or("/");

            if let Ok(mut guard) = captured_bg.lock() {
                guard.push(CapturedServerRequest {
                    raw_head: raw_head.clone(),
                    raw_body: raw_body.clone(),
                });
            }

            let matched_idx = routes.iter().position(|r| {
                r.method.eq_ignore_ascii_case(req_method) && req_target.starts_with(&r.path_prefix)
            });

            let (status, status_text, extra_headers, body_str) = match matched_idx {
                Some(ridx) => {
                    let r = &routes[ridx];
                    let hit = route_hits[ridx];
                    route_hits[ridx] = hit.saturating_add(1);
                    if !r.sequence.is_empty() {
                        let step = &r.sequence[hit.min(r.sequence.len() - 1)];
                        let mut hdrs = r.headers.clone();
                        for (hk, hv) in &step.headers {
                            hdrs.insert(hk.clone(), hv.clone());
                        }
                        let body_s = if let Some(ref raw) = step.raw_body {
                            raw.clone()
                        } else {
                            serde_json::to_string(&step.body).unwrap_or_else(|_| "{}".to_string())
                        };
                        (step.status, step.status_text.as_str(), hdrs, body_s)
                    } else if let Some(repeat_n) = r.raw_body_repeat_bytes {
                        (
                            r.status,
                            r.status_text.as_str(),
                            r.headers.clone(),
                            "X".repeat(repeat_n),
                        )
                    } else if let Some(ref raw) = r.raw_body {
                        (
                            r.status,
                            r.status_text.as_str(),
                            r.headers.clone(),
                            raw.clone(),
                        )
                    } else {
                        (
                            r.status,
                            r.status_text.as_str(),
                            r.headers.clone(),
                            serde_json::to_string(&r.body).unwrap_or_else(|_| "{}".to_string()),
                        )
                    }
                }
                None => (
                    404,
                    "Not Found",
                    BTreeMap::new(),
                    r#"{"error":"route not found"}"#.to_string(),
                ),
            };

            let content_type = extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("application/json");
            let mut resp = format!(
                "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body_str.len()
            );
            for (hk, hv) in &extra_headers {
                if !hk.eq_ignore_ascii_case("content-type") {
                    resp.push_str(&format!("{hk}: {hv}\r\n"));
                }
            }
            resp.push_str("\r\n");
            resp.push_str(&body_str);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    Ok(MockServerHandle {
        base_url,
        captured,
        handle,
    })
}

fn replace_placeholder(val: &mut Value, placeholder: &str, replacement: &str) {
    match val {
        Value::String(s) => {
            if s.contains(placeholder) {
                *s = s.replace(placeholder, replacement);
            }
        }
        Value::Array(arr) => {
            for elem in arr {
                replace_placeholder(elem, placeholder, replacement);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                replace_placeholder(v, placeholder, replacement);
            }
        }
        _ => {}
    }
}

fn verify_assertions(
    res: &ExecutionResult,
    expected: &ExpectedAssertions,
    server_captured: Option<&[CapturedServerRequest]>,
) -> Result<(), String> {
    // 1. Exact node output verification
    for (node_name, exp_branches) in &expected.node_outputs {
        let actual_branches = res
            .node_outputs
            .get(node_name)
            .ok_or_else(|| format!("missing output for node '{node_name}'"))?;
        if actual_branches != exp_branches {
            return Err(format!(
                "node '{node_name}' output mismatch:\n  expected: {}\n  actual:   {}",
                serde_json::to_string(exp_branches).unwrap_or_default(),
                serde_json::to_string(actual_branches).unwrap_or_default()
            ));
        }
    }

    // 2. Error count & substring verification
    if let Some(exp_errs) = expected.errors_count {
        if res.errors.len() != exp_errs {
            return Err(format!(
                "expected {exp_errs} captured errors, got {}",
                res.errors.len()
            ));
        }
    }
    for sub in &expected.error_substrings {
        if !res.errors.iter().any(|e| e.message.contains(sub)) {
            return Err(format!("expected error containing '{sub}', none matched"));
        }
    }

    // 3. Trace checks
    for disabled_node in &expected.trace.disabled_nodes {
        if !res
            .trace
            .iter()
            .any(|t| &t.node_name == disabled_node && t.disabled)
        {
            return Err(format!(
                "expected node '{disabled_node}' to be marked disabled in trace"
            ));
        }
    }
    for pinned_node in &expected.trace.pinned_nodes {
        if !res
            .trace
            .iter()
            .any(|t| &t.node_name == pinned_node && t.pinned)
        {
            return Err(format!(
                "expected node '{pinned_node}' to be marked pinned in trace"
            ));
        }
    }
    for (node_name, min_runs) in &expected.trace.min_runs {
        let actual_runs = res
            .trace
            .iter()
            .filter(|t| &t.node_name == node_name)
            .count();
        if actual_runs < *min_runs {
            return Err(format!(
                "expected at least {min_runs} trace run(s) for '{node_name}', got {actual_runs}"
            ));
        }
    }

    // 4. RespondToWebhook assertions
    if let Some(ref exp_wh) = expected.webhook_response {
        let act_wh = res
            .webhook_response
            .as_ref()
            .ok_or_else(|| "expected webhook_response to be populated".to_string())?;
        if act_wh.status_code != exp_wh.status_code {
            return Err(format!(
                "webhook_response status mismatch: expected {}, got {}",
                exp_wh.status_code, act_wh.status_code
            ));
        }
        for (hk, hv) in &exp_wh.headers {
            if act_wh.headers.get(hk) != Some(hv) {
                return Err(format!(
                    "webhook_response header '{hk}' mismatch: expected '{hv}', got {:?}",
                    act_wh.headers.get(hk)
                ));
            }
        }
        if let Some(ref exp_json) = exp_wh.body_json {
            if act_wh.body_json.as_ref() != Some(exp_json) {
                return Err(format!(
                    "webhook_response JSON body mismatch: expected {exp_json}, got {:?}",
                    act_wh.body_json
                ));
            }
        }
        if let Some(ref needle) = exp_wh.body_contains {
            if !act_wh.body.contains(needle) {
                return Err(format!(
                    "webhook_response body '{}' did not contain '{needle}'",
                    act_wh.body
                ));
            }
        }
    }

    // 5. Recorded HTTP request checks + server-side wire verification
    if !expected.http_requests.is_empty() {
        if res.http_requests.len() != expected.http_requests.len() {
            return Err(format!(
                "expected {} HTTP request(s), got {}",
                expected.http_requests.len(),
                res.http_requests.len()
            ));
        }
        for (i, exp_req) in expected.http_requests.iter().enumerate() {
            let act = res
                .http_requests
                .get(i)
                .ok_or_else(|| format!("missing recorded HTTP request {i}"))?;
            if !act.method.eq_ignore_ascii_case(&exp_req.method) {
                return Err(format!(
                    "HTTP req {i} method mismatch: expected {}, got {}",
                    exp_req.method, act.method
                ));
            }
            if !act.url.contains(&exp_req.url_contains) {
                return Err(format!(
                    "HTTP req {i} URL '{}' does not contain '{}'",
                    act.url, exp_req.url_contains
                ));
            }
            if let Some(exp_status) = exp_req.status {
                if act.status != Some(exp_status) {
                    return Err(format!(
                        "HTTP req {i} status mismatch: expected {exp_status}, got {:?}",
                        act.status
                    ));
                }
            }
            for (hk, hv) in &exp_req.headers {
                let found = act
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(hk))
                    .map(|(_, v)| v.as_str());
                if found != Some(hv.as_str()) {
                    return Err(format!(
                        "HTTP req {i} header '{hk}' mismatch: expected '{hv}', got {found:?}"
                    ));
                }
            }
            for (qk, qv) in &exp_req.query {
                if act.query.get(qk).map(String::as_str) != Some(qv.as_str()) {
                    return Err(format!(
                        "HTTP req {i} query '{qk}' mismatch: expected '{qv}', got {:?}",
                        act.query.get(qk)
                    ));
                }
            }
            if let Some(ref exp_body) = exp_req.body {
                if act.body.as_ref() != Some(exp_body) {
                    return Err(format!(
                        "HTTP req {i} body mismatch: expected {exp_body}, got {:?}",
                        act.body
                    ));
                }
            }

            if let Some(captured) = server_captured {
                let srv = captured
                    .get(i)
                    .ok_or_else(|| format!("mock HTTP server missing wire request {i}"))?;
                if !srv
                    .raw_head
                    .starts_with(&exp_req.method.to_ascii_uppercase())
                {
                    return Err(format!(
                        "mock HTTP server wire req {i} did not start with method {}",
                        exp_req.method
                    ));
                }
                let wire_checks = if exp_req.wire_headers.is_empty() {
                    &exp_req.headers
                } else {
                    &exp_req.wire_headers
                };
                for (hk, hv) in wire_checks {
                    let needle = format!("{hk}: {hv}");
                    if !srv
                        .raw_head
                        .to_ascii_lowercase()
                        .contains(&needle.to_ascii_lowercase())
                    {
                        return Err(format!(
                            "mock HTTP server wire req {i} missing header '{needle}'"
                        ));
                    }
                }
                if let Some(ref exp_body) = exp_req.body {
                    if exp_req.wire_body_contains.is_empty() {
                        let wire_json: Value =
                            serde_json::from_str(&srv.raw_body).map_err(|e| {
                                format!("mock HTTP server wire req {i} body not valid JSON: {e}")
                            })?;
                        if &wire_json != exp_body {
                            return Err(format!(
                                "mock HTTP server wire req {i} JSON body mismatch: expected {exp_body}, got {wire_json}"
                            ));
                        }
                    }
                }
                for needle in &exp_req.wire_body_contains {
                    if !srv.raw_body.contains(needle) {
                        return Err(format!(
                            "mock HTTP server wire req {i} body did not contain '{needle}'"
                        ));
                    }
                }
            }
        }
    }

    // 6. Recorded SMTP email checks
    verify_email_checks(&res.sent_emails, &expected.sent_emails, "primary")?;

    // 7. ErrorTrigger workflow assertions
    if !expected.error_workflow_outputs.is_empty() || !expected.error_workflow_emails.is_empty() {
        let err_res = res
            .error_workflow_result
            .as_deref()
            .ok_or_else(|| "expected error_workflow_result to be populated".to_string())?;
        for (node_name, exp_branches) in &expected.error_workflow_outputs {
            let actual_branches = err_res
                .node_outputs
                .get(node_name)
                .ok_or_else(|| format!("missing error workflow output for node '{node_name}'"))?;
            if actual_branches != exp_branches {
                return Err(format!(
                    "error workflow node '{node_name}' output mismatch:\n  expected: {}\n  actual:   {}",
                    serde_json::to_string(exp_branches).unwrap_or_default(),
                    serde_json::to_string(actual_branches).unwrap_or_default()
                ));
            }
        }
        verify_email_checks(
            &err_res.sent_emails,
            &expected.error_workflow_emails,
            "error_workflow",
        )?;
    }

    Ok(())
}

fn verify_email_checks(
    actual: &[n8n_rs_core::RecordedEmail],
    expected: &[ExpectedEmailCheck],
    label: &str,
) -> Result<(), String> {
    if expected.is_empty() {
        return Ok(());
    }
    if actual.len() != expected.len() {
        return Err(format!(
            "{label}: expected {} recorded email(s), got {}",
            expected.len(),
            actual.len()
        ));
    }
    for (i, exp) in expected.iter().enumerate() {
        let act = actual
            .get(i)
            .ok_or_else(|| format!("{label}: missing recorded email {i}"))?;
        if let Some(ref f) = exp.from {
            if &act.from != f {
                return Err(format!(
                    "{label} email {i} 'from' mismatch: expected '{f}', got '{}'",
                    act.from
                ));
            }
        }
        if !exp.to.is_empty() && act.to != exp.to {
            return Err(format!(
                "{label} email {i} 'to' mismatch: expected {:?}, got {:?}",
                exp.to, act.to
            ));
        }
        if let Some(ref s) = exp.subject {
            if &act.subject != s {
                return Err(format!(
                    "{label} email {i} 'subject' mismatch: expected '{s}', got '{}'",
                    act.subject
                ));
            }
        }
        if let Some(ref needle) = exp.text_contains {
            let ok = act.text.as_deref().is_some_and(|t| t.contains(needle));
            if !ok {
                return Err(format!(
                    "{label} email {i} text did not contain '{needle}': {:?}",
                    act.text
                ));
            }
        }
        if let Some(ref needle) = exp.html_contains {
            let ok = act.html.as_deref().is_some_and(|h| h.contains(needle));
            if !ok {
                return Err(format!(
                    "{label} email {i} html did not contain '{needle}': {:?}",
                    act.html
                ));
            }
        }
        if !exp.attachments.is_empty() && act.attachments != exp.attachments {
            return Err(format!(
                "{label} email {i} attachments mismatch: expected {:?}, got {:?}",
                exp.attachments, act.attachments
            ));
        }
    }
    Ok(())
}

fn eval_live_server_fixture(
    mut fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    // Optional companion mock HTTP, S3 SigV4, and Redis RESP servers for live webhook workflows
    let mock_server = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_reqs = fixture
            .get("mock_http_expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(routes.len());
        let server = spawn_mock_http_server(routes, expected_reqs)?;
        for key in [
            "workflow",
            "sub_workflows",
            "workflows",
            "tenant_workflows",
            "tenant_credentials",
            "encrypted_credentials",
            "secrets_config",
            "live_webhook_requests",
        ] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_SERVER_URL}}", &server.base_url);
            }
        }
        Some((server.captured, server.handle))
    } else {
        None
    };

    let mock_s3 = if let Some(s3_val) = fixture.get("mock_s3") {
        let cfg: MockS3Config = serde_json::from_value(s3_val.clone())?;
        let srv = spawn_mock_s3_server(cfg)?;
        for key in [
            "workflow",
            "sub_workflows",
            "workflows",
            "encrypted_credentials",
        ] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_S3_URL}}", &srv.base_url);
            }
        }
        Some(srv.handle)
    } else {
        None
    };

    let mock_redis = if let Some(redis_val) = fixture.get("mock_redis") {
        let cfg: MockRedisConfig = serde_json::from_value(redis_val.clone())?;
        let srv = spawn_mock_redis_server(cfg)?;
        let port_str = srv.port.to_string();
        for key in [
            "workflow",
            "sub_workflows",
            "workflows",
            "encrypted_credentials",
        ] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_REDIS_PORT}}", &port_str);
            }
        }
        Some(srv.handle)
    } else {
        None
    };

    let mut workflows: Vec<Workflow> = Vec::new();
    if let Some(wf_val) = fixture.get("workflow") {
        workflows.push(serde_json::from_value(wf_val.clone())?);
    }
    if let Some(wfs_val) = fixture.get("workflows") {
        let extra: Vec<Workflow> = serde_json::from_value(wfs_val.clone())?;
        workflows.extend(extra);
    }
    let requests: Vec<LiveWebhookRequestSpec> =
        serde_json::from_value(fixture["live_webhook_requests"].clone())?;

    let max_upload_bytes = fixture
        .get("server_max_upload_bytes")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(n8n_rs_core::DEFAULT_MAX_UPLOAD_BYTES);

    let default_webhook_rate_limit: Option<WebhookRateLimitConfig> = fixture
        .get("server_default_rate_limit")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?;

    let tenant_tokens: Vec<TenantApiToken> = fixture
        .get("tenant_tokens")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?
        .unwrap_or_default();

    let api_keys: Vec<ApiKeySpec> = fixture
        .get("api_keys")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?
        .unwrap_or_default();

    let resilience = Arc::new(ResilienceController::new());
    if let Some(init_ms) = fixture
        .get("server_resilience_clock_ms")
        .and_then(Value::as_u64)
    {
        resilience.set_clock_ms(Some(init_ms));
    }

    let tenant_workflows: BTreeMap<String, Vec<Workflow>> = fixture
        .get("tenant_workflows")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?
        .unwrap_or_default();

    let tenant_credentials: BTreeMap<String, Vec<FixtureCredentialSpec>> = fixture
        .get("tenant_credentials")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?
        .unwrap_or_default();

    let webhook_idempotency_ttl_secs = fixture
        .get("server_idempotency_ttl_secs")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_WEBHOOK_IDEMPOTENCY_TTL_SECS);

    let mut current_clock_unix = fixture
        .get("server_now_override_unix")
        .and_then(Value::as_i64);

    let enc_creds_opt: Option<FixtureEncryptedCredentials> = fixture
        .get("encrypted_credentials")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?;
    let encryption_key = fixture
        .get("server_encryption_key")
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| enc_creds_opt.as_ref().map(|c| c.encryption_key.clone()));

    let secrets_mgr: Option<Arc<SecretsManager>> = if let Some(sv) = fixture.get("secrets_config") {
        let mut sc: SecretsConfig = serde_json::from_value(sv.clone())?;
        sc.http_security_policy.ssrf_protection = false;
        let mgr = Arc::new(SecretsManager::new(sc));
        if let Some(init_ms) = fixture
            .get("server_secrets_clock_ms")
            .and_then(Value::as_u64)
        {
            mgr.set_clock_ms(Some(init_ms));
        }
        Some(mgr)
    } else {
        None
    };

    let default_tenant_quota: Option<TenantQuotaConfig> = fixture
        .get("default_tenant_quota")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?;

    let tenant_quotas: BTreeMap<String, TenantQuotaConfig> = fixture
        .get("tenant_quotas")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?
        .unwrap_or_default();

    let persist_db_path: Option<PathBuf> = if fixture
        .get("server_persist_db")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Some(std::env::temp_dir().join(format!(
            "n8n-rs-parity-persist-{}-{ts}.db",
            std::process::id()
        )))
    } else {
        None
    };

    let is_multi_tenant = !tenant_tokens.is_empty() || !api_keys.is_empty();
    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        workflows_dir: None,
        inline_workflows: workflows.clone(),
        tenant_workflows: tenant_workflows.clone(),
        tenant_tokens: tenant_tokens.clone(),
        api_keys: api_keys.clone(),
        resilience: Some(Arc::clone(&resilience)),
        secrets: secrets_mgr.clone(),
        default_tenant_quota: default_tenant_quota.clone(),
        tenant_quotas: tenant_quotas.clone(),
        db_path: persist_db_path.clone(),
        encryption_key: encryption_key.clone(),
        enable_cron_runner: false,
        max_upload_bytes,
        default_webhook_rate_limit,
        webhook_idempotency_ttl_secs,
        now_override_unix: current_clock_unix,
        ..ServerConfig::default()
    })?;
    if let Some(ref creds) = enc_creds_opt {
        for item in &creds.items {
            server.save_credential(&item.id, &item.name, &item.cred_type, &item.data)?;
        }
    }
    for (tid, creds) in &tenant_credentials {
        for item in creds {
            server.save_credential_for_tenant(
                tid,
                &item.id,
                &item.name,
                &item.cred_type,
                &item.data,
            )?;
        }
    }
    let base = server.base_url();

    let mut prev_resume_url: Option<String> = None;
    let mut prev_dlq_id: Option<String> = None;
    let mut prev_exec_id: Option<String> = None;
    let mut captured_vars: BTreeMap<String, String> = BTreeMap::new();

    for (idx, req_spec) in requests.iter().enumerate() {
        if let Some(adv) = req_spec.advance_clock_secs {
            let base_ts = current_clock_unix.unwrap_or_else(|| chrono::Utc::now().timestamp());
            let next_ts = base_ts.saturating_add(adv);
            current_clock_unix = Some(next_ts);
            server.set_clock_override_unix(Some(next_ts));
        }
        if let Some(adv_ms) = req_spec.advance_resilience_clock_ms {
            resilience.advance_clock_ms(adv_ms);
        }
        if let Some(adv_ms) = req_spec.advance_secrets_clock_ms {
            if let Some(ref mgr) = secrets_mgr {
                mgr.advance_clock_ms(adv_ms);
            }
        }
        let apply_vars_str = |s: &str, vars: &BTreeMap<String, String>| -> String {
            let mut out = s.to_string();
            for (k, v) in vars {
                out = out.replace(&format!("{{{{{k}}}}}"), v);
            }
            out
        };
        let mut headers = BTreeMap::new();
        for (hk, hv) in &req_spec.headers {
            headers.insert(hk.clone(), apply_vars_str(hv, &captured_vars));
        }
        let mut query = BTreeMap::new();
        for (qk, qv) in &req_spec.query {
            query.insert(qk.clone(), apply_vars_str(qv, &captured_vars));
        }
        let mut resolved_body = req_spec.body.clone();
        if let Some(ref mut bv) = resolved_body {
            for (k, v) in &captured_vars {
                replace_placeholder(bv, &format!("{{{{{k}}}}}"), v);
            }
        }
        let (body_str, raw_bytes_opt) = if !req_spec.multipart_parts.is_empty() {
            let mut parts = Vec::with_capacity(req_spec.multipart_parts.len());
            for p in &req_spec.multipart_parts {
                if let Some(ref fname) = p.file_name {
                    let bytes = if let Some(ref b64) = p.content_base64 {
                        base64::engine::general_purpose::STANDARD.decode(b64.trim())?
                    } else {
                        p.value.clone().unwrap_or_default().into_bytes()
                    };
                    parts.push(MultipartOutPart::File {
                        name: p.name.clone(),
                        file_name: fname.clone(),
                        mime_type: p
                            .mime_type
                            .clone()
                            .unwrap_or_else(|| "application/octet-stream".to_string()),
                        bytes,
                    });
                } else {
                    parts.push(MultipartOutPart::Field {
                        name: p.name.clone(),
                        value: p.value.clone().unwrap_or_default(),
                    });
                }
            }
            let boundary = req_spec
                .multipart_boundary
                .as_deref()
                .unwrap_or(DEFAULT_MULTIPART_BOUNDARY);
            let (ct, bytes) = build_multipart_form_data(&parts, boundary);
            headers.insert("Content-Type".into(), ct);
            (None, Some(bytes))
        } else if let Some(repeat_n) = req_spec.raw_body_repeat_bytes {
            let bytes = vec![b'A'; repeat_n];
            if !headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                headers.insert("Content-Type".into(), "application/octet-stream".into());
            }
            (None, Some(bytes))
        } else if let Some(ref raw_s) = req_spec.raw_body {
            (Some(apply_vars_str(raw_s, &captured_vars)), None)
        } else {
            let s = resolved_body
                .as_ref()
                .map(|b| serde_json::to_string(b).unwrap_or_default());
            if s.is_some()
                && !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                headers.insert("Content-Type".into(), "application/json".into());
            }
            (s, None)
        };
        let target_path = if req_spec.use_prev_resume_url {
            match prev_resume_url.as_deref() {
                Some(p) => p.to_string(),
                None => {
                    server.shutdown();
                    return Ok((
                        false,
                        idx,
                        format!("live webhook req {idx} requested prev resumeUrl, but none was returned"),
                    ));
                }
            }
        } else if req_spec.use_prev_dlq_get_url {
            match prev_dlq_id.as_deref() {
                Some(id) => format!("/api/v1/dlq/{id}"),
                None => {
                    server.shutdown();
                    return Ok((
                        false,
                        idx,
                        format!("live webhook req {idx} requested prev dlqId GET URL, but none was returned"),
                    ));
                }
            }
        } else if req_spec.use_prev_dlq_replay_url {
            match prev_dlq_id.as_deref() {
                Some(id) => format!("/api/v1/dlq/{id}/replay"),
                None => {
                    server.shutdown();
                    return Ok((
                        false,
                        idx,
                        format!("live webhook req {idx} requested prev dlqId replay URL, but none was returned"),
                    ));
                }
            }
        } else if req_spec.use_prev_exec_id_get_url {
            match prev_exec_id.as_deref() {
                Some(id) => format!("/api/v1/executions/{id}"),
                None => {
                    server.shutdown();
                    return Ok((
                        false,
                        idx,
                        format!("live webhook req {idx} requested prev executionId GET URL, but none was returned"),
                    ));
                }
            }
        } else {
            apply_vars_str(&req_spec.path, &captured_vars)
        };
        let spec = HttpRequestSpec {
            method: req_spec.method.clone(),
            url: format!("{base}{target_path}"),
            headers,
            query,
            body: body_str,
            body_json: resolved_body,
            timeout_ms: 5_000,
        };
        let raw_ref = raw_bytes_opt
            .as_deref()
            .or_else(|| spec.body.as_deref().map(str::as_bytes));
        let mut client_policy = HttpSecurityPolicy::default();
        if let Some(follow) = req_spec.follow_redirects {
            client_policy.follow_redirects = follow;
        }
        let mut held_guards = Vec::new();
        for (hold_tenant, count) in &req_spec.hold_concurrency_slots {
            for _ in 0..*count {
                if let Ok(g) = server.metering().acquire_concurrency_guard(hold_tenant) {
                    held_guards.push(g);
                }
            }
        }
        let resp = execute_http_request_bytes_with_policy(&spec, raw_ref, &client_policy)?;
        drop(held_guards);
        if resp.status != req_spec.expected_status {
            server.shutdown();
            return Ok((
                false,
                idx,
                format!(
                    "live webhook req {idx} status mismatch: expected {}, got {} (body={})",
                    req_spec.expected_status, resp.status, resp.body_text
                ),
            ));
        }
        for (hk, hv) in &req_spec.expected_headers {
            let found = resp.headers.get(&hk.to_ascii_lowercase());
            if found != Some(hv) {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!(
                        "live webhook req {idx} header '{hk}' mismatch: expected '{hv}', got {found:?}"
                    ),
                ));
            }
        }
        for hk in &req_spec.expected_headers_present {
            if !resp.headers.contains_key(&hk.to_ascii_lowercase()) {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!("live webhook req {idx} missing expected header '{hk}'"),
                ));
            }
        }
        if let Some(ref magic_hex) = req_spec.expected_binary_magic_hex {
            let magic_len = magic_hex.len() / 2;
            let actual_hex: String = resp
                .body_bytes
                .get(..magic_len)
                .unwrap_or(&[])
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if !actual_hex.eq_ignore_ascii_case(magic_hex) {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!(
                        "live webhook req {idx} binary magic mismatch: expected '{magic_hex}', got '{actual_hex}'"
                    ),
                ));
            }
        }
        if let Some(ref exp_body) = req_spec.expected_body {
            if &resp.body_json != exp_body {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!(
                        "live webhook req {idx} body mismatch: expected {exp_body}, got {}",
                        resp.body_json
                    ),
                ));
            }
        }
        for needle in &req_spec.expected_body_contains {
            if !resp.body_text.contains(needle) {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!(
                        "live webhook req {idx} body '{}' did not contain '{needle}'",
                        resp.body_text
                    ),
                ));
            }
        }
        for forbidden in &req_spec.expected_body_not_contains {
            if resp.body_text.contains(forbidden) {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!("live webhook req {idx} body leaked forbidden substring '{forbidden}'"),
                ));
            }
        }
        if !req_spec.expected_sse_events.is_empty() || !req_spec.expected_sse_ids.is_empty() {
            let frames = parse_sse_frames(&resp.body_text);
            if !req_spec.expected_sse_events.is_empty() {
                let actual_ev: Vec<String> =
                    frames.iter().filter_map(|f| f.event.clone()).collect();
                if actual_ev != req_spec.expected_sse_events {
                    server.shutdown();
                    return Ok((
                        false,
                        idx,
                        format!(
                            "live webhook req {idx} SSE events mismatch: expected {:?}, got {:?}",
                            req_spec.expected_sse_events, actual_ev
                        ),
                    ));
                }
            }
            if !req_spec.expected_sse_ids.is_empty() {
                let actual_ids: Vec<u64> = frames.iter().filter_map(|f| f.id).collect();
                if actual_ids != req_spec.expected_sse_ids {
                    server.shutdown();
                    return Ok((
                        false,
                        idx,
                        format!(
                            "live webhook req {idx} SSE ids mismatch: expected {:?}, got {:?}",
                            req_spec.expected_sse_ids, actual_ids
                        ),
                    ));
                }
            }
        }
        for (dot_path, expected_val) in &req_spec.expected_json_eq {
            let actual_val = resolve_dot_path(&resp.body_json, dot_path);
            let mut exp_resolved = expected_val.clone();
            for (k, v) in &captured_vars {
                replace_placeholder(&mut exp_resolved, &format!("{{{{{k}}}}}"), v);
            }
            if actual_val != Some(&exp_resolved) {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!(
                        "live webhook req {idx} json path '{dot_path}' mismatch: expected {exp_resolved}, got {actual_val:?} (body={})",
                        resp.body_text
                    ),
                ));
            }
        }
        for (var_name, dot_path) in &req_spec.capture_json {
            if let Some(val) = resolve_dot_path(&resp.body_json, dot_path) {
                let s = match val {
                    Value::String(st) => st.clone(),
                    other => other.to_string(),
                };
                captured_vars.insert(var_name.clone(), s);
            } else {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!(
                        "live webhook req {idx} failed capturing json path '{dot_path}' into '{var_name}' (body={})",
                        resp.body_text
                    ),
                ));
            }
        }
        for (var_name, hdr_name) in &req_spec.capture_header {
            if let Some(hv) = resp.headers.get(&hdr_name.to_ascii_lowercase()) {
                captured_vars.insert(var_name.clone(), hv.clone());
            } else {
                server.shutdown();
                return Ok((
                    false,
                    idx,
                    format!(
                        "live webhook req {idx} failed capturing header '{hdr_name}' into '{var_name}'"
                    ),
                ));
            }
        }
        if let Some(ru) = resp.body_json.get("resumeUrl").and_then(Value::as_str) {
            prev_resume_url = Some(ru.to_string());
        }
        if let Some(did) = resp.body_json.get("dlqId").and_then(Value::as_str) {
            prev_dlq_id = Some(did.to_string());
        }
        if let Some(eid) = resp.headers.get("x-execution-id").cloned().or_else(|| {
            resp.body_json
                .get("executionId")
                .and_then(Value::as_str)
                .map(String::from)
        }) {
            prev_exec_id = Some(eid);
        }
    }

    if let Some((captured_http, handle)) = mock_server {
        let _ = handle.join();
        if fixture
            .get("mock_http_verify_exact_count")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let expected_n = fixture
                .get("mock_http_expected_count")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(0);
            let actual_n = captured_http.lock().map(|g| g.len()).unwrap_or(0);
            if actual_n != expected_n {
                server.shutdown();
                return Ok((
                    false,
                    actual_n,
                    format!("expected exact mock HTTP count {expected_n}, got {actual_n}"),
                ));
            }
        }
    }
    if let Some(handle) = mock_s3 {
        let _ = handle.join();
    }
    if let Some(handle) = mock_redis {
        let _ = handle.join();
    }

    if let Some(restart_reqs_val) = fixture.get("live_webhook_requests_after_restart") {
        let restart_reqs: Vec<LiveWebhookRequestSpec> =
            serde_json::from_value(restart_reqs_val.clone())?;
        server.shutdown();
        let server2 = WebhookServer::start(ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            workflows_dir: None,
            inline_workflows: workflows,
            tenant_workflows,
            tenant_tokens,
            api_keys,
            resilience: Some(Arc::clone(&resilience)),
            secrets: secrets_mgr,
            default_tenant_quota,
            tenant_quotas,
            db_path: persist_db_path.clone(),
            encryption_key,
            enable_cron_runner: false,
            max_upload_bytes,
            default_webhook_rate_limit,
            webhook_idempotency_ttl_secs,
            now_override_unix: current_clock_unix,
            ..ServerConfig::default()
        })?;
        let base2 = server2.base_url();
        for (ridx, rspec) in restart_reqs.iter().enumerate() {
            let mut hdrs = BTreeMap::new();
            for (hk, hv) in &rspec.headers {
                hdrs.insert(hk.clone(), hv.clone());
            }
            let body_s = rspec
                .body
                .as_ref()
                .map(|b| serde_json::to_string(b).unwrap_or_default());
            if body_s.is_some() && !hdrs.keys().any(|k| k.eq_ignore_ascii_case("content-type")) {
                hdrs.insert("Content-Type".into(), "application/json".into());
            }
            let rresp = execute_http_request(&HttpRequestSpec {
                method: rspec.method.clone(),
                url: format!("{base2}{}", rspec.path),
                headers: hdrs,
                query: rspec.query.clone(),
                body: body_s,
                body_json: rspec.body.clone(),
                timeout_ms: 5_000,
            })?;
            if rresp.status != rspec.expected_status {
                server2.shutdown();
                if let Some(ref p) = persist_db_path {
                    let _ = fs::remove_file(p);
                }
                return Ok((
                    false,
                    ridx,
                    format!(
                        "post-restart req {ridx} status mismatch: expected {}, got {}",
                        rspec.expected_status, rresp.status
                    ),
                ));
            }
            for (dot_path, exp_v) in &rspec.expected_json_eq {
                let actual_v = resolve_dot_path(&rresp.body_json, dot_path);
                if actual_v != Some(exp_v) {
                    server2.shutdown();
                    if let Some(ref p) = persist_db_path {
                        let _ = fs::remove_file(p);
                    }
                    return Ok((
                        false,
                        ridx,
                        format!(
                            "post-restart req {ridx} json path '{dot_path}' mismatch: expected {exp_v}, got {actual_v:?}"
                        ),
                    ));
                }
            }
            for needle in &rspec.expected_body_contains {
                if !rresp.body_text.contains(needle) {
                    server2.shutdown();
                    if let Some(ref p) = persist_db_path {
                        let _ = fs::remove_file(p);
                    }
                    return Ok((
                        false,
                        ridx,
                        format!("post-restart req {ridx} body missing '{needle}'"),
                    ));
                }
            }
        }
        server2.shutdown();
        if let Some(ref p) = persist_db_path {
            let _ = fs::remove_file(p);
        }
        return Ok((
            true,
            requests.len() + restart_reqs.len(),
            format!(
                "{} pre-restart + {} post-restart persisted HTTP round-trip(s) verified",
                requests.len(),
                restart_reqs.len()
            ),
        ));
    }

    if is_multi_tenant
        || fixture
            .get("skip_default_executions_check")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        server.shutdown();
        if let Some(ref p) = persist_db_path {
            let _ = fs::remove_file(p);
        }
        return Ok((
            true,
            requests.len(),
            format!(
                "{} live multi-tenant/idempotent HTTP round-trip(s) verified",
                requests.len()
            ),
        ));
    }

    // Verify SQLite execution history via /api/v1/executions
    let execs_resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base}/api/v1/executions"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let persisted_count = execs_resp
        .body_json
        .get("data")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    server.shutdown();

    let min_expected = fixture
        .get("expected_persisted_executions")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or_else(|| {
            requests
                .iter()
                .filter(|r| {
                    !matches!(r.expected_status, 400 | 401 | 404 | 413 | 429)
                        && !matches!(r.path.as_str(), "/healthz" | "/readyz" | "/metrics")
                        && !r.path.starts_with("/api/v1/dlq")
                        && !r.path.starts_with("/api/v1/executions")
                        && !r.use_prev_dlq_get_url
                })
                .count()
        });

    if persisted_count < min_expected {
        return Ok((
            false,
            persisted_count,
            format!(
                "expected at least {min_expected} persisted SQLite executions, got {persisted_count}"
            ),
        ));
    }

    Ok((
        true,
        requests.len(),
        format!(
            "{} live webhook round-trip(s) + {} SQLite execution(s) verified",
            requests.len(),
            persisted_count
        ),
    ))
}

fn eval_cron_scheduler_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let workflows: Vec<Workflow> = if let Some(wfs) = fixture.get("workflows") {
        serde_json::from_value(wfs.clone())?
    } else {
        vec![serde_json::from_value(fixture["workflow"].clone())?]
    };
    let ticks: Vec<CronTickSpec> = serde_json::from_value(fixture["cron_scheduler_ticks"].clone())?;

    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        workflows_dir: None,
        inline_workflows: workflows,
        db_path: None,
        encryption_key: None,
        enable_cron_runner: false,
        ..ServerConfig::default()
    })?;
    let base = server.base_url();

    let mut total_triggered_live = 0usize;
    for (idx, tick) in ticks.iter().enumerate() {
        let dt = chrono::DateTime::parse_from_rfc3339(&tick.timestamp)?.with_timezone(&chrono::Utc);
        let report = if let Some(ref lr_str) = tick.last_run {
            let lr = chrono::DateTime::parse_from_rfc3339(lr_str)?.with_timezone(&chrono::Utc);
            server.run_cron_tick_with_misfire(lr, dt, tick.dry_run)?
        } else {
            server.run_cron_tick_at(dt, tick.dry_run)?
        };
        if report.triggered_workflows != tick.expected_triggered {
            server.shutdown();
            return Ok((
                false,
                idx,
                format!(
                    "cron tick {idx} ({}) mismatch: expected {:?}, got {:?}",
                    tick.timestamp, tick.expected_triggered, report.triggered_workflows
                ),
            ));
        }
        if tick.dry_run && !report.execution_ids.is_empty() {
            server.shutdown();
            return Ok((
                false,
                idx,
                format!("cron dry-run tick {idx} unexpectedly persisted executions"),
            ));
        }
        if !tick.dry_run {
            total_triggered_live += report.execution_ids.len();
        }
    }

    let execs_resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{base}/api/v1/executions"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let persisted_count = execs_resp
        .body_json
        .get("data")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    server.shutdown();

    if persisted_count != total_triggered_live {
        return Ok((
            false,
            persisted_count,
            format!(
                "expected {total_triggered_live} persisted cron executions, got {persisted_count}"
            ),
        ));
    }

    Ok((
        true,
        ticks.len(),
        format!(
            "{} deterministic cron tick(s) ({total_triggered_live} live + dry-run verified)",
            ticks.len()
        ),
    ))
}

fn eval_queue_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
    let wf_id = wf
        .id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "wf-queue".to_string());
    let concurrency = fixture["queue_scenario"]
        .get("max_concurrency")
        .and_then(Value::as_u64)
        .unwrap_or(2) as usize;

    let storage = Arc::new(Mutex::new(Storage::open_in_memory()?));
    let mut workflows = BTreeMap::new();
    workflows.insert(wf_id.clone(), wf);
    let queue = ExecutionQueue::start(
        Arc::clone(&storage),
        workflows,
        QueueConfig {
            max_concurrency: concurrency,
            max_queue_depth: 64,
        },
    )?;

    // 1. Run a batch of concurrent jobs that succeed
    let mut ok_ids = Vec::new();
    for i in 0..4usize {
        let mut opts = ExecutionOptions::default();

        if let Some(sc_val) = fixture.get("secrets_config") {
            let mut sc: SecretsConfig = serde_json::from_value(sc_val.clone())?;
            sc.http_security_policy.ssrf_protection = false;
            opts.secrets = Some(Arc::new(SecretsManager::new(sc)));
        }
        opts.vars.insert("fail_step".into(), Value::Bool(false));
        let eid = queue.enqueue(
            &wf_id,
            "queue",
            vec![json!({"id": i, "amount": 100 + i})],
            opts,
        )?;
        ok_ids.push(eid);
    }
    for eid in &ok_ids {
        let rec = queue.wait_for_execution(eid, Duration::from_secs(5))?;
        if rec.status != "success" {
            return Ok((
                false,
                0,
                format!(
                    "queue job {eid} expected status 'success', got '{}'",
                    rec.status
                ),
            ));
        }
    }

    // 2. Run a job that fails at a middle node (`CheckGate`), then retry from failed node!
    let mut fail_opts = ExecutionOptions::default();
    fail_opts.vars.insert("fail_step".into(), Value::Bool(true));
    let failed_id = queue.enqueue(
        &wf_id,
        "queue",
        vec![json!({"id": 99, "amount": 500})],
        fail_opts,
    )?;
    let failed_rec = queue.wait_for_execution(&failed_id, Duration::from_secs(5))?;
    if failed_rec.status != "error" {
        return Ok((
            false,
            0,
            format!(
                "expected failing job status 'error', got '{}'",
                failed_rec.status
            ),
        ));
    }
    let expected_failed_node = fixture["queue_scenario"]
        .get("expected_failed_node")
        .and_then(Value::as_str)
        .unwrap_or("GateStep");
    if failed_rec.failed_node.as_deref() != Some(expected_failed_node) {
        return Ok((
            false,
            0,
            format!(
                "expected failed_node '{expected_failed_node}', got {:?}",
                failed_rec.failed_node
            ),
        ));
    }

    // Retry from failed node with the transient flag cleared
    let mut retry_opts = ExecutionOptions::default();
    retry_opts
        .vars
        .insert("fail_step".into(), Value::Bool(false));
    let retry_id = queue.retry(&failed_id, Some(retry_opts))?;
    let retry_rec = queue.wait_for_execution(&retry_id, Duration::from_secs(5))?;
    if retry_rec.status != "success" {
        return Ok((
            false,
            0,
            format!(
                "retry job expected 'success', got '{}' (err={:?})",
                retry_rec.status, retry_rec.error_message
            ),
        ));
    }
    if retry_rec.parent_execution_id.as_deref() != Some(failed_id.as_str()) {
        return Ok((
            false,
            0,
            format!(
                "retry parent_execution_id mismatch: expected '{failed_id}', got {:?}",
                retry_rec.parent_execution_id
            ),
        ));
    }

    // Verify retry did NOT re-execute the upstream Prepare node (not in retry trace)
    let retry_trace_nodes: Vec<&str> = retry_rec
        .trace
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t.get("node_name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if retry_trace_nodes.contains(&"Prepare") || retry_trace_nodes.contains(&"Start") {
        return Ok((
            false,
            0,
            format!("retry unexpectedly re-executed upstream nodes: {retry_trace_nodes:?}"),
        ));
    }
    if !retry_trace_nodes.contains(&expected_failed_node) {
        return Ok((
            false,
            0,
            format!(
                "retry trace missing failed node '{expected_failed_node}': {retry_trace_nodes:?}"
            ),
        ));
    }

    // Verify final node output matches expected JSON
    if let Some(exp_final) = fixture["queue_scenario"].get("expected_retry_final_output") {
        let actual_final = retry_rec
            .node_outputs
            .get("Finalize")
            .cloned()
            .unwrap_or(Value::Null);
        if &actual_final != exp_final {
            return Ok((
                false,
                0,
                format!("retry Finalize output mismatch: expected {exp_final}, got {actual_final}"),
            ));
        }
    }

    queue.shutdown();
    Ok((
        true,
        ok_ids.len() + 2,
        format!(
            "{} concurrent jobs + failed-node retry ('{expected_failed_node}') verified",
            ok_ids.len()
        ),
    ))
}

fn eval_versioning_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let storage = Storage::open_in_memory()?;
    let scenario = &fixture["versioning_scenario"];
    let tenant = scenario
        .get("tenant_id")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let saves = scenario
        .get("saves")
        .and_then(Value::as_array)
        .ok_or("versioning_scenario missing 'saves' array")?;

    let mut wf_id = String::new();
    let mut versions = Vec::new();
    for (idx, save) in saves.iter().enumerate() {
        let wf: Workflow = serde_json::from_value(save["workflow"].clone())?;
        let author = save
            .get("author")
            .and_then(Value::as_str)
            .unwrap_or("alice");
        let message = save.get("message").and_then(Value::as_str).unwrap_or("");
        let deploy_dedupe = save
            .get("deploy_dedupe")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if deploy_dedupe {
            wf_id = storage.upsert_workflow_for_tenant(tenant, &wf)?;
        } else {
            let rev = storage.save_workflow_revision_for_tenant(tenant, &wf, author, message)?;
            wf_id = rev.workflow_id.clone();
            versions.push(rev.version);
            if let Some(exp_v) = save.get("expected_version").and_then(Value::as_u64) {
                if rev.version != exp_v {
                    return Ok((
                        false,
                        idx,
                        format!(
                            "save {idx} version mismatch: expected v{exp_v}, got v{}",
                            rev.version
                        ),
                    ));
                }
            }
        }
    }

    if let Some(exp_history_len) = scenario
        .get("expected_history_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
    {
        let hist = storage.list_workflow_revisions_for_tenant(tenant, &wf_id, 50)?;
        if hist.len() != exp_history_len {
            return Ok((
                false,
                hist.len(),
                format!(
                    "history count mismatch: expected {exp_history_len}, got {}",
                    hist.len()
                ),
            ));
        }
    }

    if let Some(diffs) = scenario.get("diffs").and_then(Value::as_array) {
        for (i, dspec) in diffs.iter().enumerate() {
            let from_v = dspec["from"].as_u64().ok_or("diff missing 'from'")?;
            let to_v = dspec["to"].as_u64().ok_or("diff missing 'to'")?;
            let diff = storage.diff_workflow_revisions_for_tenant(tenant, &wf_id, from_v, to_v)?;
            if let Some(exp_breaking) = dspec.get("expected_has_breaking").and_then(Value::as_bool)
            {
                if diff.has_breaking_changes != exp_breaking {
                    return Ok((
                        false,
                        i,
                        format!(
                            "diff v{from_v}->v{to_v} has_breaking_changes mismatch: expected {exp_breaking}, got {} (breaking={:?})",
                            diff.has_breaking_changes, diff.breaking_changes
                        ),
                    ));
                }
            }
            if let Some(exp_added) = dspec.get("expected_nodes_added").and_then(Value::as_array) {
                let actual: Vec<&str> = diff.nodes_added.iter().map(|n| n.name.as_str()).collect();
                let exp: Vec<&str> = exp_added.iter().filter_map(Value::as_str).collect();
                if actual != exp {
                    return Ok((
                        false,
                        i,
                        format!("diff nodes_added mismatch: expected {exp:?}, got {actual:?}"),
                    ));
                }
            }
            if let Some(exp_removed) = dspec
                .get("expected_nodes_removed")
                .and_then(Value::as_array)
            {
                let actual: Vec<&str> =
                    diff.nodes_removed.iter().map(|n| n.name.as_str()).collect();
                let exp: Vec<&str> = exp_removed.iter().filter_map(Value::as_str).collect();
                if actual != exp {
                    return Ok((
                        false,
                        i,
                        format!("diff nodes_removed mismatch: expected {exp:?}, got {actual:?}"),
                    ));
                }
            }
            if let Some(exp_mod) = dspec
                .get("expected_nodes_modified")
                .and_then(Value::as_array)
            {
                let actual: Vec<&str> = diff
                    .nodes_modified
                    .iter()
                    .map(|n| n.node_name.as_str())
                    .collect();
                let exp: Vec<&str> = exp_mod.iter().filter_map(Value::as_str).collect();
                if actual != exp {
                    return Ok((
                        false,
                        i,
                        format!("diff nodes_modified mismatch: expected {exp:?}, got {actual:?}"),
                    ));
                }
            }
            if let Some(exp_edges_add) = dspec
                .get("expected_edges_added_count")
                .and_then(Value::as_u64)
            {
                if diff.edges_added.len() as u64 != exp_edges_add {
                    return Ok((
                        false,
                        i,
                        format!(
                            "diff edges_added count mismatch: expected {exp_edges_add}, got {}",
                            diff.edges_added.len()
                        ),
                    ));
                }
            }
            if let Some(exp_edges_rem) = dspec
                .get("expected_edges_removed_count")
                .and_then(Value::as_u64)
            {
                if diff.edges_removed.len() as u64 != exp_edges_rem {
                    return Ok((
                        false,
                        i,
                        format!(
                            "diff edges_removed count mismatch: expected {exp_edges_rem}, got {}",
                            diff.edges_removed.len()
                        ),
                    ));
                }
            }
            if let Some(exp_kinds) = dspec
                .get("expected_breaking_kinds")
                .and_then(Value::as_array)
            {
                let actual_kinds: Vec<String> = diff
                    .breaking_changes
                    .iter()
                    .map(|b| {
                        serde_json::to_value(&b.kind)
                            .ok()
                            .and_then(|v| v.as_str().map(String::from))
                            .unwrap_or_default()
                    })
                    .collect();
                for need in exp_kinds.iter().filter_map(Value::as_str) {
                    if !actual_kinds.iter().any(|k| k == need) {
                        return Ok((
                            false,
                            i,
                            format!(
                                "diff v{from_v}->v{to_v} missing breaking kind '{need}', got {actual_kinds:?}"
                            ),
                        ));
                    }
                }
            }
        }
    }

    if let Some(rb) = scenario.get("rollback") {
        let target_v = rb["to"].as_u64().ok_or("rollback missing 'to'")?;
        let actor = rb.get("actor").and_then(Value::as_str).unwrap_or("ops");
        let reason = rb.get("reason").and_then(Value::as_str).unwrap_or("");
        let outcome =
            storage.rollback_workflow_for_tenant(tenant, &wf_id, target_v, actor, reason)?;
        if let Some(exp_new_v) = rb.get("expected_new_version").and_then(Value::as_u64) {
            if outcome.new_version != exp_new_v {
                return Ok((
                    false,
                    0,
                    format!(
                        "rollback new_version mismatch: expected v{exp_new_v}, got v{}",
                        outcome.new_version
                    ),
                ));
            }
        }
        let target_rev = storage
            .get_workflow_revision_for_tenant(tenant, &wf_id, target_v)?
            .ok_or("target revision missing")?;
        if outcome.sha256 != target_rev.sha256 {
            return Ok((
                false,
                0,
                "rollback restored sha256 did not match target revision sha256".into(),
            ));
        }
    }

    if let Some(exp_audit_len) = scenario
        .get("expected_audit_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
    {
        let audit = storage.list_workflow_audit_for_tenant(tenant, &wf_id, 50)?;
        if audit.len() != exp_audit_len {
            return Ok((
                false,
                audit.len(),
                format!(
                    "audit log count mismatch: expected {exp_audit_len}, got {}",
                    audit.len()
                ),
            ));
        }
    }

    Ok((
        true,
        saves.len(),
        format!(
            "{} revision save(s) + semantic diff/rollback/audit verified",
            saves.len()
        ),
    ))
}

fn eval_multi_run_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
    let runs = fixture["multi_run_scenario"]
        .get("runs")
        .and_then(Value::as_array)
        .ok_or("multi_run_scenario missing 'runs' array")?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_db = std::env::temp_dir().join(format!(
        "n8n-rs-multirun-{}-{}.db",
        std::process::id(),
        nanos
    ));
    let db_str = tmp_db.to_string_lossy().to_string();

    let mut total_nodes = 0usize;
    let outcome = (|| -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
        for (idx, run) in runs.iter().enumerate() {
            let mut opts = ExecutionOptions {
                sql_db_path: Some(db_str.clone()),
                ..ExecutionOptions::default()
            };
            if let Some(now_s) = run.get("now_override").and_then(Value::as_str) {
                let dt = chrono::DateTime::parse_from_rfc3339(now_s)?.with_timezone(&chrono::Utc);
                opts.now_override = Some(dt);
            }
            let items: Vec<Value> = serde_json::from_value(run["input_items"].clone())?;
            let expected: ExpectedAssertions = serde_json::from_value(run["expected"].clone())?;
            let res = execute_workflow_with_options(&wf, items, &opts)?;
            total_nodes += res.trace.len();
            if let Err(msg) = verify_assertions(&res, &expected, None) {
                return Ok((false, total_nodes, format!("run {idx}: {msg}")));
            }
        }
        Ok((
            true,
            total_nodes,
            format!("{} cross-execution SQLite WAL run(s) verified", runs.len()),
        ))
    })();

    let _ = fs::remove_file(&tmp_db);
    let _ = fs::remove_file(format!("{db_str}-wal"));
    let _ = fs::remove_file(format!("{db_str}-shm"));
    outcome
}

fn eval_debugger_scenario_fixture(
    mut fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let mock_server = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_reqs = fixture
            .get("mock_http_expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(routes.len());
        let server = spawn_mock_http_server(routes, expected_reqs)?;
        for key in ["workflow", "encrypted_credentials", "input_items"] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_SERVER_URL}}", &server.base_url);
            }
        }
        Some(server.handle)
    } else {
        None
    };

    let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
    let items: Vec<Value> = serde_json::from_value(fixture["input_items"].clone())?;
    let scenario = &fixture["debugger_scenario"];

    let mut opts = ExecutionOptions::default();

    if let Some(sc_val) = fixture.get("secrets_config") {
        let mut sc: SecretsConfig = serde_json::from_value(sc_val.clone())?;
        sc.http_security_policy.ssrf_protection = false;
        opts.secrets = Some(Arc::new(SecretsManager::new(sc)));
    }
    let mut zero_leak_secrets: Vec<String> = Vec::new();
    if let Some(cred_val) = fixture.get("encrypted_credentials") {
        let spec: FixtureEncryptedCredentials = serde_json::from_value(cred_val.clone())?;
        let cipher = CredentialCipher::from_passphrase(&spec.encryption_key)?;
        let st = Storage::open_in_memory()?;
        for item in &spec.items {
            st.save_credential(&cipher, &item.id, &item.name, &item.cred_type, &item.data)?;
        }
        opts.credentials = st.load_all_credentials(&cipher)?;
        zero_leak_secrets.extend(spec.assert_zero_leak_secrets);
    }
    if let Some(extra) = scenario
        .get("assert_zero_leak_secrets")
        .and_then(Value::as_array)
    {
        for s in extra.iter().filter_map(Value::as_str) {
            zero_leak_secrets.push(s.to_string());
        }
    }

    let breakpoints: BTreeSet<String> = scenario
        .get("breakpoints")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let stop_on_breakpoint = scenario
        .get("stop_on_breakpoint")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let dump_state = scenario
        .get("dump_state")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let trace_expressions = scenario
        .get("trace_expressions")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let report = debug_workflow(
        &wf,
        items,
        &opts,
        &DebugOptions {
            breakpoints,
            stop_on_breakpoint,
            dump_state,
            trace_expressions,
        },
    )?;

    if let Some(h) = mock_server {
        let _ = h.join();
    }

    if let Some(exp_completed) = scenario.get("expected_completed").and_then(Value::as_bool) {
        if report.completed != exp_completed {
            return Ok((
                false,
                report.steps.len(),
                format!(
                    "debugger completed mismatch: expected {exp_completed}, got {}",
                    report.completed
                ),
            ));
        }
    }
    if let Some(exp_stop) = scenario.get("expected_stopped_at") {
        let expected_opt = exp_stop.as_str();
        if report.stopped_at_breakpoint.as_deref() != expected_opt {
            return Ok((
                false,
                report.steps.len(),
                format!(
                    "debugger stopped_at mismatch: expected {expected_opt:?}, got {:?}",
                    report.stopped_at_breakpoint
                ),
            ));
        }
    }
    if let Some(exp_steps) = scenario
        .get("expected_step_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
    {
        if report.steps.len() != exp_steps {
            return Ok((
                false,
                report.steps.len(),
                format!(
                    "debugger step count mismatch: expected {exp_steps}, got {}",
                    report.steps.len()
                ),
            ));
        }
    }
    if let Some(absent) = scenario
        .get("expected_absent_nodes")
        .and_then(Value::as_array)
    {
        for name in absent.iter().filter_map(Value::as_str) {
            if report.node_outputs.contains_key(name)
                || report.steps.iter().any(|s| s.node_name == name)
            {
                return Ok((
                    false,
                    report.steps.len(),
                    format!("node '{name}' should not have executed after breakpoint stop"),
                ));
            }
        }
    }
    if let Some(exp_exprs) = scenario
        .get("expected_expression_results")
        .and_then(Value::as_array)
    {
        for check in exp_exprs {
            let node_name = check["node"].as_str().unwrap_or("");
            let expected_val = &check["result"];
            let matched = report.steps.iter().any(|s| {
                s.node_name == node_name
                    && s.expression_traces
                        .iter()
                        .any(|t| &t.result == expected_val)
            });
            if !matched {
                return Ok((
                    false,
                    report.steps.len(),
                    format!("missing expression trace result {expected_val} on node '{node_name}'"),
                ));
            }
        }
    }
    if let Some(exp_branches) = scenario
        .get("expected_branch_decisions")
        .and_then(Value::as_array)
    {
        for check in exp_branches {
            let node_name = check["node"].as_str().unwrap_or("");
            let label = check["branch_label"].as_str().unwrap_or("");
            let count = check["item_count"].as_u64().unwrap_or(0) as usize;
            let matched = report.steps.iter().any(|s| {
                s.node_name == node_name
                    && s.branch_decisions
                        .iter()
                        .any(|d| d.branch_label == label && d.item_count == count)
            });
            if !matched {
                return Ok((
                    false,
                    report.steps.len(),
                    format!(
                        "missing branch decision label='{label}' count={count} on node '{node_name}'"
                    ),
                ));
            }
        }
    }
    if let Some(exp_outputs) = scenario
        .get("expected_node_outputs")
        .and_then(Value::as_object)
    {
        for (node_name, exp_v) in exp_outputs {
            let exp_branches: Vec<Vec<Value>> = serde_json::from_value(exp_v.clone())?;
            let actual = report.node_outputs.get(node_name);
            if actual != Some(&exp_branches) {
                return Ok((
                    false,
                    report.steps.len(),
                    format!(
                        "debugger output mismatch on '{node_name}': expected {exp_branches:?}, got {actual:?}"
                    ),
                ));
            }
        }
    }
    if let Some(exp_errs) = scenario
        .get("expected_errors_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
    {
        if report.errors.len() != exp_errs {
            return Ok((
                false,
                report.steps.len(),
                format!(
                    "debugger errors count mismatch: expected {exp_errs}, got {}",
                    report.errors.len()
                ),
            ));
        }
    }

    let serialized = serde_json::to_string(&report)?;
    for sec in &zero_leak_secrets {
        if serialized.contains(sec.as_str()) {
            return Ok((
                false,
                report.steps.len(),
                format!("debugger report leaked forbidden secret '{sec}'"),
            ));
        }
    }

    Ok((
        true,
        report.steps.len(),
        format!(
            "debugger verified {} step(s) (stopped_at={:?}, zero-leak={})",
            report.steps.len(),
            report.stopped_at_breakpoint,
            zero_leak_secrets.len()
        ),
    ))
}

fn eval_profiler_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
    let items: Vec<Value> = serde_json::from_value(fixture["input_items"].clone())?;
    let scenario = &fixture["profiler_scenario"];
    let runs = scenario.get("runs").and_then(Value::as_u64).unwrap_or(5) as usize;

    let report = profile_workflow(&wf, &items, &ExecutionOptions::default(), runs)?;
    if report.runs != runs {
        return Ok((
            false,
            report.nodes.len(),
            format!(
                "profiler runs mismatch: expected {runs}, got {}",
                report.runs
            ),
        ));
    }
    if report.run_min_us > report.run_p50_us
        || report.run_p50_us > report.run_p95_us
        || report.run_p95_us > report.run_max_us
    {
        return Ok((
            false,
            report.nodes.len(),
            "profiler run percentiles violated min <= p50 <= p95 <= max".into(),
        ));
    }
    if report.flamegraph.len() != report.nodes.len() {
        return Ok((
            false,
            report.nodes.len(),
            "profiler flamegraph length did not match profiled node count".into(),
        ));
    }
    if let Some(exp_nodes) = scenario
        .get("expected_node_executions")
        .and_then(Value::as_object)
    {
        for (node_name, exp_exec_v) in exp_nodes {
            let exp_exec = exp_exec_v.as_u64().unwrap_or(0) as usize;
            let found = report.nodes.iter().find(|n| &n.node_name == node_name);
            let actual = found.map(|n| n.executions).unwrap_or(0);
            if actual != exp_exec {
                return Ok((
                    false,
                    report.nodes.len(),
                    format!(
                        "profiler node '{node_name}' executions mismatch: expected {exp_exec}, got {actual}"
                    ),
                ));
            }
            if let Some(n) = found {
                if n.min_us > n.p50_us || n.p50_us > n.p95_us || n.p95_us > n.max_us {
                    return Ok((
                        false,
                        report.nodes.len(),
                        format!("profiler node '{node_name}' percentiles out of order"),
                    ));
                }
            }
        }
    }
    if let Some(exp_items) = scenario
        .get("expected_total_items")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
    {
        if report.total_items_processed != exp_items {
            return Ok((
                false,
                report.nodes.len(),
                format!(
                    "profiler total_items_processed mismatch: expected {exp_items}, got {}",
                    report.total_items_processed
                ),
            ));
        }
    }
    Ok((
        true,
        report.nodes.len(),
        format!(
            "profiler verified {} runs across {} node(s) (p50={}us p95={}us max={}us)",
            report.runs,
            report.nodes.len(),
            report.run_p50_us,
            report.run_p95_us,
            report.run_max_us
        ),
    ))
}

fn eval_oauth2_scenario_fixture(
    mut fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let mock_server = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_reqs = fixture
            .get("mock_http_expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(routes.len());
        let server = spawn_mock_http_server(routes, expected_reqs)?;
        for key in ["workflow", "oauth2_scenario", "input_items"] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_SERVER_URL}}", &server.base_url);
            }
        }
        Some((server.captured, server.handle))
    } else {
        None
    };

    let scenario = fixture["oauth2_scenario"].clone();
    let enc_key = scenario
        .get("encryption_key")
        .and_then(Value::as_str)
        .unwrap_or("oauth2-fixture-key");
    let cipher = CredentialCipher::from_passphrase(enc_key)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_db = std::env::temp_dir().join(format!(
        "n8n-rs-oauth2-fix-{}-{}.db",
        std::process::id(),
        nanos
    ));
    let db_str = tmp_db.to_string_lossy().to_string();

    let outcome = (|| -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
        let storage = Storage::open(&tmp_db)?;
        let cred_items: Vec<FixtureCredentialSpec> =
            serde_json::from_value(scenario["credentials"].clone())?;
        for c in &cred_items {
            storage.save_credential(&cipher, &c.id, &c.name, &c.cred_type, &c.data)?;
        }
        let loaded_creds = storage.load_all_credentials(&cipher)?;
        drop(storage);

        let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
        let items: Vec<Value> = serde_json::from_value(fixture["input_items"].clone())?;
        let policy = if let Some(p_val) = scenario.get("http_security_policy") {
            serde_json::from_value(p_val.clone())?
        } else {
            HttpSecurityPolicy::strict_with_localhost()
        };

        let opts = ExecutionOptions {
            credentials: loaded_creds,
            credential_store_path: Some(db_str.clone()),
            credential_cipher: Some(cipher.clone()),
            http_security_policy: policy,
            ..ExecutionOptions::default()
        };

        let run_debug_too = scenario
            .get("also_verify_debug_dump")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut captured_strings: Vec<String> = Vec::new();
        let node_count;
        if run_debug_too {
            let dbg = debug_workflow(&wf, items, &opts, &DebugOptions::default())?;
            node_count = dbg.steps.len();
            if let Some(exp_out) = scenario
                .get("expected_node_outputs")
                .and_then(Value::as_object)
            {
                for (k, v) in exp_out {
                    let exp_b: Vec<Vec<Value>> = serde_json::from_value(v.clone())?;
                    if dbg.node_outputs.get(k) != Some(&exp_b) {
                        return Ok((
                            false,
                            node_count,
                            format!(
                                "oauth2 debug output mismatch on '{k}': expected {exp_b:?}, got {:?}",
                                dbg.node_outputs.get(k)
                            ),
                        ));
                    }
                }
            }
            captured_strings.push(serde_json::to_string(&dbg)?);
        } else {
            let expected: ExpectedAssertions = serde_json::from_value(fixture["expected"].clone())?;
            match execute_workflow_with_options(&wf, items, &opts) {
                Ok(res) => {
                    node_count = res.trace.len();
                    if let Err(msg) = verify_assertions(&res, &expected, None) {
                        return Ok((false, node_count, msg));
                    }
                    // Also persist execution to SQLite and assert zero-leak in SQLite row + FTS5!
                    let st = Storage::open(&tmp_db)?;
                    let eid = st.record_execution(
                        "wf-oauth2",
                        &wf.name,
                        "manual",
                        "2026-12-10T00:00:00Z",
                        "2026-12-10T00:00:01Z",
                        res.total_duration_us,
                        Ok(&res),
                    )?;
                    if let Some(rec) = st.get_execution(&eid)? {
                        captured_strings.push(serde_json::to_string(&rec)?);
                    }
                    captured_strings.push(serde_json::to_string(&res)?);
                }
                Err(e) => {
                    node_count = 0;
                    let es = e.to_string();
                    if let Some(ref needle) = expected.expect_error_contains {
                        if !es.contains(needle) {
                            return Ok((
                                false,
                                0,
                                format!("expected error containing '{needle}', got '{es}'"),
                            ));
                        }
                        captured_strings.push(es);
                    } else {
                        return Ok((false, 0, format!("unexpected oauth2 error: {es}")));
                    }
                }
            }
        }

        // Verify persisted rotated tokens in encrypted SQLite
        if let Some(exp_persisted) = scenario
            .get("expected_persisted_credential")
            .and_then(Value::as_object)
        {
            let st = Storage::open(&tmp_db)?;
            let reloaded = st.load_all_credentials(&cipher)?;
            let cid = exp_persisted
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let rec = reloaded
                .get(cid)
                .ok_or_else(|| format!("persisted credential '{cid}' missing"))?;
            if let Some(exp_at) = exp_persisted.get("access_token").and_then(Value::as_str) {
                if rec.data.get("access_token").and_then(Value::as_str) != Some(exp_at) {
                    return Ok((
                        false,
                        node_count,
                        format!(
                            "persisted access_token mismatch: expected '{exp_at}', got {:?}",
                            rec.data.get("access_token")
                        ),
                    ));
                }
            }
            if let Some(exp_rt) = exp_persisted.get("refresh_token").and_then(Value::as_str) {
                if rec.data.get("refresh_token").and_then(Value::as_str) != Some(exp_rt) {
                    return Ok((
                        false,
                        node_count,
                        format!(
                            "persisted refresh_token mismatch: expected '{exp_rt}', got {:?}",
                            rec.data.get("refresh_token")
                        ),
                    ));
                }
            }
        }

        // Verify zero secret leakage across ExecutionResult, DebugReport, SQLite execution row, and raw DB file!
        let raw_db = fs::read(&tmp_db).unwrap_or_default();
        let raw_db_text = String::from_utf8_lossy(&raw_db).into_owned();
        if let Some(secrets) = scenario
            .get("assert_zero_leak_secrets")
            .and_then(Value::as_array)
        {
            for sec in secrets.iter().filter_map(Value::as_str) {
                for blob in &captured_strings {
                    if blob.contains(sec) {
                        return Ok((
                            false,
                            node_count,
                            format!("OAuth2 secret '{sec}' leaked into execution/debug output"),
                        ));
                    }
                }
                if raw_db_text.contains(sec) {
                    return Ok((
                        false,
                        node_count,
                        format!("OAuth2 secret '{sec}' found plaintext in SQLite DB file"),
                    ));
                }
            }
        }

        Ok((
            true,
            node_count,
            format!("OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified ({node_count} node(s))"),
        ))
    })();

    if let Some((_cap, handle)) = mock_server {
        let _ = handle.join();
    }
    let _ = fs::remove_file(&tmp_db);
    let _ = fs::remove_file(format!("{db_str}-wal"));
    let _ = fs::remove_file(format!("{db_str}-shm"));
    outcome
}

fn eval_fts5_search_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let scenario = &fixture["fts5_search_scenario"];
    let storage = Storage::open_in_memory()?;

    let records = scenario["records"]
        .as_array()
        .ok_or("fts5_search_scenario missing 'records'")?;
    let mut executed = 0usize;
    for rec in records {
        let tenant = rec
            .get("tenant")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let wf_id = rec["workflow_id"].as_str().unwrap_or("wf");
        let wf_name = rec["workflow_name"].as_str().unwrap_or("Workflow");
        let trigger = rec
            .get("trigger_type")
            .and_then(Value::as_str)
            .unwrap_or("manual");
        if let Some(err_str) = rec.get("error_message").and_then(Value::as_str) {
            storage.record_execution_for_tenant(
                tenant,
                wf_id,
                wf_name,
                trigger,
                "2026-12-10T01:00:00Z",
                "2026-12-10T01:00:01Z",
                400,
                Err(err_str),
            )?;
            executed += 1;
        } else {
            let wf: Workflow = serde_json::from_value(rec["workflow"].clone())?;
            let items: Vec<Value> = serde_json::from_value(rec["input_items"].clone())?;
            let res = execute_workflow_with_options(&wf, items, &ExecutionOptions::default())?;
            executed += res.trace.len();
            storage.record_execution_for_tenant(
                tenant,
                wf_id,
                wf_name,
                trigger,
                "2026-12-10T01:00:00Z",
                "2026-12-10T01:00:01Z",
                res.total_duration_us,
                Ok(&res),
            )?;
        }
    }

    let queries = scenario["queries"]
        .as_array()
        .ok_or("fts5_search_scenario missing 'queries'")?;
    for (qi, q) in queries.iter().enumerate() {
        let tenant = q.get("tenant").and_then(Value::as_str).unwrap_or("default");
        let query_str = q["query"].as_str().unwrap_or("");
        let status = q.get("status").and_then(Value::as_str);
        let wf_id = q.get("workflow_id").and_then(Value::as_str);
        let limit = q.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
        let hits = storage.search_executions_for_tenant(tenant, query_str, status, wf_id, limit)?;
        if let Some(exp_count) = q.get("expected_count").and_then(Value::as_u64) {
            if hits.len() as u64 != exp_count {
                return Ok((
                    false,
                    executed,
                    format!(
                        "fts5 query {qi} ('{query_str}') count mismatch: expected {exp_count}, got {}",
                        hits.len()
                    ),
                ));
            }
        }
        if let Some(exp_wfs) = q.get("expected_workflow_ids").and_then(Value::as_array) {
            let actual_wfs: Vec<&str> = hits.iter().map(|h| h.workflow_id.as_str()).collect();
            let exp: Vec<&str> = exp_wfs.iter().filter_map(Value::as_str).collect();
            if actual_wfs != exp {
                return Ok((
                    false,
                    executed,
                    format!(
                        "fts5 query {qi} workflow_ids mismatch: expected {exp:?}, got {actual_wfs:?}"
                    ),
                ));
            }
        }
    }

    Ok((
        true,
        executed,
        format!(
            "FTS5 search verified {} query(ies) over {} persisted execution(s)",
            queries.len(),
            records.len()
        ),
    ))
}

fn resolve_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for part in path.split('.') {
        if let Some(arr) = cur.as_array() {
            let idx = part.parse::<usize>().ok()?;
            cur = arr.get(idx)?;
        } else {
            cur = cur.get(part)?;
        }
    }
    Some(cur)
}

fn eval_resilience_scenario_fixture(
    mut fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let mock_server = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_reqs = fixture
            .get("mock_http_expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(routes.len());
        let server = spawn_mock_http_server(routes, expected_reqs)?;
        for key in ["workflow", "workflows", "resilience_scenario"] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_SERVER_URL}}", &server.base_url);
            }
        }
        Some((server.captured, server.handle))
    } else {
        None
    };

    let scenario = fixture["resilience_scenario"].clone();
    let kind = scenario
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("circuit_breaker");

    let resilience = Arc::new(ResilienceController::new());
    if let Some(init_ms) = scenario.get("initial_clock_ms").and_then(Value::as_u64) {
        resilience.set_clock_ms(Some(init_ms));
    }

    if kind == "bulkhead_concurrent" {
        let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
        let threads = scenario
            .get("concurrent_threads")
            .and_then(Value::as_u64)
            .unwrap_or(4) as usize;
        let bulkhead_key = scenario
            .get("bulkhead_key")
            .and_then(Value::as_str)
            .unwrap_or("Work")
            .to_string();
        let barrier = Arc::new(std::sync::Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for i in 0..threads {
            let wf_c = wf.clone();
            let res_c = Arc::clone(&resilience);
            let bar_c = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                bar_c.wait();
                let opts = ExecutionOptions {
                    resilience: Some(res_c),
                    ..ExecutionOptions::default()
                };
                execute_workflow_with_options(&wf_c, vec![json!({"worker": i})], &opts)
            }));
        }
        let mut ok_count = 0usize;
        let mut rejected_count = 0usize;
        for h in handles {
            match h.join() {
                Ok(Ok(_)) => ok_count += 1,
                Ok(Err(e)) => {
                    if e.to_string().contains("bulkhead") {
                        rejected_count += 1;
                    }
                }
                Err(_) => return Ok((false, 0, "worker thread panicked".to_string())),
            }
        }
        if let Some((_, handle)) = mock_server {
            let _ = handle.join();
        }
        let snap = resilience
            .bulkheads
            .snapshot(&bulkhead_key)
            .ok_or_else(|| format!("missing bulkhead snapshot '{bulkhead_key}'"))?;
        if let Some(max_peak) = scenario.get("expected_peak_max").and_then(Value::as_u64) {
            if snap.peak_concurrent > max_peak as usize {
                return Ok((
                    false,
                    snap.peak_concurrent,
                    format!(
                        "bulkhead peak {} exceeded cap {}",
                        snap.peak_concurrent, max_peak
                    ),
                ));
            }
        }
        if snap.active != 0 {
            return Ok((
                false,
                snap.active,
                format!(
                    "bulkhead permit leak: active={} after completion",
                    snap.active
                ),
            ));
        }
        if let Some(min_rej) = scenario
            .get("expected_min_rejected")
            .and_then(Value::as_u64)
        {
            if rejected_count < min_rej as usize {
                return Ok((
                    false,
                    rejected_count,
                    format!("expected >= {min_rej} bulkhead rejections, got {rejected_count}"),
                ));
            }
        }
        if let Some(exp_ok) = scenario
            .get("expected_exact_succeeded")
            .and_then(Value::as_u64)
        {
            if ok_count != exp_ok as usize {
                return Ok((
                    false,
                    ok_count,
                    format!("expected {exp_ok} succeeded executions, got {ok_count}"),
                ));
            }
        }
        return Ok((
            true,
            threads,
            format!(
                "bulkhead '{}' verified (ok={}, rejected={}, peak={}, active=0)",
                bulkhead_key, ok_count, rejected_count, snap.peak_concurrent
            ),
        ));
    }

    if kind == "dlq_idempotent" {
        let storage = Storage::open_in_memory()?;
        let wf_fail: Workflow = serde_json::from_value(scenario["failing_workflow"].clone())?;
        let wf_fix: Workflow = serde_json::from_value(scenario["fixed_workflow"].clone())?;
        let wf_id = wf_fail
            .id
            .clone()
            .unwrap_or_else(|| "wf-dlq-idem".to_string());
        storage.upsert_workflow(&wf_fail)?;
        let input_items: Vec<Value> = scenario
            .get("input_items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_else(|| vec![json!({"orderId": "ORD-1"})]);
        let initial_runs = scenario
            .get("initial_fail_runs")
            .and_then(Value::as_u64)
            .unwrap_or(1) as usize;
        let mut last_snap = None;
        for _ in 0..initial_runs {
            let opts = ExecutionOptions {
                resilience: Some(Arc::clone(&resilience)),
                ..ExecutionOptions::default()
            };
            match execute_workflow_capturing_failure(&wf_fail, input_items.clone(), &opts) {
                Ok(_) => {
                    return Ok((false, 0, "expected failing workflow to fail".to_string()));
                }
                Err(snap) => last_snap = Some(snap),
            }
        }
        let snap = last_snap.ok_or("missing failure snapshot")?;
        let dlq_id = storage.record_dead_letter(
            "exec-init-fail",
            &wf_id,
            &wf_fail.name,
            "webhook",
            snap.failed_node.as_deref(),
            &snap.error.to_string(),
            &input_items,
            &snap.partial_outputs,
            &BTreeMap::new(),
        )?;

        if let Some(adv_ms) = scenario
            .get("advance_clock_before_replay_ms")
            .and_then(Value::as_u64)
        {
            resilience.advance_clock_ms(adv_ms);
        }
        storage.upsert_workflow(&wf_fix)?;
        let from_failed_node = scenario
            .get("from_failed_node")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let replay_opts = ExecutionOptions {
            resilience: Some(Arc::clone(&resilience)),
            ..ExecutionOptions::default()
        };
        let first = storage.replay_dead_letter(&dlq_id, None, &replay_opts, from_failed_node)?;
        if first.status != "replayed" || first.replay_count != 1 || first.already_replayed {
            return Ok((false, 0, format!("first DLQ replay unexpected: {first:?}")));
        }
        let second = storage.replay_dead_letter(&dlq_id, None, &replay_opts, from_failed_node)?;
        if second.status != "already_replayed"
            || !second.already_replayed
            || second.replay_count != 1
            || second.execution_id != first.execution_id
            || second.result.is_some()
        {
            return Ok((
                false,
                0,
                format!("second DLQ replay violated idempotency: {second:?}"),
            ));
        }

        let purged = storage.purge_dead_letters(Some("replayed"), None, None)?;
        if purged != 1 {
            return Ok((
                false,
                purged,
                format!("expected purge_dead_letters to remove 1 entry, removed {purged}"),
            ));
        }
        let remaining = storage.list_dead_letters(None, None, 50)?;
        if !remaining.is_empty() {
            return Ok((
                false,
                remaining.len(),
                "expected empty DLQ after purge".to_string(),
            ));
        }

        if let Some((captured_http, handle)) = mock_server {
            let _ = handle.join();
            if let Some(exp_http) = scenario
                .get("expected_mock_http_count")
                .and_then(Value::as_u64)
            {
                let actual = captured_http.lock().map(|g| g.len()).unwrap_or(0);
                if actual != exp_http as usize {
                    return Ok((
                        false,
                        actual,
                        format!("expected exact mock HTTP count {exp_http}, got {actual}"),
                    ));
                }
            }
        }
        return Ok((
            true,
            2,
            "persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified"
                .to_string(),
        ));
    }

    // Default: deterministic sequential circuit breaker / bulkhead run steps
    let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
    let steps = scenario["steps"]
        .as_array()
        .ok_or("resilience_scenario missing 'steps' array")?;

    for (idx, step) in steps.iter().enumerate() {
        if let Some(adv_ms) = step.get("advance_ms").and_then(Value::as_u64) {
            resilience.advance_clock_ms(adv_ms);
        }
        let items: Vec<Value> = step
            .get("input_items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_else(|| vec![json!({"step": idx})]);
        let mut opts = ExecutionOptions {
            resilience: Some(Arc::clone(&resilience)),
            ..ExecutionOptions::default()
        };
        if let Some(vmap) = step.get("vars").and_then(Value::as_object) {
            for (k, v) in vmap {
                opts.vars.insert(k.clone(), v.clone());
            }
        }
        let res = execute_workflow_with_options(&wf, items, &opts);
        let expect_error = step
            .get("expect_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        match (expect_error, res) {
            (true, Ok(_)) => {
                return Ok((false, idx, format!("step {idx} expected error, got Ok")));
            }
            (true, Err(e)) => {
                let err_s = e.to_string();
                if let Some(needle) = step.get("expect_error_contains").and_then(Value::as_str) {
                    if !err_s.contains(needle) {
                        return Ok((
                            false,
                            idx,
                            format!("step {idx} error '{err_s}' missing '{needle}'"),
                        ));
                    }
                }
            }
            (false, Err(e)) => {
                return Ok((false, idx, format!("step {idx} failed unexpectedly: {e}")));
            }
            (false, Ok(exec_res)) => {
                if let Some(exp_node_outputs) =
                    step.get("expected_node_outputs").and_then(Value::as_object)
                {
                    for (node_name, exp_val) in exp_node_outputs {
                        let got = exec_res
                            .node_outputs
                            .get(node_name)
                            .and_then(|b| b.first())
                            .cloned()
                            .unwrap_or_default();
                        if Value::Array(got.clone()) != *exp_val {
                            return Ok((
                                false,
                                idx,
                                format!(
                                    "step {idx} node '{node_name}' output mismatch: expected {exp_val}, got {}",
                                    Value::Array(got)
                                ),
                            ));
                        }
                    }
                }
            }
        }
        if let Some(cb_checks) = step.get("expected_circuits").and_then(Value::as_object) {
            for (cb_key, check_obj) in cb_checks {
                let snap = resilience
                    .circuits
                    .snapshot(cb_key)
                    .ok_or_else(|| format!("step {idx} missing circuit snapshot '{cb_key}'"))?;
                if let Some(exp_state) = check_obj.get("state").and_then(Value::as_str) {
                    if snap.state.as_str() != exp_state {
                        return Ok((
                            false,
                            idx,
                            format!(
                                "step {idx} circuit '{cb_key}' state expected '{exp_state}', got '{}'",
                                snap.state.as_str()
                            ),
                        ));
                    }
                }
                if let Some(exp_sc) = check_obj.get("short_circuited").and_then(Value::as_u64) {
                    if snap.total_short_circuited != exp_sc {
                        return Ok((
                            false,
                            idx,
                            format!(
                                "step {idx} circuit '{cb_key}' short_circuited expected {exp_sc}, got {}",
                                snap.total_short_circuited
                            ),
                        ));
                    }
                }
            }
        }
    }

    if let Some((captured_http, handle)) = mock_server {
        let _ = handle.join();
        if let Some(exp_http) = scenario
            .get("expected_mock_http_count")
            .and_then(Value::as_u64)
        {
            let actual = captured_http.lock().map(|g| g.len()).unwrap_or(0);
            if actual != exp_http as usize {
                return Ok((
                    false,
                    actual,
                    format!("expected exact mock HTTP count {exp_http}, got {actual}"),
                ));
            }
        }
    }

    Ok((
        true,
        steps.len(),
        format!(
            "resilience scenario verified across {} step(s)",
            steps.len()
        ),
    ))
}

fn eval_secrets_rotation_scenario_fixture(
    mut fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    // Optional Vault / AWS Secrets Manager live mock HTTP server (with optional SigV4 verification!)
    let mut mock_hits_arc: Option<Arc<Mutex<usize>>> = None;
    let mock_handle = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_reqs = fixture
            .get("mock_http_expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(routes.len());
        let server = spawn_mock_http_server(routes, expected_reqs)?;
        for key in ["secrets_rotation_scenario", "secrets_config"] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_SERVER_URL}}", &server.base_url);
            }
        }
        Some((server.captured, server.handle))
    } else if let Some(aws_mock) = fixture.get("mock_aws_secrets") {
        let akid = aws_mock["access_key_id"]
            .as_str()
            .unwrap_or("DEMOAKID")
            .to_string();
        let skey = aws_mock["secret_access_key"]
            .as_str()
            .unwrap_or("DEMOSECRET")
            .to_string();
        let secrets_map: BTreeMap<String, Value> =
            serde_json::from_value(aws_mock["secrets"].clone())?;
        let expected_reqs = aws_mock
            .get("expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(1);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let base_url = format!("http://127.0.0.1:{port}");
        let hits = Arc::new(Mutex::new(0usize));
        let hits_bg = Arc::clone(&hits);
        mock_hits_arc = Some(hits);
        let h = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_secs(15);
            for _ in 0..expected_reqs {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((s, _)) => {
                            let _ = s.set_nonblocking(false);
                            break s;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                return;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return,
                    }
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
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
                            for l in head.split("\r\n") {
                                if let Some((k, v)) = l.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        clen = v.trim().parse::<usize>().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(p) = hend {
                        if raw.len() >= p + 4 + clen {
                            break;
                        }
                    }
                }
                let p = hend.unwrap_or(raw.len());
                let head = String::from_utf8_lossy(&raw[..p]).to_string();
                let body = String::from_utf8_lossy(&raw[(p + 4).min(raw.len())..]).to_string();
                let mut lines = head.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("POST");
                let path = parts.next().unwrap_or("/");
                let mut hdrs = BTreeMap::new();
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                if let Ok(mut g) = hits_bg.lock() {
                    *g += 1;
                }
                let target_ok = hdrs.get("x-amz-target").map(String::as_str)
                    == Some("secretsmanager.GetSecretValue");
                let sig_ok = verify_aws_v4_authorization(
                    method,
                    path,
                    &[],
                    &hdrs,
                    body.as_bytes(),
                    &akid,
                    &skey,
                )
                .unwrap_or(false);
                let (st, resp_body) = if !target_ok || !sig_ok {
                    (
                        403,
                        json!({"__type": "InvalidSignatureException"}).to_string(),
                    )
                } else {
                    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    let sid = parsed.get("SecretId").and_then(Value::as_str).unwrap_or("");
                    match secrets_map.get(sid) {
                        Some(v) => (200, v.to_string()),
                        None => (
                            404,
                            json!({"__type": "ResourceNotFoundException"}).to_string(),
                        ),
                    }
                };
                let reason = if st == 200 { "OK" } else { "Error" };
                let resp = format!(
                    "HTTP/1.1 {st} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        for key in ["secrets_rotation_scenario", "secrets_config"] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_AWS_SECRETS_URL}}", &base_url);
            }
        }
        Some((Arc::new(Mutex::new(Vec::new())), h))
    } else {
        None
    };

    let scen = &fixture["secrets_rotation_scenario"];
    let mut checks = 0usize;

    // 1. Optional SecretsManager TTL cache & provider resolution assertions
    if let Some(sc_val) = fixture.get("secrets_config") {
        let mut sc: SecretsConfig = serde_json::from_value(sc_val.clone())?;
        sc.http_security_policy.ssrf_protection = false;
        let mgr = SecretsManager::new(sc);
        mgr.set_clock_ms(Some(1_000_000));
        if let Some(lookups) = scen.get("lookups").and_then(Value::as_array) {
            for (i, lk) in lookups.iter().enumerate() {
                if let Some(adv) = lk.get("advance_ms").and_then(Value::as_u64) {
                    mgr.advance_clock_ms(adv);
                }
                let prov = lk["provider"].as_str().unwrap_or("");
                let key = lk["key"].as_str().unwrap_or("");
                let res = mgr.resolve(prov, key);
                if let Some(exp_err) = lk.get("expect_error_contains").and_then(Value::as_str) {
                    match res {
                        Ok(v) => {
                            return Ok((
                                false,
                                checks,
                                format!("lookup {i} expected error '{exp_err}', got {v}"),
                            ));
                        }
                        Err(e) if !e.to_string().contains(exp_err) => {
                            return Ok((
                                false,
                                checks,
                                format!("lookup {i} error '{e}' did not contain '{exp_err}'"),
                            ));
                        }
                        Err(_) => {}
                    }
                } else {
                    let val = res?;
                    if let Some(exp_v) = lk.get("expected_value") {
                        if &val != exp_v {
                            return Ok((
                                false,
                                checks,
                                format!("lookup {i} ({prov}.{key}) mismatch: expected {exp_v}, got {val}"),
                            ));
                        }
                    }
                }
                checks += 1;
            }
        }
        let stats = mgr.stats();
        if let Some(eh) = scen.get("expected_cache_hits").and_then(Value::as_u64) {
            if stats.hits != eh {
                return Ok((
                    false,
                    checks,
                    format!("cache hits mismatch: expected {eh}, got {}", stats.hits),
                ));
            }
        }
        if let Some(em) = scen.get("expected_cache_misses").and_then(Value::as_u64) {
            if stats.misses != em {
                return Ok((
                    false,
                    checks,
                    format!("cache misses mismatch: expected {em}, got {}", stats.misses),
                ));
            }
        }
        if let Some(ep) = scen.get("expected_provider_calls").and_then(Value::as_u64) {
            if stats.provider_calls != ep {
                return Ok((
                    false,
                    checks,
                    format!(
                        "provider_calls mismatch: expected {ep}, got {}",
                        stats.provider_calls
                    ),
                ));
            }
        }
        if let Some(ee) = scen.get("expected_evictions").and_then(Value::as_u64) {
            if stats.expired_evictions != ee {
                return Ok((
                    false,
                    checks,
                    format!(
                        "expired_evictions mismatch: expected {ee}, got {}",
                        stats.expired_evictions
                    ),
                ));
            }
        }
        if let Some(sample) = scen.get("redact_sample").and_then(Value::as_str) {
            let cleaned = mgr.redact_str(sample);
            if let Some(forbid) = scen
                .get("assert_redacted_secrets")
                .and_then(Value::as_array)
            {
                for s in forbid.iter().filter_map(Value::as_str) {
                    if cleaned.contains(s) {
                        return Ok((
                            false,
                            checks,
                            format!("redacted sample leaked secret '{s}'"),
                        ));
                    }
                }
            }
            checks += 1;
        }
    }

    // 2. Optional SQLite atomic key rotation & wrong-key rollback assertions
    if let Some(rot) = scen.get("key_rotation") {
        let storage = Storage::open_in_memory()?;
        let old_key = rot["old_key"].as_str().unwrap_or("");
        let new_key = rot["new_key"].as_str().unwrap_or("");
        let old_c = CredentialCipher::from_passphrase(old_key)?;
        let new_c = CredentialCipher::from_passphrase(new_key)?;
        let creds = rot["credentials"]
            .as_array()
            .ok_or("key_rotation missing credentials array")?;
        for c in creds {
            let tid = c
                .get("tenant_id")
                .and_then(Value::as_str)
                .unwrap_or("default");
            storage.save_credential_for_tenant(
                tid,
                &old_c,
                c["id"].as_str().unwrap_or("c"),
                c["name"].as_str().unwrap_or("n"),
                c["cred_type"].as_str().unwrap_or("httpBearerAuth"),
                &c["data"],
            )?;
        }
        let mut snapshots = Vec::new();
        for c in creds {
            let tid = c
                .get("tenant_id")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let id = c["id"].as_str().unwrap_or("c");
            snapshots.push((
                tid.to_string(),
                id.to_string(),
                storage.raw_credential_ciphertext_for_tenant(tid, id)?,
            ));
        }

        if let Some(wrong_key) = rot.get("wrong_old_key").and_then(Value::as_str) {
            let wrong_c = CredentialCipher::from_passphrase(wrong_key)?;
            if storage.rotate_credentials_atomic(&wrong_c, &new_c).is_ok() {
                return Ok((false, checks, "wrong old key unexpectedly succeeded".into()));
            }
            for (tid, id, before) in &snapshots {
                let after = storage.raw_credential_ciphertext_for_tenant(tid, id)?;
                if &after != before {
                    return Ok((
                        false,
                        checks,
                        format!("rollback failed: ciphertext changed for {tid}/{id}"),
                    ));
                }
            }
            checks += 1;
        }

        let report = storage.rotate_credentials_atomic(&old_c, &new_c)?;
        if report.rotated_count != creds.len() || !report.verified {
            return Ok((
                false,
                checks,
                format!("rotation report mismatch: {report:?}"),
            ));
        }
        for (i, c) in creds.iter().enumerate() {
            let tid = c
                .get("tenant_id")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let id = c["id"].as_str().unwrap_or("c");
            if storage.load_credential_for_tenant(tid, &old_c, id).is_ok() {
                return Ok((
                    false,
                    checks,
                    format!("old key still decrypted {tid}/{id} after rotation"),
                ));
            }
            let loaded = storage
                .load_credential_for_tenant(tid, &new_c, id)?
                .ok_or("missing credential after rotation")?;
            if loaded.data != c["data"] {
                return Ok((
                    false,
                    checks,
                    format!("decrypted data mismatch after rotation for {tid}/{id}"),
                ));
            }
            let after_raw = storage.raw_credential_ciphertext_for_tenant(tid, id)?;
            if after_raw == snapshots[i].2 {
                return Ok((
                    false,
                    checks,
                    format!("nonce/ciphertext unchanged after rotation for {tid}/{id}"),
                ));
            }
        }
        checks += creds.len();
    }

    if let Some((_cap, h)) = mock_handle {
        let _ = h.join();
    }
    if let Some(hm) = mock_hits_arc {
        if let Some(exp_hits) = fixture
            .get("mock_aws_secrets")
            .and_then(|m| m.get("expected_count"))
            .and_then(Value::as_u64)
        {
            let got = hm.lock().map(|g| *g).unwrap_or(0) as u64;
            if got != exp_hits {
                return Ok((
                    false,
                    checks,
                    format!("mock AWS SigV4 server expected {exp_hits} calls, got {got}"),
                ));
            }
        }
    }

    Ok((
        true,
        checks,
        format!("{checks} external-secrets / atomic key-rotation assertion(s) verified"),
    ))
}

fn eval_schedule_engine_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let scen = &fixture["schedule_engine_scenario"];
    let cases = scen
        .get("cases")
        .and_then(Value::as_array)
        .ok_or("schedule_engine_scenario missing 'cases' array")?;

    let mut verified = 0usize;
    for (idx, c) in cases.iter().enumerate() {
        let cron_str = c["cron"].as_str().unwrap_or("");
        let tz_str = c.get("timezone").and_then(Value::as_str).unwrap_or("UTC");

        if let Some(exp_err) = c.get("expect_error_contains").and_then(Value::as_str) {
            let res = CronSchedule::parse(cron_str).and_then(|_| ScheduleTimezone::parse(tz_str));
            match res {
                Ok(_) => {
                    return Ok((
                        false,
                        idx,
                        format!("schedule case {idx} expected error '{exp_err}', got Ok"),
                    ));
                }
                Err(e) if !e.to_string().contains(exp_err) => {
                    return Ok((
                        false,
                        idx,
                        format!("schedule case {idx} error '{e}' did not contain '{exp_err}'"),
                    ));
                }
                Err(_) => {
                    verified += 1;
                    continue;
                }
            }
        }

        let sched = CronSchedule::parse(cron_str)?;
        let tz = ScheduleTimezone::parse(tz_str)?;

        if let Some(from_str) = c.get("from").and_then(Value::as_str) {
            let from_dt =
                chrono::DateTime::parse_from_rfc3339(from_str)?.with_timezone(&chrono::Utc);
            let count = c.get("count").and_then(Value::as_u64).unwrap_or(3) as usize;
            let occs = sched.next_n(from_dt, count, &tz)?;

            if let Some(exp_utc) = c.get("expected_utc").and_then(Value::as_array) {
                let actual: Vec<&str> = occs.iter().map(|o| o.utc_rfc3339.as_str()).collect();
                let exp: Vec<&str> = exp_utc.iter().filter_map(Value::as_str).collect();
                if actual != exp {
                    return Ok((
                        false,
                        idx,
                        format!(
                            "schedule case {idx} UTC mismatch: expected {exp:?}, got {actual:?}"
                        ),
                    ));
                }
            }
            if let Some(exp_local) = c.get("expected_local").and_then(Value::as_array) {
                let actual: Vec<&str> = occs.iter().map(|o| o.local_rfc3339.as_str()).collect();
                let exp: Vec<&str> = exp_local.iter().filter_map(Value::as_str).collect();
                if actual != exp {
                    return Ok((
                        false,
                        idx,
                        format!(
                            "schedule case {idx} local mismatch: expected {exp:?}, got {actual:?}"
                        ),
                    ));
                }
            }
            if let Some(exp_adj) = c
                .get("expected_first_dst_adjusted")
                .and_then(Value::as_bool)
            {
                let got_adj = occs.first().map(|o| o.dst_adjusted).unwrap_or(false);
                if got_adj != exp_adj {
                    return Ok((
                        false,
                        idx,
                        format!(
                            "schedule case {idx} dst_adjusted mismatch: expected {exp_adj}, got {got_adj}"
                        ),
                    ));
                }
            }
        }

        if let Some(mf) = c.get("misfire") {
            let last_dt =
                chrono::DateTime::parse_from_rfc3339(mf["last_run"].as_str().unwrap_or(""))?
                    .with_timezone(&chrono::Utc);
            let now_dt = chrono::DateTime::parse_from_rfc3339(mf["now"].as_str().unwrap_or(""))?
                .with_timezone(&chrono::Utc);
            let pol_str = mf["policy"].as_str().unwrap_or("skip");
            let max_cu = mf
                .get("max_catch_up")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let pol = MisfirePolicy::parse(pol_str, max_cu)?;
            let dec = sched.evaluate_misfire_window(&tz, last_dt, now_dt, pol)?;

            if let Some(em) = mf.get("expected_missed_total").and_then(Value::as_u64) {
                if dec.missed_total as u64 != em {
                    return Ok((
                        false,
                        idx,
                        format!(
                            "misfire case {idx} missed_total mismatch: expected {em}, got {}",
                            dec.missed_total
                        ),
                    ));
                }
            }
            if let Some(es) = mf.get("expected_skipped").and_then(Value::as_u64) {
                if dec.skipped_count as u64 != es {
                    return Ok((
                        false,
                        idx,
                        format!(
                            "misfire case {idx} skipped mismatch: expected {es}, got {}",
                            dec.skipped_count
                        ),
                    ));
                }
            }
            if let Some(ef) = mf.get("expected_fire_utc").and_then(Value::as_array) {
                let actual: Vec<&str> =
                    dec.to_fire.iter().map(|o| o.utc_rfc3339.as_str()).collect();
                let exp: Vec<&str> = ef.iter().filter_map(Value::as_str).collect();
                if actual != exp {
                    return Ok((
                        false,
                        idx,
                        format!(
                            "misfire case {idx} to_fire mismatch: expected {exp:?}, got {actual:?}"
                        ),
                    ));
                }
            }
        }
        verified += 1;
    }

    Ok((
        true,
        verified,
        format!("{verified} DST-aware cron schedule & misfire case(s) verified"),
    ))
}

fn eval_lint_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let scen = &fixture["lint_scenario"];
    let cases = scen["cases"]
        .as_array()
        .ok_or("lint_scenario missing 'cases' array")?;

    // Assemble synthetic secret test vectors dynamically so zero forbidden literals live in fixtures
    let synth_gh = format!("{}{}SyntheticTok998877", "gh", "p_");
    let synth_live = format!("{}{}SyntheticKey554433", "sk_", "live_");
    let synth_iam = format!("{}{}EXAMPLE123456789", "AK", "IA");
    let synth_hook = format!(
        "https://{}{}/T00000/B00000/SynthHookSecret88",
        "hooks.example.test", "/services"
    );
    let synth_secrets = [
        ("{{SYNTH_GH_TOKEN}}", synth_gh.as_str()),
        ("{{SYNTH_LIVE_KEY}}", synth_live.as_str()),
        ("{{SYNTH_IAM_KEY}}", synth_iam.as_str()),
        ("{{SYNTH_WEBHOOK_URL}}", synth_hook.as_str()),
    ];

    let mut verified = 0usize;
    for (idx, case) in cases.iter().enumerate() {
        let mut wf_val = case["workflow"].clone();
        let mut injected_secrets: Vec<String> = Vec::new();
        for (placeholder, actual) in &synth_secrets {
            let before = serde_json::to_string(&wf_val).unwrap_or_default();
            if before.contains(placeholder) {
                replace_placeholder(&mut wf_val, placeholder, actual);
                injected_secrets.push((*actual).to_string());
            }
        }
        if let Some(extra_redacts) = case
            .get("assert_redacted_secrets")
            .and_then(Value::as_array)
        {
            for s in extra_redacts.iter().filter_map(Value::as_str) {
                injected_secrets.push(s.to_string());
            }
        }

        let raw_json = serde_json::to_string_pretty(&wf_val)?;
        let opts: LintOptions = case
            .get("options")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()?
            .unwrap_or_default();

        let report = lint_workflow_json(&raw_json, &opts)?;
        let sarif = report.to_sarif_json(
            case.get("artifact_uri")
                .and_then(Value::as_str)
                .unwrap_or("workflows/sample.json"),
        );

        // Validate OASIS SARIF 2.1.0 schema envelope invariants on EVERY case
        if sarif["$schema"] != json!(SARIF_2_1_0_SCHEMA)
            || sarif["version"] != json!(SARIF_2_1_0_VERSION)
            || sarif["runs"][0]["tool"]["driver"]["name"] != json!("n8n-rs")
        {
            return Ok((
                false,
                idx,
                format!("lint case {idx} invalid SARIF 2.1.0 envelope"),
            ));
        }
        let rules_len = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0);
        let results_arr = sarif["runs"][0]["results"]
            .as_array()
            .ok_or("SARIF runs[0].results missing")?;
        if results_arr.len() != report.findings.len() {
            return Ok((
                false,
                idx,
                format!(
                    "lint case {idx} SARIF results count {} != report findings {}",
                    results_arr.len(),
                    report.findings.len()
                ),
            ));
        }
        for res_item in results_arr {
            let ridx = res_item["ruleIndex"].as_u64().unwrap_or(u64::MAX) as usize;
            let start_line = res_item["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .unwrap_or(0);
            let fp = res_item["partialFingerprints"]["primaryLocationLineHash"]
                .as_str()
                .unwrap_or("");
            if ridx >= rules_len || start_line < 1 || fp.len() < 16 {
                return Ok((
                    false,
                    idx,
                    format!("lint case {idx} malformed SARIF result metadata: {res_item}"),
                ));
            }
        }

        // Strict zero-leak check across BOTH JSON report and SARIF 2.1.0 output
        let report_str = serde_json::to_string(&report)?;
        let sarif_str = serde_json::to_string(&sarif)?;
        for sec in &injected_secrets {
            if report_str.contains(sec) || sarif_str.contains(sec) {
                return Ok((
                    false,
                    idx,
                    format!("lint case {idx} leaked secret literal into lint/SARIF output"),
                ));
            }
        }

        if let Some(exp_valid) = case.get("expected_valid").and_then(Value::as_bool) {
            if report.valid != exp_valid {
                return Ok((
                    false,
                    idx,
                    format!(
                        "lint case {idx} valid mismatch: expected {exp_valid}, got {} (findings: {:?})",
                        report.valid, report.summary_by_rule
                    ),
                ));
            }
        }
        if let Some(exp_errs) = case.get("expected_error_count").and_then(Value::as_u64) {
            if report.error_count != exp_errs as usize {
                return Ok((
                    false,
                    idx,
                    format!(
                        "lint case {idx} error_count mismatch: expected {exp_errs}, got {} ({:?})",
                        report.error_count, report.summary_by_rule
                    ),
                ));
            }
        }
        if let Some(exp_warns) = case.get("expected_warning_count").and_then(Value::as_u64) {
            if report.warning_count != exp_warns as usize {
                return Ok((
                    false,
                    idx,
                    format!(
                        "lint case {idx} warning_count mismatch: expected {exp_warns}, got {} ({:?})",
                        report.warning_count, report.summary_by_rule
                    ),
                ));
            }
        }
        if let Some(exp_rules) = case.get("expected_rules").and_then(Value::as_array) {
            let actual_rules: BTreeSet<&str> =
                report.findings.iter().map(|f| f.rule_id.as_str()).collect();
            let expected_set: BTreeSet<&str> = exp_rules.iter().filter_map(Value::as_str).collect();
            if actual_rules != expected_set {
                return Ok((
                    false,
                    idx,
                    format!(
                        "lint case {idx} rule set mismatch: expected {expected_set:?}, got {actual_rules:?}"
                    ),
                ));
            }
        }
        if let Some(exp_rule_counts) = case.get("expected_rule_counts").and_then(Value::as_object) {
            for (rid, cnt_val) in exp_rule_counts {
                let exp_c = cnt_val.as_u64().unwrap_or(0) as usize;
                let act_c = report.summary_by_rule.get(rid).copied().unwrap_or(0);
                if act_c != exp_c {
                    return Ok((
                        false,
                        idx,
                        format!(
                            "lint case {idx} rule '{rid}' count mismatch: expected {exp_c}, got {act_c}"
                        ),
                    ));
                }
            }
        }
        verified += 1;
    }

    // Optional execution of a verified clean workflow after lint gate passes
    if let Some(exec_wf_val) = scen.get("execute_clean_workflow") {
        let mut wf_val = exec_wf_val.clone();
        let mock_srv = if let Some(routes_val) = fixture.get("mock_http") {
            let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
            let expected_n = fixture
                .get("mock_http_expected_count")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(routes.len());
            let srv = spawn_mock_http_server(routes, expected_n)?;
            replace_placeholder(&mut wf_val, "{{MOCK_SERVER_URL}}", &srv.base_url);
            Some(srv.handle)
        } else {
            None
        };
        let lint_opts = LintOptions {
            allowed_hosts: BTreeSet::from(["127.0.0.1".to_string()]),
            ..LintOptions::default()
        };
        let clean_raw = serde_json::to_string_pretty(&wf_val)?;
        let clean_rep = lint_workflow_json(&clean_raw, &lint_opts)?;
        if !clean_rep.valid || clean_rep.warning_count > 0 {
            return Ok((
                false,
                verified,
                format!(
                    "remediated workflow failed strict lint gate: {:?}",
                    clean_rep.findings
                ),
            ));
        }
        let wf: Workflow = serde_json::from_value(wf_val)?;
        let input_items: Vec<Value> = scen
            .get("input_items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_else(|| vec![json!({})]);
        let res = execute_workflow_with_options(&wf, input_items, &ExecutionOptions::default())?;
        if let Some(h) = mock_srv {
            let _ = h.join();
        }
        if let Some(exp_val) = scen.get("expected_execution") {
            let exp: ExpectedAssertions = serde_json::from_value(exp_val.clone())?;
            if let Err(msg) = verify_assertions(&res, &exp, None) {
                return Ok((false, verified, msg));
            }
        }
        verified += 1;
    }

    Ok((
        true,
        verified,
        format!("{verified} SARIF 2.1.0 workflow security & reliability lint case(s) verified"),
    ))
}

struct TempDbGuard {
    path: PathBuf,
}

impl TempDbGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("n8n_rs_{prefix}_{pid}_{nanos}.db"));
        Self { path }
    }
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let wal = PathBuf::from(format!("{}-wal", self.path.display()));
        let shm = PathBuf::from(format!("{}-shm", self.path.display()));
        let _ = fs::remove_file(wal);
        let _ = fs::remove_file(shm);
    }
}

fn eval_cluster_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let scen = fixture
        .get("cluster_scenario")
        .ok_or("missing cluster_scenario")?;
    let mode = scen
        .get("mode")
        .and_then(Value::as_str)
        .ok_or("missing cluster_scenario.mode")?;
    let wf: Workflow = if let Some(wf_val) = fixture.get("workflow") {
        serde_json::from_value(wf_val.clone())?
    } else {
        serde_json::from_value(json!({
            "id": "wf-cluster-default",
            "name": "Cluster Worker Workflow",
            "active": true,
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "Enrich",
                    "type": "n8n-nodes-base.set",
                    "parameters": {
                        "assignments": {
                            "assignments": [
                                { "name": "processed", "value": true, "type": "boolean" },
                                { "name": "jobSeq", "value": "={{ $json.seq }}", "type": "number" }
                            ]
                        }
                    }
                }
            ],
            "connections": { "Start": { "main": [[{ "node": "Enrich", "type": "main", "index": 0 }]] } }
        }))?
    };

    match mode {
        "sql_invariants_and_atomic_claim" => {
            verify_lock_free_sql_invariants()?;
            let store = SqliteClusterStore::open_in_memory()?;
            let mut req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 1})], 3)?;
            req.job_id = Some("job-atomic-1".to_string());
            let queued = store.enqueue(req, 1_000)?;
            if queued.status != "queued" || queued.lease_version != 0 {
                return Ok((
                    false,
                    1,
                    format!("unexpected queued state: {:?}", queued.status),
                ));
            }
            let claimed = store
                .claim_next("worker-alpha", 1_010, 5_000)?
                .ok_or("expected atomic claim to return job")?;
            if claimed.status != "leased"
                || claimed.worker_id.as_deref() != Some("worker-alpha")
                || claimed.lease_version != 1
                || claimed.attempt != 1
                || claimed.lease_expires_at_ms != 6_010
            {
                return Ok((
                    false,
                    1,
                    format!("unexpected claimed record: {:?}", claimed),
                ));
            }
            // Second competing worker sees empty queue (zero double claim!)
            if store.claim_next("worker-beta", 1_020, 5_000)?.is_some() {
                return Ok((
                    false,
                    2,
                    "competing worker double-claimed an active lease".into(),
                ));
            }
            let done = store.complete_job(
                &claimed.job_id,
                "worker-alpha",
                claimed.lease_token.as_deref().unwrap_or(""),
                claimed.lease_version,
                1_050,
                "exec-1",
                &json!({"ok": true}),
            )?;
            if done != CompleteOutcome::Completed {
                return Ok((false, 3, format!("expected Completed, got {:?}", done)));
            }
            let stats = store.stats(1_060)?;
            if stats.completed != 1 || stats.queued != 0 || stats.leased_active != 0 {
                return Ok((false, 4, format!("unexpected stats: {:?}", stats)));
            }
            Ok((
                true,
                4,
                "lock-free SQL invariants & atomic claim/complete verified".into(),
            ))
        }
        "concurrent_multi_worker" => {
            let worker_count = scen
                .get("worker_count")
                .and_then(Value::as_u64)
                .unwrap_or(6) as usize;
            let job_count = scen.get("job_count").and_then(Value::as_u64).unwrap_or(24) as usize;
            let db_guard = TempDbGuard::new("cluster_multi");
            let seed_store = SqliteClusterStore::open(&db_guard.path)?;
            let now = now_unix_ms();
            for i in 0..job_count {
                let mut req =
                    EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": i + 1})], 3)?;
                req.job_id = Some(format!("job-conc-{i:03}"));
                seed_store.enqueue(req, now)?;
            }
            let mut stores: Vec<(String, Arc<dyn ClusterQueueStore>)> =
                Vec::with_capacity(worker_count);
            for w in 0..worker_count {
                let st = Arc::new(SqliteClusterStore::open(&db_guard.path)?);
                stores.push((format!("worker-{w}"), st));
            }
            let reports = run_competing_cluster_workers(
                stores,
                10_000,
                2_000,
                ExecutionOptions::default(),
                None,
                Duration::from_secs(15),
            )?;
            let owners = verify_zero_double_execution(&reports, job_count)?;
            let stats = seed_store.stats(now_unix_ms())?;
            if stats.completed != job_count as u64 || owners.len() != job_count {
                return Ok((
                    false,
                    job_count,
                    format!(
                        "stats mismatch: completed={} expected={job_count}",
                        stats.completed
                    ),
                ));
            }
            Ok((
                true,
                job_count,
                format!(
                    "{worker_count} competing workers completed {job_count} jobs with 0 double-executions"
                ),
            ))
        }
        "heartbeat_renewal_and_expiry" => {
            let store = SqliteClusterStore::open_in_memory()?;
            let req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 1})], 3)?;
            let queued = store.enqueue(req, 10_000)?;
            let claimed = store
                .claim_next("worker-hb", 10_000, 1_000)?
                .ok_or("claim failed")?;
            let tok = claimed.lease_token.as_deref().unwrap_or("");
            // Renew at t=10_500 -> extends to 11_500
            let r1 = store.renew_lease(
                &queued.job_id,
                "worker-hb",
                tok,
                claimed.lease_version,
                10_500,
                1_000,
            )?;
            if r1
                != (HeartbeatOutcome::Renewed {
                    lease_expires_at_ms: 11_500,
                })
            {
                return Ok((false, 1, format!("unexpected r1: {:?}", r1)));
            }
            // At t=11_200 (past original 11_000, before renewed 11_500), rival cannot steal
            if store.claim_next("worker-rival", 11_200, 1_000)?.is_some() {
                return Ok((false, 2, "rival stole renewed lease prematurely".into()));
            }
            // After expiry at t=11_600, stale renewal MUST return LostLease
            let r2 = store.renew_lease(
                &queued.job_id,
                "worker-hb",
                tok,
                claimed.lease_version,
                11_600,
                1_000,
            )?;
            if r2 != HeartbeatOutcome::LostLease {
                return Ok((
                    false,
                    3,
                    format!("expected LostLease after expiry, got {:?}", r2),
                ));
            }
            Ok((
                true,
                3,
                "lease heartbeat renewal & expiry fencing verified".into(),
            ))
        }
        "dead_worker_takeover" => {
            let store = SqliteClusterStore::open_in_memory()?;
            let req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 42})], 3)?;
            let queued = store.enqueue(req, 20_000)?;
            // Dead worker claims with 500ms TTL and crashes
            let dead = store
                .claim_next("worker-dead", 20_000, 500)?
                .ok_or("dead claim failed")?;
            // Before expiry: healthy worker gets None
            if store.claim_next("worker-live", 20_499, 5_000)?.is_some() {
                return Ok((false, 1, "premature takeover before lease expiry".into()));
            }
            // After expiry (t=20_501 > 20_500): healthy worker atomically takes over
            let taken = store
                .claim_next("worker-live", 20_501, 5_000)?
                .ok_or("expected takeover after lease expiry")?;
            if taken.job_id != dead.job_id
                || taken.worker_id.as_deref() != Some("worker-live")
                || taken.takeover_count != 1
                || taken.attempt != 2
                || taken.lease_version != 2
                || taken.lease_token == dead.lease_token
            {
                return Ok((false, 2, format!("invalid takeover metadata: {:?}", taken)));
            }
            let done = store.complete_job(
                &queued.job_id,
                "worker-live",
                taken.lease_token.as_deref().unwrap_or(""),
                taken.lease_version,
                20_600,
                "exec-takeover-1",
                &json!({"recoveredBy": "worker-live"}),
            )?;
            if done != CompleteOutcome::Completed {
                return Ok((false, 3, format!("takeover complete failed: {:?}", done)));
            }
            let stats = store.stats(20_700)?;
            if stats.total_takeovers != 1 || stats.completed != 1 {
                return Ok((false, 4, format!("stats mismatch: {:?}", stats)));
            }
            Ok((true, 4, "dead-worker lease-expiry takeover verified".into()))
        }
        "zombie_fencing_rejected" => {
            let store = SqliteClusterStore::open_in_memory()?;
            let req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 7})], 3)?;
            let queued = store.enqueue(req, 30_000)?;
            let zombie = store
                .claim_next("worker-zombie", 30_000, 200)?
                .ok_or("zombie claim failed")?;
            let zombie_tok = zombie.lease_token.clone().unwrap_or_default();
            // Worker B takes over after expiry
            let live = store
                .claim_next("worker-healthy", 30_300, 5_000)?
                .ok_or("healthy takeover failed")?;
            let live_tok = live.lease_token.clone().unwrap_or_default();
            // Zombie wakes up & attempts heartbeat + completion -> both MUST be rejected!
            let z_hb = store.renew_lease(
                &queued.job_id,
                "worker-zombie",
                &zombie_tok,
                zombie.lease_version,
                30_350,
                5_000,
            )?;
            if z_hb != HeartbeatOutcome::LostLease {
                return Ok((false, 1, "zombie heartbeat unexpectedly succeeded".into()));
            }
            let z_done = store.complete_job(
                &queued.job_id,
                "worker-zombie",
                &zombie_tok,
                zombie.lease_version,
                30_360,
                "exec-zombie",
                &json!({"corrupted": true}),
            )?;
            if !matches!(z_done, CompleteOutcome::StaleLease { .. }) {
                return Ok((
                    false,
                    2,
                    format!("zombie completion not fenced: {:?}", z_done),
                ));
            }
            // Healthy worker completes cleanly
            let l_done = store.complete_job(
                &queued.job_id,
                "worker-healthy",
                &live_tok,
                live.lease_version,
                30_400,
                "exec-healthy",
                &json!({"authoritative": true}),
            )?;
            if l_done != CompleteOutcome::Completed {
                return Ok((false, 3, format!("healthy completion failed: {:?}", l_done)));
            }
            // Late zombie complete AFTER healthy completion is also StaleLease
            let z_late = store.complete_job(
                &queued.job_id,
                "worker-zombie",
                &zombie_tok,
                zombie.lease_version,
                30_450,
                "exec-zombie-late",
                &json!({"corrupted": true}),
            )?;
            if !matches!(z_late, CompleteOutcome::StaleLease { .. }) {
                return Ok((false, 4, "late zombie completion not rejected".into()));
            }
            let final_job = store.get_job(&queued.job_id)?.ok_or("job missing")?;
            if final_job.execution_id.as_deref() != Some("exec-healthy")
                || final_job.result_json != Some(json!({"authoritative": true}))
            {
                return Ok((
                    false,
                    5,
                    format!("authoritative result overwritten: {:?}", final_job),
                ));
            }
            Ok((
                true,
                5,
                "zombie worker stale-lease fencing strictly verified".into(),
            ))
        }
        "idempotent_complete_and_dedupe" => {
            let store = SqliteClusterStore::open_in_memory()?;
            let mut req1 = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 1})], 3)?;
            req1.tenant_id = "tenant-a".to_string();
            req1.dedupe_key = Some("order-999".to_string());
            let j1 = store.enqueue(req1.clone(), 40_000)?;
            let j2 = store.enqueue(req1, 40_010)?;
            if j1.job_id != j2.job_id {
                return Ok((false, 1, "dedupe_key created duplicate job".into()));
            }
            // Different tenant with same dedupe_key creates distinct job
            let mut req_b = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 2})], 3)?;
            req_b.tenant_id = "tenant-b".to_string();
            req_b.dedupe_key = Some("order-999".to_string());
            let jb = store.enqueue(req_b, 40_020)?;
            if jb.job_id == j1.job_id {
                return Ok((false, 2, "dedupe_key collided across tenants".into()));
            }
            let claimed = store
                .claim_next("worker-idem", 40_030, 5_000)?
                .ok_or("claim failed")?;
            let tok = claimed.lease_token.as_deref().unwrap_or("");
            let c1 = store.complete_job(
                &claimed.job_id,
                "worker-idem",
                tok,
                claimed.lease_version,
                40_040,
                "exec-idem-1",
                &json!({"ok": 1}),
            )?;
            let c2 = store.complete_job(
                &claimed.job_id,
                "worker-idem",
                tok,
                claimed.lease_version,
                40_050,
                "exec-idem-1",
                &json!({"ok": 1}),
            )?;
            if c1 != CompleteOutcome::Completed || c2 != CompleteOutcome::AlreadyCompletedIdempotent
            {
                return Ok((
                    false,
                    3,
                    format!("idempotent complete mismatch: c1={:?} c2={:?}", c1, c2),
                ));
            }
            Ok((
                true,
                3,
                "idempotent completion & tenant-scoped dedupe enqueue verified".into(),
            ))
        }
        "priority_and_delayed_available_at" => {
            let store = SqliteClusterStore::open_in_memory()?;
            let mut low = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 1})], 3)?;
            low.job_id = Some("job-low".into());
            low.priority = 1;
            let mut high = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 2})], 3)?;
            high.job_id = Some("job-high".into());
            high.priority = 10;
            let mut delayed = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 3})], 3)?;
            delayed.job_id = Some("job-delayed".into());
            delayed.priority = 100;
            delayed.available_at_ms = Some(55_000);

            store.enqueue(low, 50_000)?;
            store.enqueue(high, 50_001)?;
            store.enqueue(delayed, 50_002)?;

            // At t=50_100: high claims first (delayed isn't available yet), then low, then None
            let first = store
                .claim_next("w1", 50_100, 5_000)?
                .ok_or("first claim failed")?;
            let second = store
                .claim_next("w1", 50_101, 5_000)?
                .ok_or("second claim failed")?;
            let third_early = store.claim_next("w1", 50_102, 5_000)?;
            let third_due = store
                .claim_next("w1", 55_000, 5_000)?
                .ok_or("delayed claim failed")?;

            if first.job_id != "job-high"
                || second.job_id != "job-low"
                || third_early.is_some()
                || third_due.job_id != "job-delayed"
            {
                return Ok((
                    false,
                    4,
                    format!(
                        "priority/delay order mismatch: {}, {}, {:?}, {}",
                        first.job_id, second.job_id, third_early, third_due.job_id
                    ),
                ));
            }
            Ok((
                true,
                4,
                "priority ordering & delayed available_at scheduling verified".into(),
            ))
        }
        "retry_backoff_and_dead_letter" => {
            let store = SqliteClusterStore::open_in_memory()?;
            let mut req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 1})], 2)?;
            req.job_id = Some("job-flaky".into());
            store.enqueue(req, 60_000)?;

            let c1 = store.claim_next("w1", 60_000, 5_000)?.ok_or("c1 failed")?;
            let f1 = store.fail_job(
                &c1.job_id,
                "w1",
                c1.lease_token.as_deref().unwrap_or(""),
                c1.lease_version,
                60_100,
                "transient error",
                500,
            )?;
            if !matches!(
                f1,
                FailOutcome::RequeuedForRetry {
                    attempt: 1,
                    max_attempts: 2,
                    available_at_ms: 60_600
                }
            ) {
                return Ok((
                    false,
                    1,
                    format!("expected requeue with backoff, got {:?}", f1),
                ));
            }
            // Too early before backoff
            if store.claim_next("w2", 60_500, 5_000)?.is_some() {
                return Ok((false, 2, "claimed job before retry backoff elapsed".into()));
            }
            let c2 = store.claim_next("w2", 60_600, 5_000)?.ok_or("c2 failed")?;
            let f2 = store.fail_job(
                &c2.job_id,
                "w2",
                c2.lease_token.as_deref().unwrap_or(""),
                c2.lease_version,
                60_700,
                "permanent error",
                500,
            )?;
            if f2
                != (FailOutcome::DeadLettered {
                    attempt: 2,
                    max_attempts: 2,
                })
            {
                return Ok((false, 3, format!("expected DeadLettered, got {:?}", f2)));
            }
            if store.claim_next("w3", 70_000, 5_000)?.is_some() {
                return Ok((false, 4, "dead-lettered job was re-claimed".into()));
            }
            Ok((
                true,
                4,
                "cluster retry backoff & max_attempts dead-letter verified".into(),
            ))
        }
        "reap_and_cancel" => {
            let store = SqliteClusterStore::open_in_memory()?;
            let mut j_exhaust = EnqueueClusterJob::from_workflow(&wf, vec![json!({})], 1)?;
            j_exhaust.job_id = Some("job-exhaust".into());
            let mut j_cancel = EnqueueClusterJob::from_workflow(&wf, vec![json!({})], 3)?;
            j_cancel.job_id = Some("job-cancel".into());
            store.enqueue(j_exhaust, 70_000)?;
            store.enqueue(j_cancel, 70_001)?;

            let claimed = store
                .claim_next("w-crash", 70_010, 100)?
                .ok_or("claim failed")?;
            if claimed.job_id != "job-exhaust" {
                return Ok((
                    false,
                    1,
                    format!("expected job-exhaust, got {}", claimed.job_id),
                ));
            }
            // Cannot cancel leased job
            if store.cancel_job("job-exhaust", 70_020)? {
                return Ok((false, 2, "leased job was unexpectedly canceled".into()));
            }
            // Can cancel queued job
            if !store.cancel_job("job-cancel", 70_020)? {
                return Ok((false, 3, "queued job cancel returned false".into()));
            }
            // Reap expired lease that already hit max_attempts=1
            let reaped = store.reap_exhausted_leases(70_500)?;
            if reaped != vec!["job-exhaust".to_string()] {
                return Ok((false, 4, format!("unexpected reaped list: {:?}", reaped)));
            }
            let stats = store.stats(70_600)?;
            if stats.dead_letter != 1 || stats.canceled != 1 {
                return Ok((false, 5, format!("unexpected stats: {:?}", stats)));
            }
            Ok((
                true,
                5,
                "exhausted-lease reaper & atomic queued cancel verified".into(),
            ))
        }
        "worker_heartbeat_and_otlp_consumer" => {
            let store = Arc::new(SqliteClusterStore::open_in_memory()?);
            let parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
            let mut req = EnqueueClusterJob::from_workflow(&wf, vec![json!({"seq": 99})], 3)?;
            req.job_id = Some("job-hb-otlp".into());
            req.traceparent = Some(parent_tp.to_string());
            store.enqueue(req, now_unix_ms())?;

            let collector = Arc::new(TraceCollector::new("n8n-rs-cluster-worker"));
            let runner = ClusterWorkerRunner::new(
                store.clone(),
                ClusterWorkerConfig {
                    worker_id: "worker-hb-live".to_string(),
                    lease_ttl_ms: 250,
                    heartbeat_interval_ms: 40,
                    poll_interval_ms: 10,
                    retry_backoff_ms: 0,
                    disable_heartbeat: false,
                    base_options: ExecutionOptions::default(),
                    trace_collector: Some(Arc::clone(&collector)),
                },
            );
            let outcome = runner.process_one_job_with_hook(|_| {
                thread::sleep(Duration::from_millis(130));
            })?;
            match outcome {
                WorkerJobOutcome::Completed {
                    heartbeats_renewed, ..
                } if heartbeats_renewed >= 1 => {}
                other => {
                    return Ok((
                        false,
                        1,
                        format!(
                            "expected Completed with >=1 heartbeat renewal, got {:?}",
                            other
                        ),
                    ));
                }
            }
            let otlp = collector.export_otlp_json();
            let val = validate_otlp_span_tree(&otlp, Some("00f067aa0ba902b7"));
            if !val.valid || val.distinct_trace_ids != vec!["4bf92f3577b34da6a3ce929d0e0e4736"] {
                return Ok((false, 2, format!("invalid cluster OTLP tree: {:?}", val)));
            }
            Ok((
                true,
                val.total_spans,
                format!(
                    "worker background heartbeat & OTLP consumer trace ({} spans) verified",
                    val.total_spans
                ),
            ))
        }
        other => Err(format!("unsupported cluster_scenario.mode '{other}'").into()),
    }
}

fn eval_telemetry_scenario_fixture(
    mut fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let mode = fixture
        .get("telemetry_scenario")
        .and_then(|s| s.get("mode"))
        .and_then(Value::as_str)
        .ok_or("missing telemetry_scenario.mode")?
        .to_string();

    match mode.as_str() {
        "w3c_traceparent_parse" => {
            let scen = fixture
                .get("telemetry_scenario")
                .ok_or("missing telemetry_scenario")?;
            let valid_cases = scen
                .get("valid_cases")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let invalid_cases = scen
                .get("invalid_cases")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut checked = 0usize;
            for c in &valid_cases {
                let raw = c.get("header").and_then(Value::as_str).unwrap_or("");
                let parsed = parse_traceparent(raw)?;
                if let Some(exp_tid) = c.get("trace_id").and_then(Value::as_str) {
                    if parsed.trace_id != exp_tid {
                        return Ok((false, checked, format!("trace_id mismatch for '{raw}'")));
                    }
                }
                if let Some(exp_sid) = c.get("span_id").and_then(Value::as_str) {
                    if parsed.span_id != exp_sid {
                        return Ok((false, checked, format!("span_id mismatch for '{raw}'")));
                    }
                }
                if let Some(exp_sampled) = c.get("sampled").and_then(Value::as_bool) {
                    if parsed.is_sampled() != exp_sampled {
                        return Ok((false, checked, format!("sampled flag mismatch for '{raw}'")));
                    }
                }
                let formatted = format_traceparent(&parsed);
                let reparsed = parse_traceparent(&formatted)?;
                if reparsed.trace_id != parsed.trace_id || reparsed.span_id != parsed.span_id {
                    return Ok((false, checked, "traceparent round-trip mismatch".into()));
                }
                checked += 1;
            }
            for raw_val in &invalid_cases {
                let raw = raw_val.as_str().unwrap_or("");
                if parse_traceparent(raw).is_ok() {
                    return Ok((
                        false,
                        checked,
                        format!("invalid traceparent unexpectedly accepted: '{raw}'"),
                    ));
                }
                checked += 1;
            }
            Ok((
                true,
                checked,
                format!("{checked} W3C traceparent parse/reject case(s) verified"),
            ))
        }
        "workflow_span_tree" => {
            let mock_srv = if let Some(routes_val) = fixture.get("mock_http") {
                let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
                let expected_n = fixture
                    .get("mock_http_expected_count")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(routes.len());
                let srv = spawn_mock_http_server(routes, expected_n)?;
                for key in [
                    "workflow",
                    "sub_workflows",
                    "error_workflows",
                    "secrets_config",
                    "telemetry_scenario",
                ] {
                    if let Some(v) = fixture.get_mut(key) {
                        replace_placeholder(v, "{{MOCK_SERVER_URL}}", &srv.base_url);
                    }
                }
                Some((srv.captured, srv.handle))
            } else {
                None
            };

            let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
            let items: Vec<Value> = fixture
                .get("input_items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_else(|| vec![json!({})]);
            let collector = Arc::new(TraceCollector::new("n8n-rs-parity"));
            let mut opts = ExecutionOptions {
                trace_collector: Some(Arc::clone(&collector)),
                ..ExecutionOptions::default()
            };

            if let Some(subs) = fixture.get("sub_workflows").and_then(Value::as_object) {
                for (k, v) in subs {
                    let sw: Workflow = serde_json::from_value(v.clone())?;
                    opts.sub_workflows.insert(k.clone(), sw);
                }
            }
            if let Some(errs) = fixture.get("error_workflows").and_then(Value::as_object) {
                for (k, v) in errs {
                    let ew: Workflow = serde_json::from_value(v.clone())?;
                    opts.error_workflows.insert(k.clone(), ew);
                }
            }
            let mut zero_leak_secrets: Vec<String> = Vec::new();
            if let Some(cred_val) = fixture.get("encrypted_credentials") {
                let spec: FixtureEncryptedCredentials = serde_json::from_value(cred_val.clone())?;
                let cipher = CredentialCipher::from_passphrase(&spec.encryption_key)?;
                let st = Storage::open_in_memory()?;
                for item in &spec.items {
                    st.save_credential(&cipher, &item.id, &item.name, &item.cred_type, &item.data)?;
                }
                opts.credentials = st.load_all_credentials(&cipher)?;
                zero_leak_secrets.extend(spec.assert_zero_leak_secrets);
            }
            if let Some(sec_val) = fixture.get("secrets_config") {
                let cfg: SecretsConfig = serde_json::from_value(sec_val.clone())?;
                opts.secrets = Some(Arc::new(SecretsManager::new(cfg)));
            }

            let scen = fixture
                .get("telemetry_scenario")
                .ok_or("missing telemetry_scenario")?;
            let incoming_tp = scen
                .get("incoming_traceparent")
                .and_then(Value::as_str)
                .map(String::from);
            let incoming_ts = scen
                .get("incoming_tracestate")
                .and_then(Value::as_str)
                .map(String::from);
            let expected_ext_parent = if let Some(ref tp) = incoming_tp {
                let mut ctx = parse_traceparent(tp)?;
                ctx.tracestate = incoming_ts;
                let pid = ctx.span_id.clone();
                opts.trace_context = Some(ctx);
                Some(pid)
            } else {
                None
            };
            if let Some(extra_leaks) = scen
                .get("assert_zero_leak_secrets")
                .and_then(Value::as_array)
            {
                for v in extra_leaks {
                    if let Some(s) = v.as_str() {
                        zero_leak_secrets.push(s.to_string());
                    }
                }
            }

            let expect_exec_error = scen
                .get("expect_exec_error")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exec_res = execute_workflow_with_options(&wf, items, &opts);
            if expect_exec_error && exec_res.is_ok() {
                return Ok((
                    false,
                    0,
                    "expected workflow execution error, but succeeded".into(),
                ));
            }
            if !expect_exec_error {
                let _ = exec_res?;
            }

            let captured_reqs = if let Some((cap, h)) = mock_srv {
                let _ = h.join();
                let g = cap.lock().map_err(|_| "mock lock poisoned")?;
                g.clone()
            } else {
                Vec::new()
            };

            let otlp = collector.export_otlp_json();
            let validation = validate_otlp_span_tree(&otlp, expected_ext_parent.as_deref());
            if !validation.valid {
                return Ok((
                    false,
                    validation.total_spans,
                    format!("OTLP span tree validation failed: {:?}", validation.errors),
                ));
            }
            if let Some(min_spans) = scen.get("min_spans").and_then(Value::as_u64) {
                if validation.total_spans < min_spans as usize {
                    return Ok((
                        false,
                        validation.total_spans,
                        format!(
                            "expected >= {min_spans} spans, got {}",
                            validation.total_spans
                        ),
                    ));
                }
            }
            if let Some(min_links) = scen.get("min_child_links").and_then(Value::as_u64) {
                if validation.child_links_verified < min_links as usize {
                    return Ok((
                        false,
                        validation.total_spans,
                        format!(
                            "expected >= {min_links} parent-child links, got {}",
                            validation.child_links_verified
                        ),
                    ));
                }
            }
            if validation.distinct_trace_ids.len() != 1 {
                return Ok((
                    false,
                    validation.total_spans,
                    format!(
                        "expected exactly 1 shared traceId, got {:?}",
                        validation.distinct_trace_ids
                    ),
                ));
            }
            let shared_trace_id = validation
                .distinct_trace_ids
                .first()
                .cloned()
                .unwrap_or_default();
            if let Some(exp_tid) = scen.get("expected_trace_id").and_then(Value::as_str) {
                if shared_trace_id != exp_tid {
                    return Ok((
                        false,
                        validation.total_spans,
                        format!("traceId mismatch: expected {exp_tid}, got {shared_trace_id}"),
                    ));
                }
            }

            let spans_list = collector.all_spans();
            if let Some(req_names) = scen
                .get("expected_span_names_contains")
                .and_then(Value::as_array)
            {
                for rn in req_names {
                    let needle = rn.as_str().unwrap_or("");
                    if !spans_list.iter().any(|s| s.name.contains(needle)) {
                        return Ok((
                            false,
                            validation.total_spans,
                            format!("missing expected span name containing '{needle}'"),
                        ));
                    }
                }
            }
            if scen
                .get("require_error_span")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && !spans_list
                    .iter()
                    .any(|s| s.status_code == n8n_rs_core::OtlpStatusCode::Error)
            {
                return Ok((
                    false,
                    validation.total_spans,
                    "expected at least one STATUS_CODE_ERROR span".into(),
                ));
            }
            if scen
                .get("verify_mock_http_traceparent")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                if captured_reqs.is_empty() {
                    return Ok((false, 0, "expected mock HTTP server requests".into()));
                }
                for req in &captured_reqs {
                    let tp_line = req
                        .raw_head
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("traceparent:"))
                        .and_then(|l| l.split_once(':'))
                        .map(|(_, v)| v.trim());
                    let Some(tp_val) = tp_line else {
                        return Ok((
                            false,
                            validation.total_spans,
                            "outgoing HTTP request missing traceparent header".into(),
                        ));
                    };
                    let parsed_out = parse_traceparent(tp_val)?;
                    if parsed_out.trace_id != shared_trace_id {
                        return Ok((
                            false,
                            validation.total_spans,
                            format!(
                                "outgoing HTTP traceId {} != workflow traceId {}",
                                parsed_out.trace_id, shared_trace_id
                            ),
                        ));
                    }
                    if !spans_list.iter().any(|s| s.span_id == parsed_out.span_id) {
                        return Ok((
                            false,
                            validation.total_spans,
                            format!(
                                "outgoing HTTP spanId '{}' not found in OTLP client spans",
                                parsed_out.span_id
                            ),
                        ));
                    }
                }
            }

            let otlp_str = serde_json::to_string(&otlp)?;
            for sec in &zero_leak_secrets {
                if !sec.is_empty() && otlp_str.contains(sec.as_str()) {
                    return Ok((
                        false,
                        validation.total_spans,
                        "secret material leaked into OTLP/JSON span export!".into(),
                    ));
                }
            }
            Ok((
                true,
                validation.total_spans,
                format!(
                    "OTLP/JSON resourceSpans ({} spans, {} parent-child links) verified",
                    validation.total_spans, validation.child_links_verified
                ),
            ))
        }
        "webhook_server_traces" => {
            let mock_srv = if let Some(routes_val) = fixture.get("mock_http") {
                let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
                let expected_n = fixture
                    .get("mock_http_expected_count")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(routes.len());
                let srv = spawn_mock_http_server(routes, expected_n)?;
                if let Some(v) = fixture.get_mut("workflow") {
                    replace_placeholder(v, "{{MOCK_SERVER_URL}}", &srv.base_url);
                }
                Some((srv.captured, srv.handle))
            } else {
                None
            };
            let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
            let scen = fixture
                .get("telemetry_scenario")
                .ok_or("missing telemetry_scenario")?;
            let webhook_path = scen
                .get("webhook_path")
                .and_then(Value::as_str)
                .unwrap_or("/webhook/traced");
            let incoming_tp = scen.get("incoming_traceparent").and_then(Value::as_str);
            let malformed_tp = scen
                .get("expect_malformed_recovery")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let mut tenant_wfs = BTreeMap::new();
            tenant_wfs.insert("tenant-alpha".to_string(), vec![wf]);
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
                tenant_workflows: tenant_wfs,
                api_keys: vec![
                    ApiKeySpec {
                        key: "k-alpha-trace".to_string(),
                        tenant_id: "tenant-alpha".to_string(),
                        role: TenantRole::Admin,
                        subject: "alpha".to_string(),
                        scopes: vec![],
                    },
                    ApiKeySpec {
                        key: "k-beta-trace".to_string(),
                        tenant_id: "tenant-beta".to_string(),
                        role: TenantRole::Admin,
                        subject: "beta".to_string(),
                        scopes: vec![],
                    },
                ],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;

            let mut hdrs = BTreeMap::new();
            hdrs.insert("Content-Type".to_string(), "application/json".to_string());
            if let Some(tp) = incoming_tp {
                hdrs.insert("traceparent".to_string(), tp.to_string());
            }
            let resp = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}{webhook_path}", srv.base_url()),
                headers: hdrs,
                query: BTreeMap::new(),
                body: Some(r#"{"orderId":"ord-13"}"#.into()),
                body_json: None,
                timeout_ms: 5_000,
            })?;
            if resp.status != 200 {
                srv.shutdown();
                return Ok((
                    false,
                    0,
                    format!("webhook failed with status {}", resp.status),
                ));
            }
            let resp_tp = resp
                .headers
                .get("traceparent")
                .ok_or("webhook response missing traceparent header")?;
            let resp_ctx = parse_traceparent(resp_tp)?;

            if !malformed_tp {
                if let Some(tp) = incoming_tp {
                    let in_ctx = parse_traceparent(tp)?;
                    if resp_ctx.trace_id != in_ctx.trace_id {
                        srv.shutdown();
                        return Ok((
                            false,
                            1,
                            "webhook response trace_id did not match incoming".into(),
                        ));
                    }
                }
            }

            let mut alpha_hdrs = BTreeMap::new();
            alpha_hdrs.insert("X-N8N-API-KEY".to_string(), "k-alpha-trace".to_string());
            let trace_resp = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/traces/{}", srv.base_url(), resp_ctx.trace_id),
                headers: alpha_hdrs,
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            // Cross-tenant isolation check: tenant-beta MUST get 404
            let mut beta_hdrs = BTreeMap::new();
            beta_hdrs.insert("X-N8N-API-KEY".to_string(), "k-beta-trace".to_string());
            let cross_resp = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/traces/{}", srv.base_url(), resp_ctx.trace_id),
                headers: beta_hdrs,
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            srv.shutdown();
            if let Some((_, h)) = mock_srv {
                let _ = h.join();
            }

            if trace_resp.status != 200 || cross_resp.status != 404 {
                return Ok((
                    false,
                    1,
                    format!(
                        "trace API / tenant isolation mismatch: alpha={} beta={}",
                        trace_resp.status, cross_resp.status
                    ),
                ));
            }
            let expected_ext = if !malformed_tp {
                incoming_tp
                    .and_then(|tp| parse_traceparent(tp).ok())
                    .map(|c| c.span_id)
            } else {
                None
            };
            let val = validate_otlp_span_tree(&trace_resp.body_json, expected_ext.as_deref());
            if !val.valid || val.total_spans < 3 {
                return Ok((
                    false,
                    val.total_spans,
                    format!("invalid webhook OTLP tree: {:?}", val),
                ));
            }
            Ok((
                true,
                val.total_spans,
                format!(
                    "live webhook W3C traceparent + /api/v1/traces ({} spans, tenant isolated) verified",
                    val.total_spans
                ),
            ))
        }
        "otlp_collector_flush_and_ssrf" => {
            let otlp_receiver = spawn_mock_http_server(
                vec![mock_json_route(
                    "POST",
                    "/v1/traces",
                    200,
                    json!({"partialSuccess": {}}),
                )],
                1,
            )?;
            let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
            let collector = Arc::new(TraceCollector::new("n8n-rs-exporter"));
            let opts = ExecutionOptions {
                trace_collector: Some(Arc::clone(&collector)),
                ..ExecutionOptions::default()
            };
            let _ = execute_workflow_with_options(&wf, vec![json!({"x": 1})], &opts)?;

            // SSRF check: metadata endpoint MUST be blocked under strict_with_localhost
            let ssrf_err = collector.flush_to_otlp_endpoint(
                "http://169.254.169.254/v1/traces",
                &BTreeMap::new(),
                &HttpSecurityPolicy::strict_with_localhost(),
            );
            if ssrf_err.is_ok() {
                let _ = otlp_receiver.handle.join();
                return Ok((
                    false,
                    0,
                    "SSRF guard failed to block metadata OTLP endpoint".into(),
                ));
            }

            let out = collector.flush_to_otlp_endpoint(
                &format!("{}/v1/traces", otlp_receiver.base_url),
                &BTreeMap::new(),
                &HttpSecurityPolicy::strict_with_localhost(),
            )?;
            let _ = otlp_receiver.handle.join();
            let reqs = otlp_receiver
                .captured
                .lock()
                .map_err(|_| "receiver lock poisoned")?;
            let raw_body = reqs.first().map(|r| r.raw_body.as_str()).unwrap_or("");
            let received_json: Value = serde_json::from_str(raw_body)?;
            let val = validate_otlp_span_tree(&received_json, None);
            if out.status != 200 || !val.valid || val.total_spans != out.spans_exported {
                return Ok((
                    false,
                    val.total_spans,
                    format!("OTLP collector flush mismatch: {:?}", val),
                ));
            }
            Ok((
                true,
                val.total_spans,
                format!(
                    "OTLP/JSON HTTP collector flush ({} spans) + SSRF metadata block verified",
                    val.total_spans
                ),
            ))
        }
        other => Err(format!("unsupported telemetry_scenario.mode '{other}'").into()),
    }
}

fn eval_chaos_scenario_fixture(
    mut fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let mock_srv = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_n = fixture
            .get("mock_http_expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(routes.len());
        let srv = spawn_mock_http_server(routes, expected_n)?;
        for key in [
            "workflow",
            "error_workflows",
            "sub_workflows",
            "secrets_config",
        ] {
            if let Some(v) = fixture.get_mut(key) {
                replace_placeholder(v, "{{MOCK_SERVER_URL}}", &srv.base_url);
            }
        }
        Some(srv.handle)
    } else {
        None
    };

    let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
    let items: Vec<Value> = fixture
        .get("input_items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| vec![json!({})]);
    let scen = fixture
        .get("chaos_scenario")
        .ok_or("missing chaos_scenario")?;
    let rules: Vec<ChaosFaultRule> = serde_json::from_value(scen["rules"].clone())?;
    let runs = scen.get("runs").and_then(Value::as_u64).unwrap_or(1) as usize;
    let capture_dlq = scen
        .get("capture_dlq")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let collect_otlp_traces = scen
        .get("collect_otlp_traces")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let expectations: ChaosExpectations = scen
        .get("expectations")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?
        .unwrap_or_default();

    let mut error_workflows = BTreeMap::new();
    if let Some(errs) = fixture.get("error_workflows").and_then(Value::as_object) {
        for (k, v) in errs {
            error_workflows.insert(k.clone(), serde_json::from_value(v.clone())?);
        }
    }
    let mut base_options = ExecutionOptions::default();
    let mut zero_leak_secrets: Vec<String> = Vec::new();
    if let Some(cred_val) = fixture.get("encrypted_credentials") {
        let spec: FixtureEncryptedCredentials = serde_json::from_value(cred_val.clone())?;
        let cipher = CredentialCipher::from_passphrase(&spec.encryption_key)?;
        let st = Storage::open_in_memory()?;
        for item in &spec.items {
            st.save_credential(&cipher, &item.id, &item.name, &item.cred_type, &item.data)?;
        }
        base_options.credentials = st.load_all_credentials(&cipher)?;
        zero_leak_secrets.extend(spec.assert_zero_leak_secrets);
    }
    if let Some(sec_val) = fixture.get("secrets_config") {
        let cfg: SecretsConfig = serde_json::from_value(sec_val.clone())?;
        base_options.secrets = Some(Arc::new(SecretsManager::new(cfg)));
    }
    if let Some(extra) = scen
        .get("assert_zero_leak_secrets")
        .and_then(Value::as_array)
    {
        for v in extra {
            if let Some(s) = v.as_str() {
                zero_leak_secrets.push(s.to_string());
            }
        }
    }

    let cfg = ChaosExperimentConfig {
        rules,
        runs,
        error_workflows,
        sub_workflows: BTreeMap::new(),
        dlq_db_path: None,
        capture_dlq,
        tenant_id: "default".to_string(),
        collect_otlp_traces,
        resilience: None,
        base_options,
        expectations,
    };
    let report = run_chaos_experiment(&wf, items, &cfg)?;
    if let Some(h) = mock_srv {
        let _ = h.join();
    }

    if !report.verdict.passed {
        return Ok((
            false,
            report.total_injections,
            format!("chaos verdict failed: {:?}", report.verdict.checks),
        ));
    }
    if let Some(exp_inj) = scen
        .get("expected_total_injections")
        .and_then(Value::as_u64)
    {
        if report.total_injections != exp_inj as usize {
            return Ok((
                false,
                report.total_injections,
                format!(
                    "expected {} total injections, got {}",
                    exp_inj, report.total_injections
                ),
            ));
        }
    }
    if let Some(exp_ok) = scen.get("expected_succeeded_runs").and_then(Value::as_u64) {
        if report.succeeded_runs != exp_ok as usize {
            return Ok((
                false,
                report.total_injections,
                format!(
                    "expected {} succeeded runs, got {}",
                    exp_ok, report.succeeded_runs
                ),
            ));
        }
    }
    if let Some(exp_cb) = scen
        .get("expected_circuit_short_circuited_runs")
        .and_then(Value::as_u64)
    {
        if report.circuit_short_circuited_runs != exp_cb as usize {
            return Ok((
                false,
                report.total_injections,
                format!(
                    "expected {} circuit-short-circuited runs, got {}",
                    exp_cb, report.circuit_short_circuited_runs
                ),
            ));
        }
    }
    if let Some(exp_dlq) = scen.get("expected_dlq_records").and_then(Value::as_u64) {
        if report.dlq_records.len() != exp_dlq as usize {
            return Ok((
                false,
                report.total_injections,
                format!(
                    "expected {} DLQ records, got {}",
                    exp_dlq,
                    report.dlq_records.len()
                ),
            ));
        }
    }
    if collect_otlp_traces {
        let Some(ref otlp) = report.otlp_trace else {
            return Ok((false, 0, "expected OTLP trace in chaos report".into()));
        };
        let val = validate_otlp_span_tree(otlp, None);
        if !val.valid {
            return Ok((
                false,
                val.total_spans,
                format!("invalid chaos OTLP trace: {:?}", val),
            ));
        }
    }
    if !zero_leak_secrets.is_empty() {
        let rep_str = serde_json::to_string(&report)?;
        for sec in &zero_leak_secrets {
            if !sec.is_empty() && rep_str.contains(sec.as_str()) {
                return Ok((
                    false,
                    report.total_injections,
                    "secret leaked into ChaosExperimentReport / DLQ".into(),
                ));
            }
        }
    }

    Ok((
        true,
        report.total_injections.max(1),
        format!(
            "chaos experiment verified ({} run(s), {} injection(s), verdict PASS)",
            report.total_runs, report.total_injections
        ),
    ))
}

fn eval_pass13_e2e_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let scen = fixture
        .get("pass13_e2e_scenario")
        .ok_or("missing pass13_e2e_scenario")?;
    let mode = scen
        .get("mode")
        .and_then(Value::as_str)
        .ok_or("missing pass13_e2e_scenario.mode")?;

    let simple_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-e2e-p13",
        "name": "Pass 13 E2E Pipeline",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Compute",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            { "name": "jobSeq", "value": "={{ $json.seq }}", "type": "number" },
                            { "name": "ok", "value": true, "type": "boolean" }
                        ]
                    }
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Compute", "type": "main", "index": 0 }]] } }
    }))?;

    match mode {
        "cluster_multi_worker_takeover_and_otlp_tree" => {
            let db_guard = TempDbGuard::new("p13_e2e_cluster_otlp");
            let seed = SqliteClusterStore::open(&db_guard.path)?;
            let now = now_unix_ms();
            let job_count = 12usize;
            for i in 0..job_count {
                let tc = TraceContext::new_root(true);
                let mut req =
                    EnqueueClusterJob::from_workflow(&simple_wf, vec![json!({"seq": i + 1})], 3)?;
                req.job_id = Some(format!("p13-job-{i:02}"));
                req.traceparent = Some(tc.to_traceparent());
                seed.enqueue(req, now)?;
            }
            // Simulate a dead worker claiming 2 jobs with a short 80ms lease and crashing
            let dead_store = SqliteClusterStore::open(&db_guard.path)?;
            let _c1 = dead_store
                .claim_next("worker-dead-0", now, 80)?
                .ok_or("dead c1")?;
            let _c2 = dead_store
                .claim_next("worker-dead-0", now, 80)?
                .ok_or("dead c2")?;
            thread::sleep(Duration::from_millis(120));

            let collector = Arc::new(TraceCollector::new("n8n-rs-p13-cluster"));
            let mut workers: Vec<(String, Arc<dyn ClusterQueueStore>)> = Vec::new();
            for w in 0..4 {
                workers.push((
                    format!("worker-live-{w}"),
                    Arc::new(SqliteClusterStore::open(&db_guard.path)?),
                ));
            }
            let reports = run_competing_cluster_workers(
                workers,
                5_000,
                500,
                ExecutionOptions::default(),
                Some(Arc::clone(&collector)),
                Duration::from_secs(15),
            )?;
            let owners = verify_zero_double_execution(&reports, job_count)?;
            let stats = seed.stats(now_unix_ms())?;
            let otlp = collector.export_otlp_json();
            let val = validate_otlp_span_tree(&otlp, None);
            if stats.completed != job_count as u64
                || stats.total_takeovers < 2
                || !val.valid
                || val.distinct_trace_ids.len() != job_count
                || owners.len() != job_count
            {
                return Ok((
                    false,
                    job_count,
                    format!(
                        "e2e cluster+otlp check failed: stats={:?} val={:?}",
                        stats, val
                    ),
                ));
            }
            Ok((
                true,
                val.total_spans,
                format!(
                    "12 jobs, {} takeovers, 0 double-execs, {} OTLP spans verified",
                    stats.total_takeovers, val.total_spans
                ),
            ))
        }
        "webhook_subworkflow_graphql_otlp_collector_flush" => {
            let api_mock = spawn_mock_http_server(
                vec![
                    mock_json_route(
                        "POST",
                        "/graphql",
                        200,
                        json!({"data": {"user": {"id": "u-13", "tier": "pro"}}}),
                    ),
                    mock_json_route("POST", "/notify", 200, json!({"notified": true})),
                ],
                2,
            )?;
            let otlp_mock = spawn_mock_http_server(
                vec![mock_json_route(
                    "POST",
                    "/v1/traces",
                    200,
                    json!({"ok": true}),
                )],
                1,
            )?;

            let child_wf: Workflow = serde_json::from_value(json!({
                "id": "sub-notify-p13",
                "name": "Child Notify Subworkflow",
                "active": true,
                "nodes": [
                    { "id": "c1", "name": "SubStart", "type": "n8n-nodes-base.executeWorkflowTrigger", "parameters": {} },
                    {
                        "id": "c2",
                        "name": "Notify API",
                        "type": "n8n-nodes-base.httpRequest",
                        "parameters": {
                            "method": "POST",
                            "url": format!("{}/notify?api_key=leak_secret_sub_999", api_mock.base_url),
                            "jsonBody": "={{ $json }}"
                        }
                    }
                ],
                "connections": { "SubStart": { "main": [[{ "node": "Notify API", "type": "main", "index": 0 }]] } }
            }))?;

            let parent_wf: Workflow = serde_json::from_value(json!({
                "id": "parent-p13-traced",
                "name": "Parent GraphQL + Subworkflow",
                "active": true,
                "nodes": [
                    {
                        "id": "p1",
                        "name": "Webhook",
                        "type": "n8n-nodes-base.webhook",
                        "parameters": { "path": "p13-trace-flow", "httpMethod": "POST", "responseMode": "lastNode" }
                    },
                    {
                        "id": "p2",
                        "name": "Fetch User",
                        "type": "n8n-nodes-base.graphql",
                        "parameters": {
                            "endpoint": format!("{}/graphql", api_mock.base_url),
                            "operationName": "GetUser",
                            "query": "query GetUser { user { id tier } }"
                        }
                    },
                    {
                        "id": "p3",
                        "name": "Call Child",
                        "type": "n8n-nodes-base.executeWorkflow",
                        "parameters": { "workflowId": "sub-notify-p13" }
                    }
                ],
                "connections": {
                    "Webhook": { "main": [[{ "node": "Fetch User", "type": "main", "index": 0 }]] },
                    "Fetch User": { "main": [[{ "node": "Call Child", "type": "main", "index": 0 }]] }
                }
            }))?;

            let collector = Arc::new(TraceCollector::new("n8n-rs-p13-e2e"));
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
                inline_workflows: vec![parent_wf, child_wf],
                trace_collector: Some(Arc::clone(&collector)),
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;

            let root_tid = "0af7651916cd43dd8448eb211c80319c";
            let root_sid = "b7ad6b7169203331";
            let incoming_tp = format!("00-{root_tid}-{root_sid}-01");
            let mut hdrs = BTreeMap::new();
            hdrs.insert("Content-Type".to_string(), "application/json".to_string());
            hdrs.insert("traceparent".to_string(), incoming_tp);
            let resp = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/p13-trace-flow", srv.base_url()),
                headers: hdrs,
                query: BTreeMap::new(),
                body: Some(r#"{"trigger":"e2e"}"#.into()),
                body_json: None,
                timeout_ms: 5_000,
            })?;
            srv.shutdown();
            let _ = api_mock.handle.join();

            let flush_out = collector.flush_to_otlp_endpoint(
                &format!("{}/v1/traces", otlp_mock.base_url),
                &BTreeMap::new(),
                &HttpSecurityPolicy::strict_with_localhost(),
            )?;
            let _ = otlp_mock.handle.join();

            let received_otlp_str = otlp_mock
                .captured
                .lock()
                .map_err(|_| "otlp lock poisoned")?
                .first()
                .map(|r| r.raw_body.clone())
                .unwrap_or_default();
            if received_otlp_str.contains("leak_secret_sub_999") {
                return Ok((
                    false,
                    0,
                    "query secret leaked into flushed OTLP collector payload!".into(),
                ));
            }
            let otlp_val: Value = serde_json::from_str(&received_otlp_str)?;
            let val = validate_otlp_span_tree(&otlp_val, Some(root_sid));
            let api_reqs = api_mock.captured.lock().map_err(|_| "api lock poisoned")?;
            let all_carried_tid = api_reqs.iter().all(|r| r.raw_head.contains(root_tid));
            if resp.status != 200
                || flush_out.status != 200
                || !val.valid
                || !all_carried_tid
                || val.distinct_trace_ids != vec![root_tid]
                || val.child_links_verified < 6
            {
                return Ok((
                    false,
                    val.total_spans,
                    format!(
                        "e2e webhook->subwf->gql->otlp failed: val={:?} carried={all_carried_tid}",
                        val
                    ),
                ));
            }
            Ok((
                true,
                val.total_spans,
                format!(
                    "webhook -> GraphQL -> sub-workflow -> HTTP -> OTLP collector flush ({} spans, 0 leaks) verified",
                    val.total_spans
                ),
            ))
        }
        "chaos_resilience_matrix_retry_cb_errwf_dlq" => {
            // (a) http_500 retry recovery
            let ok_srv = spawn_mock_http_server(
                vec![mock_json_route(
                    "GET",
                    "/recover",
                    200,
                    json!({"recovered": true}),
                )],
                1,
            )?;
            let retry_wf: Workflow = serde_json::from_value(json!({
                "id": "wf-chaos-retry",
                "name": "Retry Recovery WF",
                "active": true,
                "nodes": [
                    { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                    {
                        "id": "2",
                        "name": "CallAPI",
                        "type": "n8n-nodes-base.httpRequest",
                        "retryOnFail": true,
                        "maxTries": 3,
                        "waitBetweenTries": 1,
                        "parameters": { "method": "GET", "url": format!("{}/recover", ok_srv.base_url) }
                    }
                ],
                "connections": { "Start": { "main": [[{ "node": "CallAPI", "type": "main", "index": 0 }]] } }
            }))?;
            let rep_a = run_chaos_experiment(
                &retry_wf,
                vec![json!({})],
                &ChaosExperimentConfig {
                    rules: vec![ChaosFaultRule::first_n(
                        "CallAPI",
                        ChaosFaultKind::Http500,
                        2,
                    )],
                    runs: 1,
                    expectations: ChaosExpectations {
                        expect_retry_recovery: true,
                        min_injections: Some(2),
                        ..ChaosExpectations::default()
                    },
                    ..ChaosExperimentConfig::default()
                },
            )?;
            let _ = ok_srv.handle.join();

            // (b) http_429 circuit breaker trips open across runs
            let cb_wf: Workflow = serde_json::from_value(json!({
                "id": "wf-chaos-cb",
                "name": "Circuit Breaker WF",
                "active": true,
                "nodes": [
                    { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                    {
                        "id": "2",
                        "name": "ProtectedAPI",
                        "type": "n8n-nodes-base.httpRequest",
                        "parameters": {
                            "method": "GET",
                            "url": "http://127.0.0.1:1/never",
                            "circuitBreaker": { "failureThreshold": 2, "resetTimeoutMs": 60000 }
                        }
                    }
                ],
                "connections": { "Start": { "main": [[{ "node": "ProtectedAPI", "type": "main", "index": 0 }]] } }
            }))?;
            let rep_b = run_chaos_experiment(
                &cb_wf,
                vec![json!({})],
                &ChaosExperimentConfig {
                    rules: vec![ChaosFaultRule::always(
                        "ProtectedAPI",
                        ChaosFaultKind::Http429,
                    )],
                    runs: 4,
                    expectations: ChaosExpectations {
                        expect_circuit_open: true,
                        min_injections: Some(2),
                        ..ChaosExpectations::default()
                    },
                    ..ChaosExperimentConfig::default()
                },
            )?;

            // (c) timeout error-workflow routing
            let err_handler: Workflow = serde_json::from_value(json!({
                "id": "err-handler-p13",
                "name": "Error Handler",
                "active": true,
                "nodes": [
                    { "id": "e1", "name": "OnError", "type": "n8n-nodes-base.errorTrigger", "parameters": {} },
                    {
                        "id": "e2",
                        "name": "Tag",
                        "type": "n8n-nodes-base.set",
                        "parameters": {
                            "assignments": { "assignments": [{ "name": "handled", "value": true, "type": "boolean" }] }
                        }
                    }
                ],
                "connections": { "OnError": { "main": [[{ "node": "Tag", "type": "main", "index": 0 }]] } }
            }))?;
            let err_wf_src: Workflow = serde_json::from_value(json!({
                "id": "wf-chaos-errwf",
                "name": "Timeout ErrorWF",
                "active": true,
                "settings": { "errorWorkflow": "err-handler-p13" },
                "nodes": [
                    { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                    {
                        "id": "2",
                        "name": "SlowAPI",
                        "type": "n8n-nodes-base.httpRequest",
                        "parameters": { "method": "GET", "url": "http://127.0.0.1:1/slow" }
                    }
                ],
                "connections": { "Start": { "main": [[{ "node": "SlowAPI", "type": "main", "index": 0 }]] } }
            }))?;
            let mut ew_map = BTreeMap::new();
            ew_map.insert("err-handler-p13".to_string(), err_handler);
            let rep_c = run_chaos_experiment(
                &err_wf_src,
                vec![json!({})],
                &ChaosExperimentConfig {
                    rules: vec![ChaosFaultRule::always("SlowAPI", ChaosFaultKind::Timeout)],
                    runs: 1,
                    error_workflows: ew_map,
                    expectations: ChaosExpectations {
                        expect_error_workflow: true,
                        min_injections: Some(1),
                        ..ChaosExpectations::default()
                    },
                    ..ChaosExperimentConfig::default()
                },
            )?;

            // (d) corrupt_json DLQ capture
            let dlq_wf: Workflow = serde_json::from_value(json!({
                "id": "wf-chaos-dlq",
                "name": "CorruptJson DLQ WF",
                "active": true,
                "nodes": [
                    { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                    {
                        "id": "2",
                        "name": "ParseAPI",
                        "type": "n8n-nodes-base.httpRequest",
                        "parameters": { "method": "GET", "url": "http://127.0.0.1:1/bad" }
                    }
                ],
                "connections": { "Start": { "main": [[{ "node": "ParseAPI", "type": "main", "index": 0 }]] } }
            }))?;
            let rep_d = run_chaos_experiment(
                &dlq_wf,
                vec![json!({"orderId": "o-dlq"})],
                &ChaosExperimentConfig {
                    rules: vec![ChaosFaultRule::always(
                        "ParseAPI",
                        ChaosFaultKind::CorruptJson,
                    )],
                    runs: 1,
                    capture_dlq: true,
                    expectations: ChaosExpectations {
                        expect_dlq_capture: true,
                        min_injections: Some(1),
                        ..ChaosExpectations::default()
                    },
                    ..ChaosExperimentConfig::default()
                },
            )?;

            if !rep_a.verdict.passed
                || !rep_b.verdict.passed
                || !rep_c.verdict.passed
                || !rep_d.verdict.passed
                || rep_b.circuit_short_circuited_runs != 2
                || rep_d.dlq_records.len() != 1
            {
                return Ok((false, 4, "chaos resilience matrix had failing check".into()));
            }
            Ok((
                true,
                4,
                "4-way chaos resilience matrix (retry, circuit-breaker, error-workflow, DLQ) verified"
                    .into(),
            ))
        }
        "cluster_worker_chaos_retry_dead_letter" => {
            let store = Arc::new(SqliteClusterStore::open_in_memory()?);
            let mut j_retry =
                EnqueueClusterJob::from_workflow(&simple_wf, vec![json!({"seq": 1})], 3)?;
            j_retry.job_id = Some("job-chaos-retry".into());
            j_retry.priority = 10;
            let mut j_dlq =
                EnqueueClusterJob::from_workflow(&simple_wf, vec![json!({"seq": 2})], 2)?;
            j_dlq.job_id = Some("job-chaos-dlq".into());
            j_dlq.priority = 1;
            let now = now_unix_ms();
            store.enqueue(j_retry, now)?;
            store.enqueue(j_dlq, now)?;

            // Transient chaos on Compute for first job (1 timeout then clean recovery on attempt 2)
            let chaos_transient = Arc::new(ChaosController::new(vec![ChaosFaultRule::first_n(
                "Compute",
                ChaosFaultKind::Timeout,
                1,
            )]));
            let runner_a = ClusterWorkerRunner::new(
                store.clone(),
                ClusterWorkerConfig {
                    worker_id: "worker-chaos-a".into(),
                    lease_ttl_ms: 5_000,
                    heartbeat_interval_ms: 1_000,
                    base_options: ExecutionOptions {
                        chaos: Some(chaos_transient),
                        ..ExecutionOptions::default()
                    },
                    ..ClusterWorkerConfig::default()
                },
            );
            let o1 = runner_a.process_one_job()?; // job-chaos-retry attempt 1 -> requeued
            let o2 = runner_a.process_one_job()?; // job-chaos-retry attempt 2 -> completed!
                                                  // Permanent chaos on Compute for second job (2 attempts -> dead_letter)
            let perm_chaos = Arc::new(ChaosController::new(vec![ChaosFaultRule::always(
                "Compute",
                ChaosFaultKind::CorruptJson,
            )]));
            let runner_perm = ClusterWorkerRunner::new(
                store.clone(),
                ClusterWorkerConfig {
                    worker_id: "worker-chaos-perm".into(),
                    lease_ttl_ms: 5_000,
                    heartbeat_interval_ms: 1_000,
                    base_options: ExecutionOptions {
                        chaos: Some(perm_chaos),
                        ..ExecutionOptions::default()
                    },
                    ..ClusterWorkerConfig::default()
                },
            );
            let o3 = runner_perm.process_one_job()?; // job-chaos-dlq attempt 1 -> requeued
            let o_dlq = runner_perm.process_one_job()?; // job-chaos-dlq attempt 2 -> dead_lettered
            let st = store.stats(now_unix_ms())?;
            if !matches!(o1, WorkerJobOutcome::Requeued { attempt: 1, .. })
                || !matches!(o2, WorkerJobOutcome::Completed { .. })
                || !matches!(o3, WorkerJobOutcome::Requeued { attempt: 1, .. })
                || !matches!(o_dlq, WorkerJobOutcome::DeadLettered { attempt: 2, .. })
                || st.completed != 1
                || st.dead_letter != 1
            {
                return Ok((
                    false,
                    3,
                    format!(
                        "cluster+chaos lifecycle mismatch: o1={:?} o2={:?} o3={:?} o_dlq={:?} stats={:?}",
                        o1, o2, o3, o_dlq, st
                    ),
                ));
            }
            Ok((
                true,
                3,
                "cluster worker chaos transient-retry & permanent dead-letter verified".into(),
            ))
        }
        "flagship_cluster_otlp_chaos_control_plane" => {
            verify_lock_free_sql_invariants()?;
            let db_guard = TempDbGuard::new("p13_flagship");
            let seed = SqliteClusterStore::open(&db_guard.path)?;
            let now = now_unix_ms();
            let collector = Arc::new(TraceCollector::new("n8n-rs-flagship-p13"));

            // 1. Enqueue 18 jobs across 2 tenants with W3C traceparents, simulate 2 dead-worker crashes, drain with 6 workers
            for i in 0..18usize {
                let mut req =
                    EnqueueClusterJob::from_workflow(&simple_wf, vec![json!({"seq": i + 1})], 3)?;
                req.job_id = Some(format!("flagship-job-{i:02}"));
                req.tenant_id = if i % 2 == 0 { "tenant-a" } else { "tenant-b" }.to_string();
                req.traceparent = Some(TraceContext::new_root(true).to_traceparent());
                seed.enqueue(req, now)?;
            }
            let zombie_store = SqliteClusterStore::open(&db_guard.path)?;
            let z1 = zombie_store.claim_next("zombie-w", now, 60)?.ok_or("z1")?;
            let z2 = zombie_store.claim_next("zombie-w", now, 60)?.ok_or("z2")?;
            thread::sleep(Duration::from_millis(90));

            let mut workers: Vec<(String, Arc<dyn ClusterQueueStore>)> = Vec::new();
            for w in 0..6 {
                workers.push((
                    format!("flagship-w-{w}"),
                    Arc::new(SqliteClusterStore::open(&db_guard.path)?),
                ));
            }
            let reports = run_competing_cluster_workers(
                workers,
                5_000,
                500,
                ExecutionOptions::default(),
                Some(Arc::clone(&collector)),
                Duration::from_secs(15),
            )?;
            let _owners = verify_zero_double_execution(&reports, 18)?;

            // Late zombie completions MUST be fenced
            let z_res = zombie_store.complete_job(
                &z1.job_id,
                "zombie-w",
                z1.lease_token.as_deref().unwrap_or(""),
                z1.lease_version,
                now_unix_ms(),
                "exec-z1",
                &json!({"stale": true}),
            )?;
            if !matches!(z_res, CompleteOutcome::StaleLease { .. }) {
                return Ok((false, 1, "flagship zombie completion was not fenced".into()));
            }
            let _ = z2;

            // 2. Live WebhookServer with W3C traceparent -> /api/v1/traces
            let wh_wf: Workflow = serde_json::from_value(json!({
                "id": "wf-flagship-wh",
                "name": "Flagship Webhook",
                "active": true,
                "nodes": [
                    { "id": "1", "name": "WH", "type": "n8n-nodes-base.webhook", "parameters": { "path": "flagship", "httpMethod": "POST", "responseMode": "lastNode" } },
                    { "id": "2", "name": "Tag", "type": "n8n-nodes-base.set", "parameters": { "assignments": { "assignments": [{ "name": "ok", "value": true, "type": "boolean" }] } } }
                ],
                "connections": { "WH": { "main": [[{ "node": "Tag", "type": "main", "index": 0 }]] } }
            }))?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
                inline_workflows: vec![wh_wf],
                trace_collector: Some(Arc::clone(&collector)),
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let ext_tid = "11223344556677889900aabbccddeeff";
            let ext_sid = "1020304050607080";
            let mut wh_hdrs = BTreeMap::new();
            wh_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
            wh_hdrs.insert(
                "traceparent".to_string(),
                format!("00-{ext_tid}-{ext_sid}-01"),
            );
            let wh_r = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/flagship", srv.base_url()),
                headers: wh_hdrs,
                query: BTreeMap::new(),
                body: Some(r#"{"v":13}"#.into()),
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let tr_r = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/traces/{ext_tid}", srv.base_url()),
                headers: BTreeMap::new(),
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            srv.shutdown();

            // 3. Chaos fault-injection verification
            let chaos_wf: Workflow = serde_json::from_value(json!({
                "id": "wf-flagship-chaos",
                "name": "Flagship Chaos",
                "active": true,
                "nodes": [
                    { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                    {
                        "id": "2",
                        "name": "FlakyCall",
                        "type": "n8n-nodes-base.httpRequest",
                        "parameters": {
                            "method": "GET",
                            "url": "http://127.0.0.1:1/chaos",
                            "circuitBreaker": { "failureThreshold": 1, "resetTimeoutMs": 60000 }
                        }
                    }
                ],
                "connections": { "Start": { "main": [[{ "node": "FlakyCall", "type": "main", "index": 0 }]] } }
            }))?;
            let chaos_rep = run_chaos_experiment(
                &chaos_wf,
                vec![json!({})],
                &ChaosExperimentConfig {
                    rules: vec![ChaosFaultRule::always("FlakyCall", ChaosFaultKind::Http500)],
                    runs: 2,
                    capture_dlq: true,
                    collect_otlp_traces: true,
                    expectations: ChaosExpectations {
                        expect_circuit_open: true,
                        expect_dlq_capture: true,
                        min_injections: Some(1),
                        ..ChaosExpectations::default()
                    },
                    ..ChaosExperimentConfig::default()
                },
            )?;

            let cstats = seed.stats(now_unix_ms())?;
            let tr_val = validate_otlp_span_tree(&tr_r.body_json, Some(ext_sid));
            if wh_r.status != 200
                || tr_r.status != 200
                || !tr_val.valid
                || !chaos_rep.verdict.passed
                || cstats.completed != 18
                || cstats.total_takeovers < 2
            {
                return Ok((
                    false,
                    18,
                    format!(
                        "flagship Pass 13 check failed: stats={:?} tr_val={:?} chaos={:?}",
                        cstats, tr_val, chaos_rep.verdict
                    ),
                ));
            }
            Ok((
                true,
                18 + tr_val.total_spans,
                format!(
                    "Pass 13 flagship control plane (18 cluster jobs, {} takeovers, {} webhook OTLP spans, chaos CB+DLQ) verified",
                    cstats.total_takeovers, tr_val.total_spans
                ),
            ))
        }
        other => Err(format!("unsupported pass13_e2e_scenario.mode '{other}'").into()),
    }
}

fn p14_versioned_webhook_wf(
    id: &str,
    path: &str,
    version_tag: &str,
    fail: bool,
) -> Result<Workflow, Box<dyn std::error::Error>> {
    let body_node = if fail {
        json!({
            "id": "2",
            "name": "Handle",
            "type": "n8n-nodes-base.stopAndError",
            "parameters": { "errorMessage": format!("canary {version_tag} error") }
        })
    } else {
        json!({
            "id": "2",
            "name": "Handle",
            "type": "n8n-nodes-base.respondToWebhook",
            "parameters": {
                "respondWith": "json",
                "responseCode": 200,
                "responseBody": format!("={{{{ {{ \"version\": \"{version_tag}\", \"key\": $json.body.key }} }}}}")
            }
        })
    };
    Ok(serde_json::from_value(json!({
        "id": id,
        "name": format!("Canary {version_tag}"),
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
    }))?)
}

fn p14_schema_sql_webhook_wf(
    id: &str,
    path: &str,
    version_tag: &str,
    fail_on_invalid: bool,
) -> Result<Workflow, Box<dyn std::error::Error>> {
    Ok(serde_json::from_value(json!({
        "id": id,
        "name": format!("Canary Schema+SQL {version_tag}"),
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "path": path, "httpMethod": "POST" }
            },
            {
                "id": "2",
                "name": "SplitLines",
                "type": "n8n-nodes-base.splitOut",
                "parameters": { "fieldToSplitOut": "body.lines" }
            },
            {
                "id": "3",
                "name": "Gate",
                "type": "n8n-nodes-base.schemaValidate",
                "parameters": {
                    "failOnInvalid": fail_on_invalid,
                    "schema": {
                        "type": "object",
                        "required": ["region", "amount"],
                        "additionalProperties": false,
                        "properties": {
                            "region": { "enum": ["EU", "US"] },
                            "amount": { "type": "number", "minimum": 1 }
                        }
                    }
                }
            },
            {
                "id": "4",
                "name": "Rollup",
                "type": "n8n-nodes-base.sqlTransform",
                "parameters": {
                    "query": format!("SELECT '{}' AS version, region, COUNT(*) AS cnt, SUM(amount) AS total, RANK() OVER (ORDER BY SUM(amount) DESC) AS rnk FROM items GROUP BY region ORDER BY rnk ASC, region ASC", version_tag)
                }
            },
            {
                "id": "5",
                "name": "AggregateOut",
                "type": "n8n-nodes-base.aggregate",
                "parameters": { "aggregate": "aggregateAllItemData", "destinationFieldName": "rows" }
            },
            {
                "id": "6",
                "name": "RespondOk",
                "type": "n8n-nodes-base.respondToWebhook",
                "parameters": {
                    "respondWith": "json",
                    "responseCode": 200,
                    "responseBody": format!("={{{{ {{ \"version\": \"{version_tag}\", \"rows\": $json.rows }} }}}}")
                }
            },
            {
                "id": "7",
                "name": "RespondInvalid",
                "type": "n8n-nodes-base.respondToWebhook",
                "parameters": {
                    "respondWith": "json",
                    "responseCode": 422,
                    "responseBody": "={{ { \"version\": \"rejected\", \"errors\": $json.errors } }}"
                }
            }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "SplitLines", "type": "main", "index": 0 }]] },
            "SplitLines": { "main": [[{ "node": "Gate", "type": "main", "index": 0 }]] },
            "Gate": {
                "main": [
                    [{ "node": "Rollup", "type": "main", "index": 0 }],
                    [{ "node": "RespondInvalid", "type": "main", "index": 0 }]
                ]
            },
            "Rollup": { "main": [[{ "node": "AggregateOut", "type": "main", "index": 0 }]] },
            "AggregateOut": { "main": [[{ "node": "RespondOk", "type": "main", "index": 0 }]] }
        }
    }))?)
}

fn eval_canary_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let mode = fixture
        .get("canary_scenario")
        .and_then(|s| s.get("mode"))
        .and_then(Value::as_str)
        .ok_or("missing canary_scenario.mode")?;

    let api_key = "p14-parity-admin-key";
    let mut api_hdrs = BTreeMap::new();
    api_hdrs.insert("X-N8N-API-KEY".to_string(), api_key.to_string());
    api_hdrs.insert("Content-Type".to_string(), "application/json".to_string());

    match mode {
        "deterministic_split_and_sticky_retry" => {
            let wf_v1 = p14_versioned_webhook_wf("wf-can-split", "can-split", "v1", false)?;
            let wf_v2 = p14_versioned_webhook_wf("wf-can-split", "can-split", "v2", false)?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "ops".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let cfg = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-can-split/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({
                    "canaryWorkflow": wf_v2,
                    "weightPct": 50,
                    "maxErrorRatePct": 10.0,
                    "minSamples": 10
                })),
                timeout_ms: 5_000,
            })?;
            if cfg.status != 200 {
                srv.shutdown();
                return Ok((false, 0, format!("canary config failed: {}", cfg.body_text)));
            }
            let mut stable_hits = 0usize;
            let mut canary_hits = 0usize;
            for i in 0..30 {
                let key = format!("sticky-req-{i}");
                let mut hdrs = BTreeMap::new();
                hdrs.insert("Content-Type".to_string(), "application/json".to_string());
                hdrs.insert("X-Canary-Key".to_string(), key.clone());
                let r1 = execute_http_request(&HttpRequestSpec {
                    method: "POST".into(),
                    url: format!("{}/webhook/can-split", srv.base_url()),
                    headers: hdrs.clone(),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(json!({"key": key})),
                    timeout_ms: 5_000,
                })?;
                let r2 = execute_http_request(&HttpRequestSpec {
                    method: "POST".into(),
                    url: format!("{}/webhook/can-split", srv.base_url()),
                    headers: hdrs,
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(json!({"key": format!("sticky-req-{i}")})),
                    timeout_ms: 5_000,
                })?;
                if r1.status != 200
                    || r2.status != 200
                    || r1.headers.get("x-canary-track") != r2.headers.get("x-canary-track")
                    || r1.headers.get("x-canary-bucket") != r2.headers.get("x-canary-bucket")
                    || r1.body_json["version"] != r2.body_json["version"]
                {
                    srv.shutdown();
                    return Ok((false, i, "sticky canary routing mismatch on retry".into()));
                }
                let (exp_bucket, _) = compute_canary_bucket(
                    "default",
                    "wf-can-split",
                    &format!("hdr:x-canary-key:sticky-req-{i}"),
                );
                let exp_track = if exp_bucket < 50 { "canary" } else { "stable" };
                if r1.headers.get("x-canary-track").map(String::as_str) != Some(exp_track) {
                    srv.shutdown();
                    return Ok((
                        false,
                        i,
                        "bucket/track mismatch against compute_canary_bucket".into(),
                    ));
                }
                if exp_track == "canary" {
                    canary_hits += 1;
                } else {
                    stable_hits += 1;
                }
            }
            srv.shutdown();
            let ok = stable_hits > 0 && canary_hits > 0;
            Ok((
                ok,
                60,
                format!("deterministic 50/50 split (stable={stable_hits}, canary={canary_hits}) + 100% sticky retries verified"),
            ))
        }
        "weight_boundaries_0_and_100" => {
            let wf_v1 = p14_versioned_webhook_wf("wf-bound", "can-bound", "v1", false)?;
            let wf_v2 = p14_versioned_webhook_wf("wf-bound", "can-bound", "v2", false)?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "ops".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-bound/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({ "canaryWorkflow": wf_v2, "weightPct": 0 })),
                timeout_ms: 5_000,
            })?;
            for i in 0..10 {
                let r = execute_http_request(&HttpRequestSpec {
                    method: "POST".into(),
                    url: format!("{}/webhook/can-bound", srv.base_url()),
                    headers: BTreeMap::from([
                        ("Content-Type".into(), "application/json".into()),
                        ("X-Canary-Key".into(), format!("b0-{i}")),
                    ]),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(json!({"key": i})),
                    timeout_ms: 5_000,
                })?;
                if r.body_json["version"] != json!("v1") {
                    srv.shutdown();
                    return Ok((false, i, "weight=0 routed to canary".into()));
                }
            }
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-bound/canary", srv.base_url()),
                headers: api_hdrs,
                query: BTreeMap::new(),
                body: None,
                body_json: Some(
                    json!({ "stableVersion": 1, "canaryVersion": 2, "weightPct": 100 }),
                ),
                timeout_ms: 5_000,
            })?;
            for i in 0..10 {
                let r = execute_http_request(&HttpRequestSpec {
                    method: "POST".into(),
                    url: format!("{}/webhook/can-bound", srv.base_url()),
                    headers: BTreeMap::from([
                        ("Content-Type".into(), "application/json".into()),
                        ("X-Canary-Key".into(), format!("b100-{i}")),
                    ]),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(json!({"key": i})),
                    timeout_ms: 5_000,
                })?;
                if r.body_json["version"] != json!("v2") {
                    srv.shutdown();
                    return Ok((false, i, "weight=100 routed to stable".into()));
                }
            }
            srv.shutdown();
            Ok((
                true,
                20,
                "weight_pct=0 (100% stable) and weight_pct=100 (100% canary) verified".into(),
            ))
        }
        "auto_rollback_on_error_budget" => {
            let wf_v1 = p14_versioned_webhook_wf("wf-auto-rb", "auto-rb", "v1-safe", false)?;
            let wf_v2 = p14_versioned_webhook_wf("wf-auto-rb", "auto-rb", "v2-broken", true)?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "ops".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-auto-rb/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({
                    "canaryWorkflow": wf_v2,
                    "weightPct": 100,
                    "maxErrorRatePct": 20.0,
                    "minSamples": 5
                })),
                timeout_ms: 5_000,
            })?;
            let mut tripped_on_fifth = false;
            for i in 1..=5 {
                let r = execute_http_request(&HttpRequestSpec {
                    method: "POST".into(),
                    url: format!("{}/webhook/auto-rb", srv.base_url()),
                    headers: BTreeMap::from([
                        ("Content-Type".into(), "application/json".into()),
                        ("Idempotency-Key".into(), format!("rb-req-{i}")),
                    ]),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(json!({"key": i})),
                    timeout_ms: 5_000,
                })?;
                if r.status != 500 {
                    srv.shutdown();
                    return Ok((
                        false,
                        i,
                        format!("expected 500 from broken canary, got {}", r.status),
                    ));
                }
                if i < 5 && r.headers.contains_key("x-canary-auto-rolled-back") {
                    srv.shutdown();
                    return Ok((
                        false,
                        i,
                        "rolled back prematurely before min_samples=5".into(),
                    ));
                }
                if i == 5 {
                    tripped_on_fifth = r
                        .headers
                        .get("x-canary-auto-rolled-back")
                        .map(String::as_str)
                        == Some("true");
                }
            }
            let recov = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/auto-rb", srv.base_url()),
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("Idempotency-Key".into(), "rb-req-5".into()),
                ]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({"key": 5})),
                timeout_ms: 5_000,
            })?;
            let st = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/workflows/wf-auto-rb/canary", srv.base_url()),
                headers: api_hdrs,
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let prom = srv.render_prometheus();
            srv.shutdown();
            let ok = tripped_on_fifth
                && recov.status == 200
                && recov.body_json["version"] == json!("v1-safe")
                && st.body_json["state"] == json!("rolled_back")
                && st.body_json["weight_pct"] == json!(0)
                && prom.contains("n8n_rs_canary_rollbacks_total{tenant=\"default\",workflow_id=\"wf-auto-rb\",mode=\"auto\"} 1");
            Ok((
                ok,
                6,
                "canary auto-rollback tripped on sample 5/5 (0% canary, Prometheus counter + retry recovered on stable v1)".into(),
            ))
        }
        "min_samples_guard_healthy_canary" => {
            let ctrl = CanaryController::new();
            ctrl.configure(
                "default",
                "wf-guard",
                &CanaryPolicyConfig {
                    stable_version: 1,
                    canary_version: 2,
                    weight_pct: 50,
                    max_error_rate_pct: 25.0,
                    min_samples: 6,
                    window_size: 20,
                    max_p95_latency_us: None,
                    auto_rollback: true,
                },
                None,
                None,
            )?;
            // 1 error + 5 successes = 16.67% <= 25% -> MUST stay Active!
            for (i, ok) in [false, true, true, true, true, true]
                .into_iter()
                .enumerate()
            {
                let (rep, _) = ctrl
                    .record_outcome(
                        "default",
                        "wf-guard",
                        CanaryTrack::Canary,
                        ok,
                        200 + i as u64,
                        1000,
                    )?
                    .ok_or("missing rollout")?;
                if rep.auto_rolled_back || rep.state != CanaryState::Active {
                    return Ok((false, i, "healthy canary rolled back unexpectedly".into()));
                }
            }
            let st = ctrl.status("default", "wf-guard").ok_or("missing status")?;
            let ok = st.state == CanaryState::Active
                && st.weight_pct == 50
                && st.canary_stats.window_samples == 6
                && st.canary_stats.error_rate_pct <= 25.0;
            Ok((
                ok,
                6,
                format!(
                    "min_samples guard & healthy canary window ({:.2}% <= 25%) verified",
                    st.canary_stats.error_rate_pct
                ),
            ))
        }
        "separate_track_windows_and_p95_rollback" => {
            let ctrl = CanaryController::new();
            ctrl.configure(
                "default",
                "wf-p95",
                &CanaryPolicyConfig {
                    stable_version: 1,
                    canary_version: 2,
                    weight_pct: 25,
                    max_error_rate_pct: 50.0,
                    min_samples: 4,
                    window_size: 10,
                    max_p95_latency_us: Some(1_000),
                    auto_rollback: true,
                },
                None,
                None,
            )?;
            for d in [100u64, 120, 140, 160] {
                let _ =
                    ctrl.record_outcome("default", "wf-p95", CanaryTrack::Stable, true, d, 1000)?;
            }
            let mut p95_tripped = false;
            for d in [500u64, 700, 900, 2_500] {
                let (rep, _) = ctrl
                    .record_outcome("default", "wf-p95", CanaryTrack::Canary, true, d, 1001)?
                    .ok_or("missing")?;
                if rep.auto_rolled_back {
                    p95_tripped = rep
                        .rollback_reason
                        .as_deref()
                        .unwrap_or("")
                        .contains("p95 latency");
                }
            }
            let st = ctrl.status("default", "wf-p95").ok_or("missing")?;
            let ok = p95_tripped
                && st.stable_stats.p95_latency_us == 160
                && st.canary_stats.p95_latency_us == 2_500
                && st.state == CanaryState::RolledBack
                && st.weight_pct == 0;
            Ok((
                ok,
                8,
                "separate stable/canary p95 windows & p95 latency budget auto-rollback verified"
                    .into(),
            ))
        }
        "manual_promote_inline_candidate" => {
            let wf_v1 = p14_versioned_webhook_wf("wf-prom", "can-prom", "v1", false)?;
            let wf_v2 = p14_versioned_webhook_wf("wf-prom", "can-prom", "v2-promoted", false)?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "release-mgr".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-prom/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({ "canaryWorkflow": wf_v2, "weightPct": 20 })),
                timeout_ms: 5_000,
            })?;
            let prom = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-prom/canary/promote", srv.base_url()),
                headers: api_hdrs,
                query: BTreeMap::new(),
                body: Some("{}".into()),
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let live = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/can-prom", srv.base_url()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({"key": "after-promote"})),
                timeout_ms: 5_000,
            })?;
            srv.shutdown();
            let ok = prom.status == 200
                && prom.body_json["state"] == json!("promoted")
                && prom.body_json["stable_version"] == json!(2)
                && prom.body_json["weight_pct"] == json!(0)
                && live.status == 200
                && live.body_json["version"] == json!("v2-promoted");
            Ok((
                ok,
                3,
                "inline canary staged -> promoted -> live traffic switched 100% to v2".into(),
            ))
        }
        "manual_rollback_and_audit" => {
            let wf_v1 = p14_versioned_webhook_wf("wf-mrb", "can-mrb", "v1-stable", false)?;
            let wf_v2 = p14_versioned_webhook_wf("wf-mrb", "can-mrb", "v2-cand", false)?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "oncall".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-mrb/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({ "canaryWorkflow": wf_v2, "weightPct": 100 })),
                timeout_ms: 5_000,
            })?;
            let rb = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-mrb/canary/rollback", srv.base_url()),
                headers: api_hdrs,
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({ "reason": "operator aborted rollout" })),
                timeout_ms: 5_000,
            })?;
            let live = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/can-mrb", srv.base_url()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({"key": "after-rb"})),
                timeout_ms: 5_000,
            })?;
            srv.shutdown();
            let ok = rb.status == 200
                && rb.body_json["state"] == json!("rolled_back")
                && rb.body_json["weight_pct"] == json!(0)
                && rb.body_json["rollback_reason"] == json!("operator aborted rollout")
                && live.body_json["version"] == json!("v1-stable");
            Ok((
                ok,
                3,
                "manual canary rollback immediately restored v1 stable traffic".into(),
            ))
        }
        "multi_tenant_isolation_and_rbac" => {
            let wf_a = p14_versioned_webhook_wf("wf-iso", "iso", "v1-a", false)?;
            let wf_a_v2 = p14_versioned_webhook_wf("wf-iso", "iso", "v2-a", false)?;
            let mut tenant_wfs = BTreeMap::new();
            tenant_wfs.insert("tenant-a".to_string(), vec![wf_a]);
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                tenant_workflows: tenant_wfs,
                api_keys: vec![
                    ApiKeySpec {
                        key: "a-admin".into(),
                        tenant_id: "tenant-a".into(),
                        role: TenantRole::Admin,
                        subject: "a-admin".into(),
                        scopes: vec!["*".into()],
                    },
                    ApiKeySpec {
                        key: "a-viewer".into(),
                        tenant_id: "tenant-a".into(),
                        role: TenantRole::Viewer,
                        subject: "a-viewer".into(),
                        scopes: vec!["workflow:read".into()],
                    },
                    ApiKeySpec {
                        key: "b-admin".into(),
                        tenant_id: "tenant-b".into(),
                        role: TenantRole::Admin,
                        subject: "b-admin".into(),
                        scopes: vec!["*".into()],
                    },
                ],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let mk_hdr = |k: &str| {
                BTreeMap::from([
                    ("X-N8N-API-KEY".into(), k.into()),
                    ("Content-Type".into(), "application/json".into()),
                ])
            };
            let set_ok = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-iso/canary", srv.base_url()),
                headers: mk_hdr("a-admin"),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({ "canaryWorkflow": wf_a_v2, "weightPct": 40 })),
                timeout_ms: 5_000,
            })?;
            let viewer_get = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/workflows/wf-iso/canary", srv.base_url()),
                headers: mk_hdr("a-viewer"),
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let viewer_post = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-iso/canary/rollback", srv.base_url()),
                headers: mk_hdr("a-viewer"),
                query: BTreeMap::new(),
                body: Some("{}".into()),
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let tenant_b_get = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/workflows/wf-iso/canary", srv.base_url()),
                headers: mk_hdr("b-admin"),
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            srv.shutdown();
            let ok = set_ok.status == 200
                && viewer_get.status == 200
                && viewer_post.status == 403
                && tenant_b_get.status == 404;
            Ok((ok, 4, "multi-tenant isolation (404 cross-tenant) & RBAC (viewer GET 200 / POST 403) verified".into()))
        }
        "sqlite_persistence_across_restart" => {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
            let db_path = std::env::temp_dir().join(format!(
                "n8n_rs_p14_can_restart_{}_{nanos}.db",
                std::process::id()
            ));
            let wf_v1 = p14_versioned_webhook_wf("wf-persist", "can-persist", "v1", false)?;
            let wf_v2 = p14_versioned_webhook_wf("wf-persist", "can-persist", "v2", false)?;
            let srv1 = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1.clone()],
                db_path: Some(db_path.clone()),
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "ops".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-persist/canary", srv1.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({ "canaryWorkflow": wf_v2, "weightPct": 100 })),
                timeout_ms: 5_000,
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/can-persist", srv1.base_url()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({"key": "before-restart"})),
                timeout_ms: 5_000,
            })?;
            srv1.shutdown();

            let srv2 = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                db_path: Some(db_path.clone()),
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "ops".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let st2 = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/workflows/wf-persist/canary", srv2.base_url()),
                headers: api_hdrs,
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let hit2 = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/can-persist", srv2.base_url()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({"key": "after-restart"})),
                timeout_ms: 5_000,
            })?;
            srv2.shutdown();
            let _ = fs::remove_file(&db_path);
            let _ = fs::remove_file(format!("{}-wal", db_path.display()));
            let _ = fs::remove_file(format!("{}-shm", db_path.display()));
            let ok = st2.status == 200
                && st2.body_json["weight_pct"] == json!(100)
                && st2.body_json["canary_stats"]["total_requests"] == json!(1)
                && hit2.body_json["version"] == json!("v2");
            Ok((
                ok,
                4,
                "SQLite canary rollout & window stats survived server restart cleanly".into(),
            ))
        }
        "cron_split_and_invalid_policy_400" => {
            let wf_v1: Workflow = serde_json::from_value(json!({
                "id": "wf-cron-can",
                "name": "Cron Canary v1",
                "active": true,
                "nodes": [
                    { "id": "1", "name": "Tick", "type": "n8n-nodes-base.scheduleTrigger", "parameters": { "cronExpression": "* * * * *" } },
                    { "id": "2", "name": "Ok", "type": "n8n-nodes-base.set", "parameters": { "assignments": { "assignments": [{ "name": "v", "value": 1, "type": "number" }] } } }
                ],
                "connections": { "Tick": { "main": [[{ "node": "Ok", "type": "main", "index": 0 }]] } }
            }))?;
            let wf_v2: Workflow = serde_json::from_value(json!({
                "id": "wf-cron-can",
                "name": "Cron Canary v2",
                "active": true,
                "nodes": [
                    { "id": "1", "name": "Tick", "type": "n8n-nodes-base.scheduleTrigger", "parameters": { "cronExpression": "* * * * *" } },
                    { "id": "2", "name": "Boom", "type": "n8n-nodes-base.stopAndError", "parameters": { "errorMessage": "cron canary boom" } }
                ],
                "connections": { "Tick": { "main": [[{ "node": "Boom", "type": "main", "index": 0 }]] } }
            }))?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "ops".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let bad_weight = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-cron-can/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({ "canaryWorkflow": wf_v2, "weightPct": 150 })),
                timeout_ms: 5_000,
            })?;
            let ok_cfg = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-cron-can/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({
                    "canaryWorkflow": wf_v2,
                    "weightPct": 100,
                    "maxErrorRatePct": 10.0,
                    "minSamples": 2
                })),
                timeout_ms: 5_000,
            })?;
            let t1 = chrono::DateTime::parse_from_rfc3339("2026-12-10T10:00:00Z")?
                .with_timezone(&chrono::Utc);
            let t2 = chrono::DateTime::parse_from_rfc3339("2026-12-10T10:01:00Z")?
                .with_timezone(&chrono::Utc);
            let t3 = chrono::DateTime::parse_from_rfc3339("2026-12-10T10:02:00Z")?
                .with_timezone(&chrono::Utc);
            let _ = srv.run_cron_tick_at(t1, false)?;
            let _ = srv.run_cron_tick_at(t2, false)?;
            let _ = srv.run_cron_tick_at(t3, false)?;
            let st = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/workflows/wf-cron-can/canary", srv.base_url()),
                headers: api_hdrs,
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            srv.shutdown();
            let ok = bad_weight.status == 400
                && ok_cfg.status == 200
                && st.body_json["state"] == json!("rolled_back")
                && st.body_json["canary_stats"]["total_errors"] == json!(2)
                && st.body_json["stable_stats"]["total_requests"] == json!(1);
            Ok((ok, 4, "cron canary auto-rollback on tick 2 + tick 3 recovery on stable + invalid weight 400 verified".into()))
        }
        other => Err(format!("unsupported canary_scenario.mode '{other}'").into()),
    }
}

fn eval_pass14_e2e_scenario_fixture(
    fixture: Value,
) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let mode = fixture
        .get("pass14_e2e_scenario")
        .and_then(|s| s.get("mode"))
        .and_then(Value::as_str)
        .ok_or("missing pass14_e2e_scenario.mode")?;

    let api_key = "p14-e2e-admin";
    let api_hdrs = BTreeMap::from([
        ("X-N8N-API-KEY".into(), api_key.into()),
        ("Content-Type".into(), "application/json".into()),
    ]);

    match mode {
        "live_canary_schema_sql_promote" => {
            let wf_v1 = p14_schema_sql_webhook_wf("wf-p14-a", "p14-a", "v1-stable", false)?;
            let wf_v2 = p14_schema_sql_webhook_wf("wf-p14-a", "p14-a", "v2-canary", false)?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "ci".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-p14-a/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({ "canaryWorkflow": wf_v2, "weightPct": 50 })),
                timeout_ms: 5_000,
            })?;
            let payload = json!({
                "lines": [
                    { "region": "EU", "amount": 50 },
                    { "region": "EU", "amount": 75 },
                    { "region": "US", "amount": 200 }
                ]
            });
            let mut v1_seen = 0usize;
            let mut v2_seen = 0usize;
            for i in 0..16 {
                let r = execute_http_request(&HttpRequestSpec {
                    method: "POST".into(),
                    url: format!("{}/webhook/p14-a", srv.base_url()),
                    headers: BTreeMap::from([
                        ("Content-Type".into(), "application/json".into()),
                        ("X-Canary-Key".into(), format!("e2e-k-{i}")),
                    ]),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(payload.clone()),
                    timeout_ms: 5_000,
                })?;
                if r.status != 200 || r.body_json["rows"][0]["region"] != json!("US") {
                    srv.shutdown();
                    return Ok((
                        false,
                        i,
                        format!("unexpected schema+sql output: {}", r.body_text),
                    ));
                }
                if r.body_json["version"] == json!("v1-stable") {
                    v1_seen += 1;
                } else if r.body_json["version"] == json!("v2-canary") {
                    v2_seen += 1;
                }
            }
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!(
                    "{}/api/v1/workflows/wf-p14-a/canary/promote",
                    srv.base_url()
                ),
                headers: api_hdrs,
                query: BTreeMap::new(),
                body: Some("{}".into()),
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let after_prom = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/p14-a", srv.base_url()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(payload),
                timeout_ms: 5_000,
            })?;
            srv.shutdown();
            let ok = v1_seen > 0
                && v2_seen > 0
                && after_prom.status == 200
                && after_prom.body_json["version"] == json!("v2-canary")
                && after_prom.body_json["rows"][1]["total"] == json!(125);
            Ok((ok, 18, format!("live canary SchemaValidate+SqlTransform split (v1={v1_seen}, v2={v2_seen}) + promote verified")))
        }
        "live_canary_auto_rollback_dlq_otlp" => {
            let wf_v1 = p14_schema_sql_webhook_wf("wf-p14-b", "p14-b", "v1-lenient", false)?;
            let wf_v2 = p14_schema_sql_webhook_wf("wf-p14-b", "p14-b", "v2-strict", true)?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1],
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "ci".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-p14-b/canary", srv.base_url()),
                headers: api_hdrs,
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({
                    "canaryWorkflow": wf_v2,
                    "weightPct": 100,
                    "maxErrorRatePct": 10.0,
                    "minSamples": 3
                })),
                timeout_ms: 5_000,
            })?;
            let bad_payload = json!({ "lines": [{ "region": "BAD", "amount": -1 }] });
            for i in 1..=3 {
                let r = execute_http_request(&HttpRequestSpec {
                    method: "POST".into(),
                    url: format!("{}/webhook/p14-b", srv.base_url()),
                    headers: BTreeMap::from([
                        ("Content-Type".into(), "application/json".into()),
                        ("Idempotency-Key".into(), format!("dlq-k-{i}")),
                    ]),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(bad_payload.clone()),
                    timeout_ms: 5_000,
                })?;
                if r.status != 500 {
                    srv.shutdown();
                    return Ok((
                        false,
                        i,
                        "expected failOnInvalid 500 from strict canary v2".into(),
                    ));
                }
            }
            // Retry key 3 -> now routed to lenient v1 which returns structured 422 JSON-Pointer errors!
            let recov = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/p14-b", srv.base_url()),
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("Idempotency-Key".into(), "dlq-k-3".into()),
                ]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(bad_payload),
                timeout_ms: 5_000,
            })?;
            let dlqs = srv.list_dead_letters(None, Some("wf-p14-b"), 20)?;
            let otlp = srv.trace_collector().export_otlp_json();
            let otlp_val = validate_otlp_span_tree(&otlp, None);
            let otlp_str = serde_json::to_string(&otlp)?;
            srv.shutdown();
            let ok = recov.status == 422
                && recov.headers.get("x-canary-track").map(String::as_str) == Some("stable")
                && dlqs.len() == 3
                && otlp_val.valid
                && otlp_str.contains("n8n.canary.auto_rolled_back");
            Ok((ok, 4, "canary auto-rollback + 3 DLQ captures + valid OTLP span tags + v1 structured 422 recovery verified".into()))
        }
        "multi_tenant_canary_sandbox_metrics" => {
            let sandbox_err = run_sql_transform(
                &[json!({"id": 1})],
                "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
                &SqlTransformOptions::default(),
            )
            .is_err();
            let pragma_err = run_sql_transform(
                &[json!({"id": 1})],
                "PRAGMA database_list",
                &SqlTransformOptions::default(),
            )
            .is_err();
            let schema_res = validate_json_schema(
                &json!({"sku": "X", "qty": -2}),
                &json!({
                    "type": "object",
                    "required": ["sku", "qty"],
                    "properties": {
                        "sku": {"type": "string", "minLength": 3},
                        "qty": {"type": "integer", "minimum": 1}
                    }
                }),
            )?;
            let wf_a = p14_versioned_webhook_wf("wf-mt", "mt-a", "v1", false)?;
            let wf_a2 = p14_versioned_webhook_wf("wf-mt", "mt-a", "v2", false)?;
            let mut tw = BTreeMap::new();
            tw.insert("alpha".to_string(), vec![wf_a]);
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                tenant_workflows: tw,
                api_keys: vec![
                    ApiKeySpec {
                        key: "alpha-k".into(),
                        tenant_id: "alpha".into(),
                        role: TenantRole::Admin,
                        subject: "alpha".into(),
                        scopes: vec!["*".into()],
                    },
                    ApiKeySpec {
                        key: "beta-k".into(),
                        tenant_id: "beta".into(),
                        role: TenantRole::Admin,
                        subject: "beta".into(),
                        scopes: vec!["*".into()],
                    },
                ],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-mt/canary", srv.base_url()),
                headers: BTreeMap::from([
                    ("X-N8N-API-KEY".into(), "alpha-k".into()),
                    ("Content-Type".into(), "application/json".into()),
                ]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({"canaryWorkflow": wf_a2, "weightPct": 60})),
                timeout_ms: 5_000,
            })?;
            let cross = execute_http_request(&HttpRequestSpec {
                method: "GET".into(),
                url: format!("{}/api/v1/workflows/wf-mt/canary", srv.base_url()),
                headers: BTreeMap::from([("X-N8N-API-KEY".into(), "beta-k".into())]),
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let prom = srv.render_prometheus();
            srv.shutdown();
            let ok = sandbox_err
                && pragma_err
                && !schema_res.valid
                && schema_res.errors.len() == 2
                && cross.status == 404
                && prom.contains(
                    "n8n_rs_canary_weight_pct{tenant=\"alpha\",workflow_id=\"wf-mt\"} 60",
                );
            Ok((ok, 6, "multi-tenant canary isolation + SqlTransform ATTACH/PRAGMA block + SchemaValidate + Prometheus verified".into()))
        }
        "flagship_full_stack" => {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
            let db_path = std::env::temp_dir().join(format!(
                "n8n_rs_p14_flagship_{}_{nanos}.db",
                std::process::id()
            ));
            let wf_v1 = p14_schema_sql_webhook_wf("wf-flag14", "flag14", "v1-stable", false)?;
            let wf_v2_bad = p14_versioned_webhook_wf("wf-flag14", "flag14", "v2-buggy", true)?;
            let wf_v3_good =
                p14_schema_sql_webhook_wf("wf-flag14", "flag14", "v3-analytics", false)?;
            let srv = WebhookServer::start(ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                inline_workflows: vec![wf_v1.clone()],
                db_path: Some(db_path.clone()),
                api_keys: vec![ApiKeySpec {
                    key: api_key.into(),
                    tenant_id: "default".into(),
                    role: TenantRole::Admin,
                    subject: "release-bot".into(),
                    scopes: vec!["*".into()],
                }],
                enable_cron_runner: false,
                ..ServerConfig::default()
            })?;
            let valid_body = json!({
                "lines": [
                    {"region": "EU", "amount": 100},
                    {"region": "EU", "amount": 150},
                    {"region": "US", "amount": 400}
                ]
            });

            // 1. Stage broken v2 -> trip auto-rollback at 3 samples
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-flag14/canary", srv.base_url()),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(json!({
                    "canaryWorkflow": wf_v2_bad,
                    "weightPct": 100,
                    "maxErrorRatePct": 15.0,
                    "minSamples": 3
                })),
                timeout_ms: 5_000,
            })?;
            for i in 1..=3 {
                let _ = execute_http_request(&HttpRequestSpec {
                    method: "POST".into(),
                    url: format!("{}/webhook/flag14", srv.base_url()),
                    headers: BTreeMap::from([
                        ("Content-Type".into(), "application/json".into()),
                        ("Idempotency-Key".into(), format!("fl-bad-{i}")),
                    ]),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(valid_body.clone()),
                    timeout_ms: 5_000,
                })?;
            }
            // 2. Verify recovery on stable v1
            let recov = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/flag14", srv.base_url()),
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("Idempotency-Key".into(), "fl-bad-3".into()),
                ]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(valid_body.clone()),
                timeout_ms: 5_000,
            })?;
            // 3. Stage v3 canary at 50%, validate sticky traffic, then promote to v3
            let _ = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/api/v1/workflows/wf-flag14/canary", srv.base_url()),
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
            })?;
            let prom = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!(
                    "{}/api/v1/workflows/wf-flag14/canary/promote",
                    srv.base_url()
                ),
                headers: api_hdrs.clone(),
                query: BTreeMap::new(),
                body: Some("{}".into()),
                body_json: None,
                timeout_ms: 5_000,
            })?;
            let post = execute_http_request(&HttpRequestSpec {
                method: "POST".into(),
                url: format!("{}/webhook/flag14", srv.base_url()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                query: BTreeMap::new(),
                body: None,
                body_json: Some(valid_body),
                timeout_ms: 5_000,
            })?;
            let otlp = srv.trace_collector().export_otlp_json();
            let otlp_val = validate_otlp_span_tree(&otlp, None);
            srv.shutdown();

            // 4. Verify SQLite persistence after shutdown
            let st = Storage::open(&db_path)?;
            let bundle = st
                .get_canary_bundle("wf-flag14")?
                .ok_or("missing persisted canary")?;
            let audit = st.list_workflow_audit("wf-flag14", 20)?;
            drop(st);
            let _ = fs::remove_file(&db_path);
            let _ = fs::remove_file(format!("{}-wal", db_path.display()));
            let _ = fs::remove_file(format!("{}-shm", db_path.display()));

            let has_auto_rb_audit = audit.iter().any(|a| a.action == "canary_auto_rollback");
            let has_prom_audit = audit.iter().any(|a| a.action == "canary_promote");
            let ok = recov.status == 200
                && recov.body_json["version"] == json!("v1-stable")
                && prom.status == 200
                && post.status == 200
                && post.body_json["version"] == json!("v3-analytics")
                && post.body_json["rows"][0]["total"] == json!(400)
                && post.body_json["rows"][1]["total"] == json!(250)
                && bundle.record.state == CanaryState::Promoted
                && bundle.record.stable_version == 3
                && has_auto_rb_audit
                && has_prom_audit
                && otlp_val.valid;
            Ok((ok, 10, "Pass 14 flagship: v2 auto-rollback -> v1 recovery -> v3 SchemaValidate+SqlTransform promote -> OTLP + SQLite audit verified".into()))
        }
        other => Err(format!("unsupported pass14_e2e_scenario.mode '{other}'").into()),
    }
}

fn eval_fixture(mut fixture: Value) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    if fixture.get("canary_scenario").is_some() {
        return eval_canary_scenario_fixture(fixture);
    }
    if fixture.get("pass14_e2e_scenario").is_some() {
        return eval_pass14_e2e_scenario_fixture(fixture);
    }
    if fixture.get("cluster_scenario").is_some() {
        return eval_cluster_scenario_fixture(fixture);
    }
    if fixture.get("telemetry_scenario").is_some() {
        return eval_telemetry_scenario_fixture(fixture);
    }
    if fixture.get("chaos_scenario").is_some() {
        return eval_chaos_scenario_fixture(fixture);
    }
    if fixture.get("pass13_e2e_scenario").is_some() {
        return eval_pass13_e2e_scenario_fixture(fixture);
    }
    if fixture.get("lint_scenario").is_some() {
        return eval_lint_scenario_fixture(fixture);
    }
    if fixture.get("secrets_rotation_scenario").is_some() {
        return eval_secrets_rotation_scenario_fixture(fixture);
    }
    if fixture.get("schedule_engine_scenario").is_some() {
        return eval_schedule_engine_scenario_fixture(fixture);
    }
    if fixture.get("resilience_scenario").is_some() {
        return eval_resilience_scenario_fixture(fixture);
    }
    if fixture.get("debugger_scenario").is_some() {
        return eval_debugger_scenario_fixture(fixture);
    }
    if fixture.get("profiler_scenario").is_some() {
        return eval_profiler_scenario_fixture(fixture);
    }
    if fixture.get("oauth2_scenario").is_some() {
        return eval_oauth2_scenario_fixture(fixture);
    }
    if fixture.get("fts5_search_scenario").is_some() {
        return eval_fts5_search_scenario_fixture(fixture);
    }
    if fixture.get("versioning_scenario").is_some() {
        return eval_versioning_scenario_fixture(fixture);
    }
    if fixture.get("multi_run_scenario").is_some() {
        return eval_multi_run_scenario_fixture(fixture);
    }
    if fixture.get("queue_scenario").is_some() {
        return eval_queue_scenario_fixture(fixture);
    }
    if fixture.get("cron_scheduler_ticks").is_some() {
        return eval_cron_scheduler_fixture(fixture);
    }
    if fixture.get("live_webhook_requests").is_some() {
        return eval_live_server_fixture(fixture);
    }

    let mock_server = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_reqs = fixture
            .get("mock_http_expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .or_else(|| {
                fixture
                    .get("expected")
                    .and_then(|e| e.get("http_requests"))
                    .and_then(Value::as_array)
                    .map(Vec::len)
            })
            .unwrap_or(routes.len());
        let server = spawn_mock_http_server(routes, expected_reqs)?;
        for key in [
            "workflow",
            "sub_workflows",
            "encrypted_credentials",
            "secrets_config",
            "input_items",
        ] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_SERVER_URL}}", &server.base_url);
            }
        }
        Some((server.captured, server.handle))
    } else {
        None
    };

    let mock_s3 = if let Some(s3_val) = fixture.get("mock_s3") {
        let cfg: MockS3Config = serde_json::from_value(s3_val.clone())?;
        let srv = spawn_mock_s3_server(cfg)?;
        for key in [
            "workflow",
            "sub_workflows",
            "encrypted_credentials",
            "secrets_config",
            "input_items",
        ] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_S3_URL}}", &srv.base_url);
            }
        }
        Some((srv.verified_count, srv.handle))
    } else {
        None
    };

    let mock_redis = if let Some(redis_val) = fixture.get("mock_redis") {
        let cfg: MockRedisConfig = serde_json::from_value(redis_val.clone())?;
        let srv = spawn_mock_redis_server(cfg)?;
        let port_str = srv.port.to_string();
        for key in [
            "workflow",
            "sub_workflows",
            "encrypted_credentials",
            "secrets_config",
            "input_items",
        ] {
            if let Some(val) = fixture.get_mut(key) {
                replace_placeholder(val, "{{MOCK_REDIS_PORT}}", &port_str);
            }
        }
        Some(srv.handle)
    } else {
        None
    };

    let wf: Workflow = serde_json::from_value(fixture["workflow"].clone())?;
    let val_report = validate_workflow(&wf);
    if !val_report.valid {
        return Ok((
            false,
            0,
            format!("validation failed: {}", val_report.errors.join("; ")),
        ));
    }

    let mut opts = ExecutionOptions::default();

    if let Some(sc_val) = fixture.get("secrets_config") {
        let mut sc: SecretsConfig = serde_json::from_value(sc_val.clone())?;
        sc.http_security_policy.ssrf_protection = false;
        opts.secrets = Some(Arc::new(SecretsManager::new(sc)));
    }

    if let Some(sub_val) = fixture.get("sub_workflows") {
        let subs: BTreeMap<String, Workflow> = serde_json::from_value(sub_val.clone())?;
        opts.sub_workflows = subs;
    }

    if let Some(err_val) = fixture.get("error_workflows") {
        let errs: BTreeMap<String, Workflow> = serde_json::from_value(err_val.clone())?;
        opts.error_workflows = errs;
    }

    if let Some(opts_val) = fixture.get("options") {
        let fopts: FixtureOptions = serde_json::from_value(opts_val.clone())?;
        if let Some(max_ins) = fopts.max_code_instructions {
            opts.max_code_instructions = max_ins;
        }
        if let Some(max_depth) = fopts.max_subworkflow_depth {
            opts.max_subworkflow_depth = max_depth;
        }
        if let Some(strict_cycle) = fopts.strict_subworkflow_cycle_guard {
            opts.strict_subworkflow_cycle_guard = strict_cycle;
        }
        if let Some(live_pg) = fopts.live_postgres {
            opts.live_postgres = live_pg;
        }
        if let Some(policy) = fopts.http_security_policy {
            opts.http_security_policy = policy;
        }
        if let Some(tok) = fopts.resume_webhook_token {
            opts.resume_webhook_token = Some(tok);
        }
        if let Some(payload) = fopts.resume_webhook_payload {
            opts.resume_webhook_payload = Some(payload);
        }
        if let Some(now_str) = fopts.now_override {
            let dt = chrono::DateTime::parse_from_rfc3339(&now_str)?.with_timezone(&chrono::Utc);
            opts.now_override = Some(dt);
        }
        if let Some(eid) = fopts.execution_id {
            opts.execution_id = Some(eid);
        }
        if let Some(emode) = fopts.execution_mode {
            opts.execution_mode = emode;
        }
        opts.env = fopts.env;
        opts.vars = fopts.vars;
    }

    let mut zero_leak_secrets: Vec<String> = Vec::new();
    let mut cred_storage: Option<Storage> = None;

    if let Some(cred_val) = fixture.get("encrypted_credentials") {
        let spec: FixtureEncryptedCredentials = serde_json::from_value(cred_val.clone())?;
        let old_cipher = CredentialCipher::from_passphrase(&spec.encryption_key)?;
        let storage = Storage::open_in_memory()?;
        for item in &spec.items {
            storage.save_credential(
                &old_cipher,
                &item.id,
                &item.name,
                &item.cred_type,
                &item.data,
            )?;
            // Confirm plaintext secret is NOT stored in raw SQLite ciphertext
            if let Some(ct) = storage.raw_credential_ciphertext(&item.id)? {
                let raw_json = serde_json::to_string(&item.data)?;
                if ct.windows(raw_json.len()).any(|w| w == raw_json.as_bytes()) {
                    return Ok((
                        false,
                        0,
                        "encrypted credential leaked plaintext in SQLite ciphertext".into(),
                    ));
                }
            }
        }
        let active_cipher = if let Some(ref new_key) = spec.rotate_to_key {
            let new_cipher = CredentialCipher::from_passphrase(new_key)?;
            let rotated = storage.rotate_credential_key(&old_cipher, &new_cipher)?;
            if rotated != spec.items.len() {
                return Ok((
                    false,
                    0,
                    format!(
                        "key rotation count mismatch: expected {}, got {rotated}",
                        spec.items.len()
                    ),
                ));
            }
            if storage.load_all_credentials(&old_cipher).is_ok() {
                return Ok((
                    false,
                    0,
                    "old encryption key unexpectedly succeeded after key rotation".into(),
                ));
            }
            new_cipher
        } else {
            old_cipher
        };
        opts.credentials = storage.load_all_credentials(&active_cipher)?;
        zero_leak_secrets = spec.assert_zero_leak_secrets;
        cred_storage = Some(storage);
    }

    let items: Vec<Value> = serde_json::from_value(fixture["input_items"].clone())?;
    let exec_res = execute_workflow_with_options(&wf, items, &opts);

    // Zero-leak verification across error message, ExecutionResult JSON, and persisted SQLite row
    if !zero_leak_secrets.is_empty() {
        let now_str = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let serialized_outcome = match &exec_res {
            Ok(res) => {
                if let Some(ref st) = cred_storage {
                    let eid =
                        st.enqueue_execution("wf-zero-leak", &wf.name, "manual", &[], None)?;
                    let _ = st.transition_execution_running(&eid)?;
                    st.complete_execution_success(
                        &eid,
                        res.total_duration_us,
                        res,
                        &opts.credentials,
                    )?;
                    if let Some(rec) = st.get_execution(&eid)? {
                        let rec_json = serde_json::to_string(&rec)?;
                        for sec in &zero_leak_secrets {
                            if rec_json.contains(sec.as_str()) {
                                return Ok((
                                    false,
                                    0,
                                    "credential secret leaked into persisted SQLite execution row"
                                        .into(),
                                ));
                            }
                        }
                    }
                }
                serde_json::to_string(res)?
            }
            Err(err) => {
                let err_s = err.to_string();
                if let Some(ref st) = cred_storage {
                    let eid =
                        st.enqueue_execution("wf-zero-leak", &wf.name, "manual", &[], None)?;
                    let _ = st.transition_execution_running(&eid)?;
                    st.complete_execution_error(
                        &eid,
                        1,
                        &BTreeMap::new(),
                        &[],
                        &[],
                        None,
                        &err_s,
                        &opts.credentials,
                    )?;
                    let _ = now_str;
                    if let Some(rec) = st.get_execution(&eid)? {
                        let rec_json = serde_json::to_string(&rec)?;
                        for sec in &zero_leak_secrets {
                            if rec_json.contains(sec.as_str()) {
                                return Ok((
                                    false,
                                    0,
                                    "credential secret leaked into persisted SQLite error row"
                                        .into(),
                                ));
                            }
                        }
                    }
                }
                err_s
            }
        };
        for sec in &zero_leak_secrets {
            if serialized_outcome.contains(sec.as_str()) {
                return Ok((
                    false,
                    0,
                    "credential secret leaked in workflow execution output/error".into(),
                ));
            }
        }
    }

    let server_reqs = if let Some((captured, handle)) = mock_server {
        let _ = handle.join();
        let guard = captured
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;
        Some(
            guard
                .iter()
                .map(|r| CapturedServerRequest {
                    raw_head: r.raw_head.clone(),
                    raw_body: r.raw_body.clone(),
                })
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };

    if let Some((_verified, handle)) = mock_s3 {
        let _ = handle.join();
    }
    if let Some(handle) = mock_redis {
        let _ = handle.join();
    }

    let Some(exp_val) = fixture.get("expected") else {
        return Ok((
            false,
            0,
            "fixture missing 'expected' assertion block".into(),
        ));
    };
    let expected: ExpectedAssertions = serde_json::from_value(exp_val.clone())?;

    if let Some(ref exp_err_sub) = expected.expect_error_contains {
        return match exec_res {
            Err(e) if e.to_string().contains(exp_err_sub) => Ok((
                true,
                1,
                format!("guard/error matched expected '{exp_err_sub}'"),
            )),
            Err(e) => Ok((
                false,
                0,
                format!("error mismatch: expected '{exp_err_sub}', got '{e}'"),
            )),
            Ok(_) => Ok((
                false,
                0,
                format!("expected execution error containing '{exp_err_sub}', but succeeded"),
            )),
        };
    }

    let res = exec_res?;
    match verify_assertions(&res, &expected, server_reqs.as_deref()) {
        Ok(()) => {
            let extra = if !res.http_requests.is_empty() {
                format!(
                    "{} nodes, {} HTTP req(s) verified",
                    res.trace.len(),
                    res.http_requests.len()
                )
            } else if res.webhook_response.is_some() {
                format!("{} nodes, webhook response verified", res.trace.len())
            } else if !res.errors.is_empty() {
                format!(
                    "{} nodes, {} error(s) routed",
                    res.trace.len(),
                    res.errors.len()
                )
            } else {
                format!("{} node run(s), exact output match", res.trace.len())
            };
            Ok((true, res.trace.len(), extra))
        }
        Err(msg) => Ok((false, res.trace.len(), msg)),
    }
}

fn run_verify(
    strict: bool,
    live_oracle: bool,
    write_reports: bool,
) -> Result<ParityReport, Box<dyn std::error::Error>> {
    let manifest_path = PathBuf::from("parity/manifest.json");
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    let mut results = Vec::new();
    let mut passed = 0usize;

    for c in &manifest.cases {
        let fixture_str = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
        let fixture: Value = serde_json::from_str(&fixture_str)?;
        let t0 = Instant::now();
        let (ok, nodes_executed, detail) = eval_fixture(fixture)?;
        let elapsed_us = t0.elapsed().as_micros();
        if ok {
            passed += 1;
        }
        results.push(CaseReport {
            id: c.id.clone(),
            category: c.category.clone(),
            description: c.description.clone(),
            passed: ok,
            elapsed_us,
            nodes_executed,
            detail,
        });
    }

    let total = results.len();
    let pass_rate_pct = if total == 0 {
        100.0
    } else {
        (passed as f64) * 100.0 / (total as f64)
    };
    let report = ParityReport {
        repo: manifest.repo.clone(),
        upstream: manifest.upstream.clone(),
        passed,
        total,
        pass_rate_pct,
        live_oracle,
        cases: results,
    };

    if write_reports {
        fs::write(
            "parity/parity-report.json",
            serde_json::to_string_pretty(&report)?,
        )?;

        let mut md = format!(
            "# Parity Scoreboard — {}\n\nUpstream target: `{}`\n\n**Recorded Corpus Score:** `{}/{}` ({:.1}%)\n\n| Case | Category | Status | Time (us) | Detail |\n|---|---|---|---:|---|\n",
            report.repo, report.upstream, report.passed, report.total, report.pass_rate_pct
        );
        for c in &report.cases {
            let icon = if c.passed { "PASS" } else { "FAIL" };
            md.push_str(&format!(
                "| `{}` | {} | {icon} | {} | {} |\n",
                c.id,
                c.category,
                c.elapsed_us,
                c.detail.replace('|', "\\|")
            ));
        }
        fs::write("PARITY.md", md)?;
        println!(
            "Parity: {}/{} ({:.1}%)",
            report.passed, report.total, report.pass_rate_pct
        );
    }

    if live_oracle {
        run_live_pg16_docker_oracle_check()?;
    }

    if strict && passed != total {
        for c in &report.cases {
            if !c.passed {
                eprintln!("FAIL [{}]: {}", c.id, c.detail);
            }
        }
        return Err(format!("parity gate failed: {}/{}", passed, total).into());
    }
    Ok(report)
}

struct DockerOracleGuard {
    name: String,
}

impl Drop for DockerOracleGuard {
    fn drop(&mut self) {
        let _ = ProcessCommand::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

fn run_live_pg16_docker_oracle_check() -> Result<(), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let container_name = format!("n8n-rs-pg16-parity-{}-{}", std::process::id(), nanos);
    let pw = "parity_pg16_secret";

    let out = ProcessCommand::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &container_name,
            "-e",
            "POSTGRES_USER=n8n",
            "-e",
            &format!("POSTGRES_PASSWORD={pw}"),
            "-e",
            "POSTGRES_DB=parity_db",
            "-p",
            "127.0.0.1:0:5432",
            "postgres:16-alpine",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "live PG16 oracle docker run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let _guard = DockerOracleGuard {
        name: container_name.clone(),
    };

    let port_out = ProcessCommand::new("docker")
        .args(["port", &container_name, "5432/tcp"])
        .output()?;
    let port_line = String::from_utf8_lossy(&port_out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let port: u16 = port_line
        .rsplit(':')
        .next()
        .ok_or("missing docker port mapping")?
        .parse()?;
    let conn_url = format!("postgres://n8n:{pw}@127.0.0.1:{port}/parity_db");

    let probe_wf: Workflow = serde_json::from_value(json!({
        "name": "PG16 Parity Readiness",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Probe", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "executeQuery",
                "query": "SELECT 1 AS ok"
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Probe", "type": "main", "index": 0}]]}}
    }))?;
    let live_opts = ExecutionOptions {
        live_postgres: true,
        ..ExecutionOptions::default()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut ready = false;
    while Instant::now() < deadline {
        if execute_workflow_with_options(&probe_wf, vec![json!({})], &live_opts).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !ready {
        return Err("live PG16 oracle container did not become ready within 30s".into());
    }

    let diff_wf: Workflow = serde_json::from_value(json!({
        "name": "PG16 Live Differential Oracle",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Ins", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "insert",
                "returning": true,
                "useTransaction": true,
                "setupQueries": ["DROP TABLE IF EXISTS parity_items", "CREATE TABLE parity_items (id TEXT PRIMARY KEY, label TEXT NOT NULL, score INTEGER NOT NULL)"],
                "table": "parity_items",
                "columns": {"value": {"id": "={{ $json.id }}", "label": "={{ $json.label }}", "score": "={{ $json.score }}"}}
            }},
            {"id": "3", "name": "Sel", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "select",
                "options": {"executeOnce": true},
                "table": "parity_items",
                "orderBy": "id"
            }}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Ins", "type": "main", "index": 0}]]},
            "Ins": {"main": [[{"node": "Sel", "type": "main", "index": 0}]]}
        }
    }))?;

    let items = vec![
        json!({"id": "P-1", "label": "alpha", "score": 90}),
        json!({"id": "P-2", "label": "'; DROP TABLE parity_items; --", "score": 75}),
    ];
    let pg_res = execute_workflow_with_options(&diff_wf, items.clone(), &live_opts)?;
    let sqlite_res = execute_workflow_with_options(&diff_wf, items, &ExecutionOptions::default())?;
    if pg_res.node_outputs.get("Ins") != sqlite_res.node_outputs.get("Ins")
        || pg_res.node_outputs.get("Sel") != sqlite_res.node_outputs.get("Sel")
    {
        return Err("live PG16 oracle output differed from embedded SQLite parity model".into());
    }

    // Expanded Pass 5 Live PG16 Oracle: Batch UPSERT + Multi-Table JOIN ETL + ErrorTrigger DLQ
    let upsert_join_wf: Workflow = serde_json::from_value(json!({
        "name": "PG16 Live Upsert & Multi-Table JOIN ETL Oracle",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "UpsertSku", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "upsert",
                "returning": true,
                "useTransaction": true,
                "setupQueries": [
                    "DROP TABLE IF EXISTS parity_orders",
                    "DROP TABLE IF EXISTS parity_skus",
                    "CREATE TABLE parity_skus (sku TEXT PRIMARY KEY, tier TEXT NOT NULL, price INTEGER NOT NULL)",
                    "INSERT INTO parity_skus (sku, tier, price) VALUES ('S1', 'pro', 100)",
                    "CREATE TABLE parity_orders (id TEXT PRIMARY KEY, sku TEXT NOT NULL REFERENCES parity_skus(sku), qty INTEGER NOT NULL)",
                    "INSERT INTO parity_orders (id, sku, qty) VALUES ('O1', 'S1', 2)"
                ],
                "table": "parity_skus",
                "matchingColumns": ["sku"],
                "columns": {"value": {"sku": "={{ $json.sku }}", "tier": "={{ $json.tier }}", "price": "={{ $json.price }}"}}
            }},
            {"id": "3", "name": "JoinAgg", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "executeQuery",
                "options": {"executeOnce": true},
                "query": "SELECT s.tier AS tier, SUM(o.qty * s.price) AS revenue FROM parity_skus s INNER JOIN parity_orders o ON o.sku = s.sku GROUP BY s.tier ORDER BY tier ASC"
            }}
        ],
        "connections": {
            "Start": {"main": [[{"node": "UpsertSku", "type": "main", "index": 0}]]},
            "UpsertSku": {"main": [[{"node": "JoinAgg", "type": "main", "index": 0}]]}
        }
    }))?;
    let upsert_items = vec![
        json!({"sku": "S1", "tier": "enterprise", "price": 250}),
        json!({"sku": "S2", "tier": "starter", "price": 50}),
    ];
    let pg_uj = execute_workflow_with_options(&upsert_join_wf, upsert_items.clone(), &live_opts)?;
    let sq_uj =
        execute_workflow_with_options(&upsert_join_wf, upsert_items, &ExecutionOptions::default())?;
    if pg_uj.node_outputs.get("UpsertSku") != sq_uj.node_outputs.get("UpsertSku")
        || pg_uj.node_outputs.get("JoinAgg") != sq_uj.node_outputs.get("JoinAgg")
    {
        return Err("live PG16 UPSERT/JOIN oracle output differed from SQLite parity model".into());
    }

    // ErrorTrigger dead-letter routing on PG16 constraint violation
    let dlq_wf: Workflow = serde_json::from_value(json!({
        "id": "parity-pg16-dlq",
        "name": "Parity PG16 DLQ",
        "nodes": [
            {"id": "1", "name": "ErrTrig", "type": "n8n-nodes-base.errorTrigger", "parameters": {}},
            {"id": "2", "name": "RecordDlq", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "insert",
                "returning": true,
                "setupQueries": [
                    "DROP TABLE IF EXISTS parity_dlq",
                    "CREATE TABLE parity_dlq (id TEXT PRIMARY KEY, failed_node TEXT NOT NULL)"
                ],
                "table": "parity_dlq",
                "columns": {"value": {"id": "D1", "failed_node": "={{ $json.execution.lastNodeExecuted }}"}}
            }}
        ],
        "connections": {"ErrTrig": {"main": [[{"node": "RecordDlq", "type": "main", "index": 0}]]}}
    }))?;
    let fail_wf: Workflow = serde_json::from_value(json!({
        "id": "parity-pg16-fail",
        "name": "Parity PG16 Fail",
        "settings": {"errorWorkflow": "parity-pg16-dlq"},
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "BadIns", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "insert",
                "setupQueries": [
                    "DROP TABLE IF EXISTS parity_strict",
                    "CREATE TABLE parity_strict (id TEXT PRIMARY KEY, amt INTEGER NOT NULL CHECK (amt > 0))"
                ],
                "table": "parity_strict",
                "columns": {"value": {"id": "X1", "amt": -5}}
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "BadIns", "type": "main", "index": 0}]]}}
    }))?;
    let mut dlq_opts = live_opts;
    dlq_opts
        .error_workflows
        .insert("parity-pg16-dlq".to_string(), dlq_wf);
    let dlq_exec = execute_workflow_with_options(&fail_wf, vec![json!({})], &dlq_opts)?;
    let dlq_node = dlq_exec
        .error_workflow_result
        .as_deref()
        .and_then(|r| r.node_outputs.get("RecordDlq"))
        .and_then(|b| b.first())
        .and_then(|v| v.first())
        .and_then(|o| o.get("failed_node"))
        .and_then(Value::as_str);
    if dlq_node != Some("BadIns") {
        return Err(format!("live PG16 errorTrigger DLQ failed: got {dlq_node:?}").into());
    }

    // Pass 6 End-to-End Multi-Integration Live PG16 Oracle:
    // Webhook -> Stripe replay-window verify -> PG16 UPSERT -> Redis RESP3 cache -> S3 SigV4 archive -> AI Agent summary -> Slack Block Kit notify
    let s3_srv = spawn_mock_s3_server(MockS3Config {
        access_key_id: "TESTACCESSKEY0000001".to_string(),
        secret_access_key: "test-secret-access-key-000001".to_string(),
        verify_sigv4: true,
        expected_requests: 1,
    })?;
    let redis_srv = spawn_mock_redis_server(MockRedisConfig {
        password: None,
        expected_connections: 2,
    })?;
    let http_srv = spawn_mock_http_server(
        vec![
            MockHttpRoute {
                method: "POST".to_string(),
                path_prefix: "/v1/chat/completions".to_string(),
                status: 200,
                status_text: "OK".to_string(),
                headers: BTreeMap::new(),
                body: json!({
                    "choices": [{"message": {"role": "assistant", "content": "Invoice inv_pg16_9001 ($49.00) persisted to PG16, cached in Redis, and archived to S3."}}]
                }),
                raw_body: None,
                raw_body_repeat_bytes: None,
                sequence: Vec::new(),
            },
            MockHttpRoute {
                method: "POST".to_string(),
                path_prefix: "/api/chat.postMessage".to_string(),
                status: 200,
                status_text: "OK".to_string(),
                headers: BTreeMap::new(),
                body: json!({"ok": true, "channel": "C-BILLING", "ts": "1770000100.000200"}),
                raw_body: None,
                raw_body_repeat_bytes: None,
                sequence: Vec::new(),
            },
        ],
        2,
    )?;

    let stripe_secret = "whsec_pg16_e2e_demo";
    let event_ts = 1_770_000_050i64;
    let raw_event = r#"{"id":"evt_pg16_1","type":"invoice.paid","data":{"object":{"id":"inv_pg16_9001","customer":"cus_pg16_1","amount_paid":4900}}}"#;
    let sig_hex = compute_hmac_sha256_hex(
        stripe_secret.as_bytes(),
        format!("{event_ts}.{raw_event}").as_bytes(),
    )?;
    let stripe_sig = format!("t={event_ts},v1={sig_hex}");

    let e2e_wf: Workflow = serde_json::from_value(json!({
        "id": "pg16-multi-integration-e2e",
        "name": "PG16 Multi-Integration E2E",
        "active": true,
        "nodes": [
            {"id": "1", "name": "StripeHook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "stripe/e2e"}},
            {"id": "2", "name": "VerifyStripe", "type": "n8n-nodes-base.stripe", "parameters": {
                "resource": "webhook",
                "operation": "verifySignature",
                "webhookSecret": stripe_secret,
                "toleranceSeconds": 300
            }},
            {"id": "3", "name": "PgUpsert", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "upsert",
                "returning": true,
                "setupQueries": [
                    "DROP TABLE IF EXISTS e2e_invoices",
                    "CREATE TABLE e2e_invoices (id TEXT PRIMARY KEY, customer TEXT NOT NULL, amount_cents INTEGER NOT NULL)"
                ],
                "table": "e2e_invoices",
                "matchingColumns": ["id"],
                "columns": {"value": {
                    "id": "={{ $json.event.data.object.id }}",
                    "customer": "={{ $json.event.data.object.customer }}",
                    "amount_cents": "={{ $json.event.data.object.amount_paid }}"
                }}
            }},
            {"id": "4", "name": "RedisCacheSet", "type": "n8n-nodes-base.redis", "parameters": {
                "host": "127.0.0.1",
                "port": redis_srv.port,
                "respVersion": 3,
                "operation": "set",
                "key": "={{ 'invoice:' + $json.id }}",
                "value": "={{ JSON.stringify($json) }}",
                "ttl": 3600
            }},
            {"id": "5", "name": "RedisCacheGet", "type": "n8n-nodes-base.redis", "parameters": {
                "host": "127.0.0.1",
                "port": redis_srv.port,
                "respVersion": 3,
                "operation": "get",
                "key": "={{ 'invoice:' + $('PgUpsert').first().json.id }}",
                "parseJson": true
            }},
            {"id": "6", "name": "S3Archive", "type": "n8n-nodes-base.awsS3", "parameters": {
                "endpoint": s3_srv.base_url,
                "region": "us-east-1",
                "accessKeyId": "TESTACCESSKEY0000001",
                "secretAccessKey": "test-secret-access-key-000001",
                "operation": "putObject",
                "bucketName": "billing-archive",
                "fileKey": "={{ 'invoices/' + $('PgUpsert').first().json.id + '.json' }}",
                "fileContent": "={{ JSON.stringify($json.value) }}",
                "contentType": "application/json"
            }},
            {"id": "7", "name": "AiSummary", "type": "@n8n/n8n-nodes-langchain.agent", "parameters": {
                "baseUrl": http_srv.base_url,
                "model": "gpt-4o-mini",
                "prompt": "={{ 'Summarize archived invoice ' + $json.key }}"
            }},
            {"id": "8", "name": "SlackNotify", "type": "n8n-nodes-base.slack", "parameters": {
                "baseUrl": http_srv.base_url,
                "accessToken": "test_slack_token_pg16",
                "resource": "message",
                "operation": "post",
                "channel": "C-BILLING",
                "text": "={{ $json.output }}",
                "headerText": "Billing Sync Complete",
                "sectionText": "={{ $json.output }}"
            }}
        ],
        "connections": {
            "StripeHook": {"main": [[{"node": "VerifyStripe", "type": "main", "index": 0}]]},
            "VerifyStripe": {"main": [[{"node": "PgUpsert", "type": "main", "index": 0}]]},
            "PgUpsert": {"main": [[{"node": "RedisCacheSet", "type": "main", "index": 0}]]},
            "RedisCacheSet": {"main": [[{"node": "RedisCacheGet", "type": "main", "index": 0}]]},
            "RedisCacheGet": {"main": [[{"node": "S3Archive", "type": "main", "index": 0}]]},
            "S3Archive": {"main": [[{"node": "AiSummary", "type": "main", "index": 0}]]},
            "AiSummary": {"main": [[{"node": "SlackNotify", "type": "main", "index": 0}]]}
        }
    }))?;
    let e2e_opts = ExecutionOptions {
        live_postgres: true,
        now_override: Some(
            chrono::DateTime::from_timestamp(event_ts + 25, 0).ok_or("invalid timestamp")?,
        ),
        ..ExecutionOptions::default()
    };
    let e2e_res = execute_workflow_with_options(
        &e2e_wf,
        vec![json!({
            "headers": {"stripe-signature": stripe_sig},
            "rawBody": raw_event
        })],
        &e2e_opts,
    )?;
    let _ = s3_srv.handle.join();
    let _ = redis_srv.handle.join();
    let _ = http_srv.handle.join();

    let slack_ok = e2e_res
        .node_outputs
        .get("SlackNotify")
        .and_then(|b| b.first())
        .and_then(|v| v.first())
        .and_then(|o| o.get("ok"))
        .and_then(Value::as_bool);
    let s3_verified = s3_srv.verified_count.lock().map(|g| *g).unwrap_or(0);
    if slack_ok != Some(true) || s3_verified != 1 {
        return Err(format!(
            "live PG16 multi-integration E2E failed: slack_ok={slack_ok:?}, s3_sigv4_verified={s3_verified}"
        )
        .into());
    }

    // Pass 7 Live PG16 Multi-Workflow Persistent DLQ Recovery Oracle:
    // 1. Order workflow fails on PG16 FK violation (missing customer row) -> captured in SQLite DLQ with strict secret redaction
    // 2. Customer provisioning workflow creates the missing parent row in live PG16
    // 3. Persistent DLQ replay resumes from `InsertOrder` against live PG16 and commits the order!
    let dlq_storage = Storage::open_in_memory()?;
    let setup_fk_wf: Workflow = serde_json::from_value(json!({
        "id": "pg16-dlq-schema",
        "name": "PG16 DLQ Schema Setup",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "InitFk", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "executeQuery",
                "setupQueries": [
                    "DROP TABLE IF EXISTS dlq_orders",
                    "DROP TABLE IF EXISTS dlq_customers",
                    "CREATE TABLE dlq_customers (id TEXT PRIMARY KEY, name TEXT NOT NULL)",
                    "CREATE TABLE dlq_orders (id TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES dlq_customers(id), total_cents INTEGER NOT NULL)"
                ],
                "query": "SELECT 1 AS ready"
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "InitFk", "type": "main", "index": 0}]]}}
    }))?;
    let pg_live_opts = ExecutionOptions {
        live_postgres: true,
        ..ExecutionOptions::default()
    };
    let _ = execute_workflow_with_options(&setup_fk_wf, vec![json!({})], &pg_live_opts)?;

    let order_wf: Workflow = serde_json::from_value(json!({
        "id": "pg16-dlq-order-ingest",
        "name": "PG16 Order Ingest",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "NormalizeOrder", "type": "n8n-nodes-base.set", "parameters": {
                "keepOnlySet": true,
                "assignments": {"assignments": [
                    {"id": "a1", "name": "orderId", "value": "={{ $json.body.orderId }}", "type": "string"},
                    {"id": "a2", "name": "customerId", "value": "={{ $json.body.customerId }}", "type": "string"},
                    {"id": "a3", "name": "totalCents", "value": "={{ $json.body.totalCents }}", "type": "number"}
                ]}
            }},
            {"id": "3", "name": "InsertOrder", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "insert",
                "returning": true,
                "table": "dlq_orders",
                "columns": {"value": {
                    "id": "={{ $json.orderId }}",
                    "customer_id": "={{ $json.customerId }}",
                    "total_cents": "={{ $json.totalCents }}"
                }}
            }}
        ],
        "connections": {
            "Start": {"main": [[{"node": "NormalizeOrder", "type": "main", "index": 0}]]},
            "NormalizeOrder": {"main": [[{"node": "InsertOrder", "type": "main", "index": 0}]]}
        }
    }))?;
    dlq_storage.upsert_workflow(&order_wf)?;

    let incoming_order = vec![json!({
        "headers": {"authorization": "Bearer super_secret_pg16_dlq_token_999"},
        "body": {"orderId": "ORD-DLQ-77", "customerId": "CUST-MISSING-1", "totalCents": 12500}
    })];
    let failed_snap = match execute_workflow_capturing_failure(
        &order_wf,
        incoming_order.clone(),
        &pg_live_opts,
    ) {
        Err(snap) => snap,
        Ok(_) => return Err("expected PG16 FK violation before customer creation".into()),
    };
    let dlq_id = dlq_storage.record_dead_letter(
        "exec-pg16-fk-fail",
        "pg16-dlq-order-ingest",
        "PG16 Order Ingest",
        "webhook",
        failed_snap.failed_node.as_deref(),
        &failed_snap.error.to_string(),
        &incoming_order,
        &failed_snap.partial_outputs,
        &BTreeMap::new(),
    )?;
    let stored_dlq = dlq_storage
        .get_dead_letter(&dlq_id)?
        .ok_or("DLQ entry missing after record_dead_letter")?;
    let dlq_json_str = serde_json::to_string(&stored_dlq)?;
    if dlq_json_str.contains("super_secret_pg16_dlq_token_999") || dlq_json_str.contains(pw) {
        return Err("PG16 DLQ entry leaked secret token or database password".into());
    }
    if stored_dlq.failed_node.as_deref() != Some("InsertOrder") {
        return Err(format!(
            "PG16 DLQ expected failed_node InsertOrder, got {:?}",
            stored_dlq.failed_node
        )
        .into());
    }

    // Second workflow provisions the missing parent customer in live PG16
    let provision_cust_wf: Workflow = serde_json::from_value(json!({
        "id": "pg16-provision-customer",
        "name": "PG16 Provision Customer",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "InsertCust", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "insert",
                "returning": true,
                "table": "dlq_customers",
                "columns": {"value": {"id": "CUST-MISSING-1", "name": "Recovered Corp"}}
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "InsertCust", "type": "main", "index": 0}]]}}
    }))?;
    let _ = execute_workflow_with_options(&provision_cust_wf, vec![json!({})], &pg_live_opts)?;

    // Replay the persisted DLQ entry strictly from `InsertOrder` against live PG16
    let replay_out = dlq_storage.replay_dead_letter(&dlq_id, None, &pg_live_opts, true)?;
    if replay_out.status != "replayed" || replay_out.replay_count != 1 {
        return Err(format!(
            "PG16 DLQ replay failed: status={}, err={:?}",
            replay_out.status, replay_out.error_message
        )
        .into());
    }
    let committed_id = replay_out
        .result
        .as_ref()
        .and_then(|r| r.node_outputs.get("InsertOrder"))
        .and_then(|b| b.first())
        .and_then(|v| v.first())
        .and_then(|o| o.get("id"))
        .and_then(Value::as_str);
    if committed_id != Some("ORD-DLQ-77") {
        return Err(format!("PG16 DLQ replay row mismatch: got {committed_id:?}").into());
    }

    // Pass 8 Live PG16 Multi-Tenant Isolation + Webhook Idempotency-Key + Durable Queue Commit Oracle:
    // - Tenant A & Tenant B have isolated credentials & isolated PG16 tables
    // - Tenant A webhook with `Idempotency-Key` inserts into live PG16 `mt_tenant_a_orders`
    // - Duplicate retry with same `Idempotency-Key` returns cached response WITHOUT hitting PG16 again
    // - Tenant A token attempting to trigger Tenant B's webhook is denied with 403 Forbidden!
    let mt_setup_wf: Workflow = serde_json::from_value(json!({
        "id": "pg16-mt-setup",
        "name": "PG16 Multi-Tenant Setup",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "InitMt", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "executeQuery",
                "setupQueries": [
                    "DROP TABLE IF EXISTS mt_tenant_a_orders",
                    "DROP TABLE IF EXISTS mt_tenant_b_orders",
                    "CREATE TABLE mt_tenant_a_orders (id TEXT PRIMARY KEY, item TEXT NOT NULL, amount INTEGER NOT NULL)",
                    "CREATE TABLE mt_tenant_b_orders (id TEXT PRIMARY KEY, item TEXT NOT NULL, amount INTEGER NOT NULL)"
                ],
                "query": "SELECT 1 AS ready"
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "InitMt", "type": "main", "index": 0}]]}}
    }))?;
    let _ = execute_workflow_with_options(&mt_setup_wf, vec![json!({})], &pg_live_opts)?;

    let tenant_a_wf: Workflow = serde_json::from_value(json!({
        "id": "mt-a-order-ingest",
        "name": "Tenant A Order Ingest",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {
                "httpMethod": "POST",
                "path": "orders/create",
                "idempotencyTtlSeconds": 300
            }},
            {"id": "2", "name": "WriteOrder", "type": "n8n-nodes-base.postgres", "parameters": {
                "operation": "insert",
                "returning": true,
                "table": "mt_tenant_a_orders",
                "columns": {"value": {
                    "id": "={{ $json.body.orderId }}",
                    "item": "={{ $json.body.item }}",
                    "amount": "={{ $json.body.amount }}"
                }}
            }, "credentials": {"postgres": {"id": "pg-mt", "name": "Tenant PG"}}}
        ],
        "connections": {"Hook": {"main": [[{"node": "WriteOrder", "type": "main", "index": 0}]]}}
    }))?;
    let tenant_b_wf: Workflow = serde_json::from_value(json!({
        "id": "mt-b-order-ingest",
        "name": "Tenant B Order Ingest",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {
                "httpMethod": "POST",
                "path": "orders/create"
            }},
            {"id": "2", "name": "Reply", "type": "n8n-nodes-base.set", "parameters": {
                "keepOnlySet": true,
                "assignments": {"assignments": [
                    {"id": "a1", "name": "tenant", "value": "tenant-b", "type": "string"}
                ]}
            }}
        ],
        "connections": {"Hook": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}}
    }))?;
    let mut mt_wfs = BTreeMap::new();
    mt_wfs.insert("tenant-a".to_string(), vec![tenant_a_wf]);
    mt_wfs.insert("tenant-b".to_string(), vec![tenant_b_wf]);

    let mt_server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        tenant_workflows: mt_wfs,
        tenant_tokens: vec![
            TenantApiToken {
                token: "tok_pg16_tenant_a".to_string(),
                tenant_id: "tenant-a".to_string(),
                role: TenantRole::Admin,
                subject: "alice@tenant-a".to_string(),
            },
            TenantApiToken {
                token: "tok_pg16_tenant_b".to_string(),
                tenant_id: "tenant-b".to_string(),
                role: TenantRole::Admin,
                subject: "bob@tenant-b".to_string(),
            },
        ],
        encryption_key: Some("pg16-mt-master-key-2026".to_string()),
        enable_cron_runner: false,
        live_postgres: true,
        ..ServerConfig::default()
    })?;
    mt_server.save_credential_for_tenant(
        "tenant-a",
        "pg-mt",
        "Tenant PG",
        "postgres",
        &json!({"connectionString": conn_url}),
    )?;

    // 1. First webhook call with Idempotency-Key executes & caches
    let mut h_a = BTreeMap::new();
    h_a.insert(
        "Authorization".to_string(),
        "Bearer tok_pg16_tenant_a".to_string(),
    );
    h_a.insert(
        "Idempotency-Key".to_string(),
        "idem-pg16-order-1".to_string(),
    );
    h_a.insert("Content-Type".to_string(), "application/json".to_string());
    let payload_a = json!({"orderId": "MT-A-1", "item": "Widget", "amount": 500});
    let r1 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/orders/create", mt_server.base_url()),
        headers: h_a.clone(),
        query: BTreeMap::new(),
        body: Some(payload_a.to_string()),
        body_json: Some(payload_a.clone()),
        timeout_ms: 5_000,
    })?;
    // 2. Duplicate retry with same Idempotency-Key returns cached response (NO duplicate PK violation!)
    let r2 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/orders/create", mt_server.base_url()),
        headers: h_a,
        query: BTreeMap::new(),
        body: Some(payload_a.to_string()),
        body_json: Some(payload_a),
        timeout_ms: 5_000,
    })?;
    // 3. Adversarial cross-tenant call: Tenant A token targeting Tenant B webhook -> 403 Forbidden!
    let mut h_cross = BTreeMap::new();
    h_cross.insert(
        "Authorization".to_string(),
        "Bearer tok_pg16_tenant_a".to_string(),
    );
    let r3 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/t/tenant-b/orders/create", mt_server.base_url()),
        headers: h_cross,
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: Some(json!({})),
        timeout_ms: 5_000,
    })?;
    mt_server.shutdown();

    if r1.status != 200
        || r1.headers.get("x-idempotent-replayed").map(String::as_str) != Some("false")
        || r2.status != 200
        || r2.headers.get("x-idempotent-replayed").map(String::as_str) != Some("true")
        || r1.body_json != r2.body_json
        || r3.status != 403
    {
        return Err(format!(
            "Pass 8 live PG16 multi-tenant/idempotency oracle failed: r1={} r2={} r3={}",
            r1.status, r2.status, r3.status
        )
        .into());
    }

    // Pass 9 Live PG16 Oracle Stage:
    // Shopify X-Shopify-Hmac-Sha256 Webhook -> YAML parse -> TOML roundtrip -> PG16 UPSERT RETURNING *
    // -> FTS5 execution search zero-leak -> Step-through Debugger breakpoint + Profiler on live PG16
    let p9_setup: Workflow = serde_json::from_value(json!({
        "id": "pg16-p9-setup",
        "name": "PG16 P9 Setup",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "CreateTbl",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": conn_url,
                    "operation": "executeQuery",
                    "query": "CREATE TABLE p9_oracle_items (sku TEXT PRIMARY KEY, tier TEXT NOT NULL, price INT NOT NULL)"
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "CreateTbl", "type": "main", "index": 0}]]}}
    }))?;
    let p9_setup_opts = ExecutionOptions {
        live_postgres: true,
        ..ExecutionOptions::default()
    };
    execute_workflow_with_options(&p9_setup, vec![json!({})], &p9_setup_opts)?;

    let shop_secret = "shpss_oracle_p9_secret";
    let p9_wf: Workflow = serde_json::from_value(json!({
        "id": "pg16-p9-shopify-yaml",
        "name": "Pass9 Oracle Shopify YAML PG16",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "ShopifyHook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "shopify/oracle",
                    "authentication": "shopifySignature",
                    "webhookSecret": shop_secret
                }
            },
            {
                "id": "2",
                "name": "ParseYaml",
                "type": "n8n-nodes-base.yaml",
                "parameters": {"mode": "yamlToJson", "dataPropertyName": "body.yamlDoc"}
            },
            {
                "id": "3",
                "name": "ToToml",
                "type": "n8n-nodes-base.toml",
                "parameters": {"mode": "jsonToToml", "dataPropertyName": "tomlDoc"}
            },
            {
                "id": "4",
                "name": "FromToml",
                "type": "n8n-nodes-base.toml",
                "parameters": {"mode": "tomlToJson", "dataPropertyName": "tomlDoc"}
            },
            {
                "id": "5",
                "name": "UpsertPg16",
                "type": "n8n-nodes-base.postgres",
                "credentials": {"postgres": {"id": "pg-p9-o", "name": "PG P9 O"}},
                "parameters": {
                    "operation": "executeQuery",
                    "query": "INSERT INTO p9_oracle_items (sku, tier, price) VALUES ($1, $2, $3) ON CONFLICT (sku) DO UPDATE SET tier = EXCLUDED.tier, price = EXCLUDED.price RETURNING sku, tier, price",
                    "queryParams": ["={{ $json.sku }}", "={{ $json.tier }}", "={{ $json.price }}"]
                }
            },
            {
                "id": "6",
                "name": "Reply",
                "type": "n8n-nodes-base.respondToWebhook",
                "parameters": {
                    "respondWith": "json",
                    "responseCode": 200,
                    "responseBody": "={{ { ok: true, sku: $json.sku, price: $json.price } }}"
                }
            }
        ],
        "connections": {
            "ShopifyHook": {"main": [[{"node": "ParseYaml", "type": "main", "index": 0}]]},
            "ParseYaml": {"main": [[{"node": "ToToml", "type": "main", "index": 0}]]},
            "ToToml": {"main": [[{"node": "FromToml", "type": "main", "index": 0}]]},
            "FromToml": {"main": [[{"node": "UpsertPg16", "type": "main", "index": 0}]]},
            "UpsertPg16": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    }))?;

    let p9_srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        inline_workflows: vec![p9_wf.clone()],
        encryption_key: Some("pg16-p9-oracle-key".to_string()),
        enable_cron_runner: false,
        live_postgres: true,
        ..ServerConfig::default()
    })?;
    p9_srv.save_credential(
        "pg-p9-o",
        "PG P9 O",
        "postgres",
        &json!({"connectionString": conn_url}),
    )?;

    let p9_body = json!({"yamlDoc": "sku: ORACLE-P9\ntier: pro\nprice: 7200\n"}).to_string();
    let p9_sig = compute_shopify_webhook_signature(shop_secret.as_bytes(), p9_body.as_bytes())?;
    let mut p9_hdrs = BTreeMap::new();
    p9_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    p9_hdrs.insert("X-Shopify-Hmac-Sha256".to_string(), p9_sig);
    let p9_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/shopify/oracle", p9_srv.base_url()),
        headers: p9_hdrs,
        query: BTreeMap::new(),
        body: Some(p9_body),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let p9_fts = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/executions/search?q=ORACLE-P9", p9_srv.base_url()),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })?;
    p9_srv.shutdown();

    if p9_resp.status != 200
        || p9_resp.body_json["sku"] != json!("ORACLE-P9")
        || p9_fts.status != 200
        || p9_fts.body_json["data"].as_array().map(Vec::len) != Some(1)
        || p9_fts.body_text.contains(pw)
    {
        return Err(format!(
            "Pass 9 live PG16 oracle webhook/FTS5 check failed: resp={} fts={}",
            p9_resp.status, p9_fts.status
        )
        .into());
    }

    let mut p9_creds = BTreeMap::new();
    p9_creds.insert(
        "pg-p9-o".to_string(),
        CredentialRecord {
            id: "pg-p9-o".to_string(),
            name: "PG P9 O".to_string(),
            cred_type: "postgres".to_string(),
            data: json!({"connectionString": conn_url}),
        },
    );
    let p9_opts = ExecutionOptions {
        credentials: p9_creds,
        live_postgres: true,
        ..ExecutionOptions::default()
    };
    let mut bp = BTreeSet::new();
    bp.insert("UpsertPg16".to_string());
    let dbg_out = debug_workflow(
        &p9_wf,
        vec![json!({"body": {"yamlDoc": "sku: ORACLE-P9\ntier: enterprise\nprice: 7900\n"}})],
        &p9_opts,
        &DebugOptions {
            breakpoints: bp,
            stop_on_breakpoint: true,
            dump_state: true,
            trace_expressions: true,
        },
    )?;
    let dbg_str = serde_json::to_string(&dbg_out)?;
    if dbg_out.stopped_at_breakpoint.as_deref() != Some("UpsertPg16")
        || dbg_out.node_outputs.contains_key("Reply")
        || dbg_str.contains(pw)
    {
        return Err("Pass 9 live PG16 debugger breakpoint/redaction check failed".into());
    }
    let prof_out = profile_workflow(
        &p9_wf,
        &[json!({"body": {"yamlDoc": "sku: ORACLE-P9\ntier: enterprise\nprice: 7900\n"}})],
        &p9_opts,
        2,
    )?;
    if prof_out.runs != 2 || !prof_out.nodes.iter().any(|n| n.node_name == "UpsertPg16") {
        return Err("Pass 9 live PG16 profiler check failed".into());
    }

    // Pass 10 Live PG16 Oracle: n8n Public REST API v1 (X-N8N-API-KEY + tags + cursor pagination + audit)
    // deploying a live PG16 workflow + circuit breaker + idempotent DLQ replay with zero duplicate PG16 rows
    let p10_api_key = "n8n_api_p10_oracle_live_key";
    let p10_resilience = Arc::new(ResilienceController::new());
    p10_resilience.set_clock_ms(Some(1_700_000_000_000));
    let p10_srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        api_keys: vec![ApiKeySpec {
            key: p10_api_key.to_string(),
            tenant_id: "p10-oracle".to_string(),
            role: TenantRole::Admin,
            subject: "p10-ci".to_string(),
            scopes: vec![],
        }],
        encryption_key: Some("p10-oracle-enc-key".to_string()),
        enable_cron_runner: false,
        live_postgres: true,
        resilience: Some(Arc::clone(&p10_resilience)),
        ..ServerConfig::default()
    })?;
    let mut p10_hdrs = BTreeMap::new();
    p10_hdrs.insert("X-N8N-API-KEY".to_string(), p10_api_key.to_string());
    p10_hdrs.insert("Content-Type".to_string(), "application/json".to_string());

    // 1. Create encrypted PG16 credential via POST /api/v1/credentials (zero secret echo)
    let p10_cred_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/credentials", p10_srv.base_url()),
        headers: p10_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(
            json!({
                "id": "pg16-p10-cred",
                "name": "PG16 Pass10 Cred",
                "type": "postgres",
                "data": {"connectionString": conn_url}
            })
            .to_string(),
        ),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    if p10_cred_resp.status != 201 || p10_cred_resp.body_text.contains(pw) {
        p10_srv.shutdown();
        return Err("Pass 10 live PG16 credential create failed or leaked password".into());
    }

    // 2. Create tag & deploy workflow via POST /api/v1/workflows + PUT /api/v1/workflows/{id}/tags
    let p10_tag_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/tags", p10_srv.base_url()),
        headers: p10_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(json!({"id": "tag-p10-pg", "name": "pg16-prod"}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    if p10_tag_resp.status != 201 {
        p10_srv.shutdown();
        return Err("Pass 10 live PG16 tag create failed".into());
    }

    let p10_wf_json = json!({
        "id": "wf-p10-pg16-saas",
        "name": "Pass 10 PG16 SaaS Control Plane Pipeline",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "p10-orders"}},
            {"id": "2", "name": "ParseYaml", "type": "n8n-nodes-base.yaml", "parameters": {"mode": "yamlToJson", "dataPropertyName": "body.yamlConfig"}},
            {"id": "3", "name": "PgUpsert", "type": "n8n-nodes-base.postgres", "credentials": {"postgres": {"id": "pg16-p10-cred", "name": "PG16 Pass10 Cred"}}, "parameters": {
                "operation": "executeQuery",
                "setupQueries": [
                    "DROP TABLE IF EXISTS p10_orders",
                    "CREATE TABLE p10_orders (order_id TEXT PRIMARY KEY, amount INTEGER NOT NULL, tier TEXT NOT NULL)"
                ],
                "query": "INSERT INTO p10_orders (order_id, amount, tier) VALUES ($1, $2, $3) ON CONFLICT (order_id) DO UPDATE SET amount = EXCLUDED.amount, tier = EXCLUDED.tier RETURNING order_id, amount, tier",
                "queryParams": ["={{ $json.order_id }}", "={{ $json.amount }}", "={{ $json.tier }}"],
                "circuitBreaker": {"key": "pg16-orders", "failureThreshold": 3, "resetTimeoutMs": 10000},
                "bulkhead": {"key": "pg16-orders-bh", "maxConcurrent": 2}
            }},
            {"id": "4", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "json", "responseBody": "={{ $json }}"}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "ParseYaml", "type": "main", "index": 0}]]},
            "ParseYaml": {"main": [[{"node": "PgUpsert", "type": "main", "index": 0}]]},
            "PgUpsert": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    });
    let p10_wf_create = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/workflows", p10_srv.base_url()),
        headers: p10_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(p10_wf_json.to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    if p10_wf_create.status != 201 {
        p10_srv.shutdown();
        return Err(format!(
            "Pass 10 PG16 workflow POST failed: {}",
            p10_wf_create.body_text
        )
        .into());
    }
    let p10_tag_assign = execute_http_request(&HttpRequestSpec {
        method: "PUT".into(),
        url: format!(
            "{}/api/v1/workflows/wf-p10-pg16-saas/tags",
            p10_srv.base_url()
        ),
        headers: p10_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(json!([{"id": "tag-p10-pg"}]).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    if p10_tag_assign.status != 200 {
        p10_srv.shutdown();
        return Err("Pass 10 PG16 workflow tag assignment failed".into());
    }

    // 3. Fire webhook into live PG16, verify RETURNING * & audit detects unauthenticated webhook
    let p10_wh = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/t/p10-oracle/p10-orders", p10_srv.base_url()),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: Some(
            json!({"yamlConfig": "order_id: P10-ORD-1\namount: 4200\ntier: enterprise\n"})
                .to_string(),
        ),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let p10_audit = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/audit", p10_srv.base_url()),
        headers: p10_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(json!({}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    p10_srv.shutdown();

    if p10_wh.status != 200
        || p10_wh.body_json["order_id"] != json!("P10-ORD-1")
        || p10_wh.body_json["amount"] != json!(4200)
        || p10_audit.status != 200
        || p10_audit.body_json["summary"]["unauthenticatedWebhooks"] != json!(1)
        || p10_audit.body_text.contains(pw)
    {
        return Err(format!(
            "Pass 10 live PG16 API v1 / audit check failed: wh={} ({}) audit={}",
            p10_wh.status, p10_wh.body_text, p10_audit.status
        )
        .into());
    }

    // 4. Verify DLQ idempotent replay against live PG16 inserts exactly once (no double delivery!)
    let p10_dlq_storage = Storage::open_in_memory()?;
    let p10_dlq_fail_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-p10-pg-dlq",
        "name": "Pass 10 PG16 Idempotent DLQ",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "InsertOnce", "type": "n8n-nodes-base.stopAndError", "parameters": {"errorMessage": "transient pg16 outage"}}
        ],
        "connections": {"Start": {"main": [[{"node": "InsertOnce", "type": "main", "index": 0}]]}}
    }))?;
    let p10_dlq_ok_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-p10-pg-dlq",
        "name": "Pass 10 PG16 Idempotent DLQ",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "InsertOnce", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "executeQuery",
                "setupQueries": ["DROP TABLE IF EXISTS p10_dlq_ledger", "CREATE TABLE p10_dlq_ledger (seq SERIAL PRIMARY KEY, event_id TEXT NOT NULL)"],
                "query": "INSERT INTO p10_dlq_ledger (event_id) VALUES ($1) RETURNING event_id",
                "queryParams": ["={{ $json.eventId }}"]
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "InsertOnce", "type": "main", "index": 0}]]}}
    }))?;
    let p10_live_opts = ExecutionOptions {
        live_postgres: true,
        ..ExecutionOptions::default()
    };
    p10_dlq_storage.upsert_workflow(&p10_dlq_fail_wf)?;
    let p10_snap = execute_workflow_capturing_failure(
        &p10_dlq_fail_wf,
        vec![json!({"eventId": "EVT-ONCE-1"})],
        &p10_live_opts,
    )
    .err()
    .ok_or("expected Pass 10 DLQ workflow failure")?;
    let p10_dlq_id = p10_dlq_storage.record_dead_letter(
        "exec-p10-fail",
        "wf-p10-pg-dlq",
        "Pass 10 PG16 Idempotent DLQ",
        "webhook",
        p10_snap.failed_node.as_deref(),
        &p10_snap.error.to_string(),
        &[json!({"eventId": "EVT-ONCE-1"})],
        &p10_snap.partial_outputs,
        &BTreeMap::new(),
    )?;
    p10_dlq_storage.upsert_workflow(&p10_dlq_ok_wf)?;
    let r1 = p10_dlq_storage.replay_dead_letter(&p10_dlq_id, None, &p10_live_opts, false)?;
    let r2 = p10_dlq_storage.replay_dead_letter(&p10_dlq_id, None, &p10_live_opts, false)?;
    let count_wf: Workflow = serde_json::from_value(json!({
        "name": "Count Ledger",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Cnt", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": conn_url,
                "operation": "executeQuery",
                "query": "SELECT COUNT(*)::int AS cnt FROM p10_dlq_ledger"
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Cnt", "type": "main", "index": 0}]]}}
    }))?;
    let cnt_res = execute_workflow_with_options(&count_wf, vec![json!({})], &p10_live_opts)?;
    if r1.status != "replayed"
        || r1.replay_count != 1
        || r2.status != "already_replayed"
        || !r2.already_replayed
        || r2.replay_count != 1
        || cnt_res.node_outputs["Cnt"][0][0]["cnt"] != json!(1)
    {
        return Err("Pass 10 live PG16 idempotent DLQ replay double-delivery check failed".into());
    }

    // Pass 11 Live PG16 Oracle: External Secrets -> Atomic Key Rotation -> Webhook Capture (redacted)
    // -> Live PG16 UPSERT -> SSE Execution Stream + Last-Event-ID resume -> Updated Workflow Webhook Replay
    let p11_api_key = "n8n_api_p11_oracle_live_key";
    let p11_old_enc = "p11-oracle-old-key-v1";
    let p11_new_enc = "p11-oracle-new-key-v2";
    let p11_bearer = "p11_oracle_bearer_tok_8822";
    let p11_ext_sec = "p11_oracle_ext_env_secret_5511";
    let p11_secrets = Arc::new(SecretsManager::new(SecretsConfig {
        env: EnvSecretsConfig {
            overrides: BTreeMap::from([("ORACLE_KEY".to_string(), p11_ext_sec.to_string())]),
            allow_process_env: false,
            prefix: None,
        },
        ..SecretsConfig::default()
    }));
    let p11_wf_v1: Workflow = serde_json::from_value(json!({
        "id": "wf-p11-oracle-sse",
        "name": "Pass 11 Oracle SSE Replay",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "p11-oracle-hook"}},
            {"id": "2", "name": "Prepare", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [
                    {"id": "a1", "name": "sku", "value": "={{ $json.body.sku }}", "type": "string"},
                    {"id": "a2", "name": "qty", "value": "={{ $json.body.qty }}", "type": "number"},
                    {"id": "a3", "name": "rev", "value": "v1", "type": "string"},
                    {"id": "a4", "name": "klen", "value": "={{ $secrets.env.ORACLE_KEY.length }}", "type": "number"}
                ]}
            }},
            {"id": "3", "name": "PgUpsert", "type": "n8n-nodes-base.postgres", "credentials": {"postgres": {"id": "pg16-p11-o", "name": "PG16 P11 O"}}, "parameters": {
                "operation": "executeQuery",
                "setupQueries": [
                    "DROP TABLE IF EXISTS p11_oracle_stock",
                    "CREATE TABLE p11_oracle_stock (sku TEXT PRIMARY KEY, qty INTEGER NOT NULL, rev TEXT NOT NULL, klen INTEGER NOT NULL)"
                ],
                "query": "INSERT INTO p11_oracle_stock (sku, qty, rev, klen) VALUES ($1, $2, $3, $4) ON CONFLICT (sku) DO UPDATE SET qty = EXCLUDED.qty, rev = EXCLUDED.rev, klen = EXCLUDED.klen RETURNING sku, qty, rev, klen",
                "queryParams": ["={{ $json.sku }}", "={{ $json.qty }}", "={{ $json.rev }}", "={{ $json.klen }}"]
            }},
            {"id": "4", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "json", "responseBody": "={{ $json }}"}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Prepare", "type": "main", "index": 0}]]},
            "Prepare": {"main": [[{"node": "PgUpsert", "type": "main", "index": 0}]]},
            "PgUpsert": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    }))?;
    let p11_srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        inline_workflows: vec![p11_wf_v1],
        api_keys: vec![ApiKeySpec {
            key: p11_api_key.to_string(),
            tenant_id: "default".to_string(),
            role: TenantRole::Admin,
            subject: "p11-oracle".to_string(),
            scopes: vec![],
        }],
        encryption_key: Some(p11_old_enc.to_string()),
        secrets: Some(p11_secrets),
        enable_cron_runner: false,
        live_postgres: true,
        ..ServerConfig::default()
    })?;
    p11_srv.save_credential(
        "pg16-p11-o",
        "PG16 P11 O",
        "postgres",
        &json!({"connectionString": conn_url}),
    )?;
    let mut p11_hdrs = BTreeMap::new();
    p11_hdrs.insert("X-N8N-API-KEY".to_string(), p11_api_key.to_string());
    p11_hdrs.insert("Content-Type".to_string(), "application/json".to_string());

    let rot_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/secrets/rotate", p11_srv.base_url()),
        headers: p11_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(json!({"oldKey": p11_old_enc, "newKey": p11_new_enc}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let mut wh_hdrs = BTreeMap::new();
    wh_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    wh_hdrs.insert("Authorization".to_string(), format!("Bearer {p11_bearer}"));
    let p11_wh = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p11-oracle-hook", p11_srv.base_url()),
        headers: wh_hdrs,
        query: BTreeMap::new(),
        body: Some(json!({"sku": "SKU-P11", "qty": 15}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let p11_eid = p11_wh
        .headers
        .get("x-execution-id")
        .cloned()
        .unwrap_or_default();
    let p11_cid = p11_wh
        .headers
        .get("x-webhook-capture-id")
        .cloned()
        .unwrap_or_default();
    let p11_sse = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/executions/{p11_eid}/stream", p11_srv.base_url()),
        headers: p11_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let p11_frames = parse_sse_frames(&p11_sse.body_text);
    let mut res_hdrs = p11_hdrs.clone();
    res_hdrs.insert(
        "Last-Event-ID".to_string(),
        p11_frames.len().saturating_sub(2).to_string(),
    );
    let p11_sse_res = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/executions/{p11_eid}/stream", p11_srv.base_url()),
        headers: res_hdrs,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let p11_replay = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/webhooks/captures/{p11_cid}/replay",
            p11_srv.base_url()
        ),
        headers: p11_hdrs,
        query: BTreeMap::new(),
        body: Some(json!({"dryRun": false}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    p11_srv.shutdown();

    if rot_resp.status != 200
        || p11_wh.status != 200
        || p11_wh.body_json["sku"] != json!("SKU-P11")
        || p11_sse.status != 200
        || p11_sse.body_text.contains(pw)
        || p11_sse.body_text.contains(p11_bearer)
        || p11_sse.body_text.contains(p11_ext_sec)
        || p11_frames.first().and_then(|f| f.event.as_deref()) != Some("execution.started")
        || p11_frames.last().and_then(|f| f.event.as_deref()) != Some("execution.finished")
        || parse_sse_frames(&p11_sse_res.body_text).len() != 2
        || p11_replay.status != 200
        || p11_replay.body_json["replay_count"] != json!(1)
    {
        return Err(
            "Pass 11 live PG16 SSE/secrets-rotate/webhook-replay oracle check failed".into(),
        );
    }

    // Pass 12 live PG16 verification:
    // Loopback GraphQL cursor-paginated server + OAuth2 401 refresh -> Pure-Rust Protobuf wire
    // encode/decode -> Live PG16 UPSERT RETURNING * inside multi-tenant metered WebhookServer ->
    // Monthly quota 429 + GET /api/v1/usage + GET /metrics + SARIF 2.1.0 workflow lint pass!
    let p12_gql_routes: Vec<MockHttpRoute> = serde_json::from_value(json!([
        {
            "method": "POST",
            "path_prefix": "/oauth/token",
            "status": 200,
            "body": {
                "access_token": "gql_p12_fresh_tok_8899",
                "refresh_token": "gql_p12_rot_ref_7766",
                "token_type": "Bearer",
                "expires_in": 3600
            }
        },
        {
            "method": "POST",
            "path_prefix": "/graphql",
            "sequence": [
                {
                    "status": 401,
                    "status_text": "Unauthorized",
                    "body": {"error": "token_expired"}
                },
                {
                    "status": 200,
                    "body": {
                        "data": {
                            "items": {
                                "nodes": [{"sku": "PB-1", "delta": -42}],
                                "pageInfo": {"hasNextPage": true, "endCursor": "cur-p1"}
                            }
                        }
                    }
                },
                {
                    "status": 200,
                    "body": {
                        "data": {
                            "items": {
                                "nodes": [{"sku": "PB-2", "delta": 99}],
                                "pageInfo": {"hasNextPage": false, "endCursor": "cur-p2"}
                            }
                        }
                    }
                }
            ]
        }
    ]))?;
    let p12_gql_mock = spawn_mock_http_server(p12_gql_routes, 4)?;
    let p12_wf_json = json!({
        "id": "wf-p12-oracle",
        "name": "Pass12 PG16 GraphQL Protobuf Metered Pipeline",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "p12-sync",
                    "authentication": "headerAuth"
                },
                "credentials": {"httpHeaderAuth": {"id": "wh-p12", "name": "WH P12"}}
            },
            {
                "id": "2",
                "name": "FetchGraphQL",
                "type": "n8n-nodes-base.graphql",
                "retryOnFail": true,
                "maxTries": 2,
                "credentials": {"oAuth2Api": {"id": "gql-p12-oauth", "name": "GQL OAuth"}},
                "parameters": {
                    "endpoint": format!("{}/graphql", p12_gql_mock.base_url),
                    "query": "query ListItems($after: String) { items(after: $after) { nodes { sku delta } pageInfo { hasNextPage endCursor } } }",
                    "options": {"timeout": 5000},
                    "pagination": {
                        "enabled": true,
                        "cursorVariable": "after",
                        "nodesPath": "data.items.nodes",
                        "pageInfoPath": "data.items.pageInfo",
                        "splitItems": true
                    }
                }
            },
            {
                "id": "3",
                "name": "PbEncode",
                "type": "n8n-nodes-base.protobuf",
                "parameters": {
                    "mode": "encode",
                    "schema": {
                        "fields": [
                            {"number": 1, "name": "sku", "type": "string"},
                            {"number": 2, "name": "delta", "type": "sint32"}
                        ]
                    }
                }
            },
            {
                "id": "4",
                "name": "PbDecode",
                "type": "n8n-nodes-base.protobuf",
                "parameters": {
                    "mode": "decode",
                    "schema": {
                        "fields": [
                            {"number": 1, "name": "sku", "type": "string"},
                            {"number": 2, "name": "delta", "type": "sint32"}
                        ]
                    }
                }
            },
            {
                "id": "5",
                "name": "SavePg16",
                "type": "n8n-nodes-base.postgres",
                "credentials": {"postgres": {"id": "pg16-p12", "name": "PG16 P12"}},
                "parameters": {
                    "operation": "executeQuery",
                    "setupQueries": [
                        "DROP TABLE IF EXISTS p12_oracle_items",
                        "CREATE TABLE p12_oracle_items (sku TEXT PRIMARY KEY, delta INTEGER NOT NULL)"
                    ],
                    "query": "INSERT INTO p12_oracle_items (sku, delta) VALUES ($1, $2) ON CONFLICT (sku) DO UPDATE SET delta = EXCLUDED.delta RETURNING sku, delta",
                    "queryParams": ["={{ $json.sku }}", "={{ $json.delta }}"]
                }
            }
        ],
        "connections": {
            "Hook": {"main": [[{"node": "FetchGraphQL", "type": "main", "index": 0}]]},
            "FetchGraphQL": {"main": [[{"node": "PbEncode", "type": "main", "index": 0}]]},
            "PbEncode": {"main": [[{"node": "PbDecode", "type": "main", "index": 0}]]},
            "PbDecode": {"main": [[{"node": "SavePg16", "type": "main", "index": 0}]]}
        }
    });
    let p12_lint = lint_workflow_json(
        &serde_json::to_string_pretty(&p12_wf_json)?,
        &LintOptions {
            allowed_hosts: BTreeSet::from(["127.0.0.1".to_string()]),
            ..LintOptions::default()
        },
    )?;
    if !p12_lint.valid || p12_lint.warning_count > 0 {
        return Err(format!(
            "Pass 12 live workflow failed SARIF lint gate: {:?}",
            p12_lint.findings
        )
        .into());
    }
    let p12_wf: Workflow = serde_json::from_value(p12_wf_json)?;
    let mut p12_quotas = BTreeMap::new();
    p12_quotas.insert(
        "default".to_string(),
        TenantQuotaConfig {
            monthly_execution_quota: Some(1),
            max_concurrent_executions: Some(2),
            webhook_rate_limit_per_min: Some(60),
            webhook_burst: Some(10),
            api_rate_limit_per_min: Some(120),
            api_burst: Some(20),
        },
    );
    let p12_api_key = "n8n_api_p12_oracle_key";
    let p12_srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        inline_workflows: vec![p12_wf],
        api_keys: vec![ApiKeySpec {
            key: p12_api_key.to_string(),
            tenant_id: "default".to_string(),
            role: TenantRole::Admin,
            subject: "p12-oracle".to_string(),
            scopes: vec![],
        }],
        tenant_quotas: p12_quotas,
        encryption_key: Some("p12-oracle-enc-key".to_string()),
        enable_cron_runner: false,
        live_postgres: true,
        ..ServerConfig::default()
    })?;
    p12_srv.save_credential(
        "pg16-p12",
        "PG16 P12",
        "postgres",
        &json!({"connectionString": conn_url}),
    )?;
    p12_srv.save_credential(
        "wh-p12",
        "WH P12",
        "httpHeaderAuth",
        &json!({"name": "X-Webhook-Key", "value": "p12_wh_secret_ok"}),
    )?;
    p12_srv.save_credential(
        "gql-p12-oauth",
        "GQL OAuth",
        "oAuth2Api",
        &json!({
            "access_token": "gql_p12_stale_tok_1111",
            "refresh_token": "gql_p12_init_ref_2222",
            "tokenUrl": format!("{}/oauth/token", p12_gql_mock.base_url),
            "clientId": "p12-client",
            "clientSecret": "p12-secret"
        }),
    )?;

    let mut p12_wh_hdrs = BTreeMap::new();
    p12_wh_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    p12_wh_hdrs.insert("X-Webhook-Key".to_string(), "p12_wh_secret_ok".to_string());
    let p12_r1 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p12-sync", p12_srv.base_url()),
        headers: p12_wh_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some("{}".to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let p12_r2 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p12-sync", p12_srv.base_url()),
        headers: p12_wh_hdrs,
        query: BTreeMap::new(),
        body: Some("{}".to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let mut p12_api_hdrs = BTreeMap::new();
    p12_api_hdrs.insert("X-N8N-API-KEY".to_string(), p12_api_key.to_string());
    let p12_usage = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/usage", p12_srv.base_url()),
        headers: p12_api_hdrs,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let p12_metrics = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/metrics", p12_srv.base_url()),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })?;
    p12_srv.shutdown();
    let _ = p12_gql_mock.handle.join();

    if p12_r1.status != 200
        || p12_r1.body_json != json!([{"sku": "PB-1", "delta": -42}, {"sku": "PB-2", "delta": 99}])
        || p12_r2.status != 429
        || !p12_r2.headers.contains_key("retry-after")
        || p12_usage.status != 200
        || p12_usage.body_json["totals"]["executionsTotal"] != json!(1)
        || p12_usage.body_json["totals"]["nodeStepsTotal"] != json!(5)
        || p12_usage.body_json["totals"]["quotaRejected"] != json!(1)
        || !p12_metrics
            .body_text
            .contains("n8n_rs_tenant_executions_total")
        || !p12_metrics
            .body_text
            .contains("n8n_rs_tenant_rate_limited_total")
    {
        return Err(format!(
            "Pass 12 live PG16 GraphQL/Protobuf/Metering oracle check failed: r1={} {}, r2={}, usage={}",
            p12_r1.status, p12_r1.body_json, p12_r2.status, p12_usage.body_json
        )
        .into());
    }

    // Pass 13 live PG16 verification:
    // Lock-free optimistic-lease multi-worker cluster queue LIVE on PostgreSQL 16 (6 independent TCP
    // connections competing over 24 jobs, dead-worker lease-expiry takeover, zombie fencing rejection,
    // idempotent completion, W3C traceparent OTLP/JSON span tree, and chaos fault injection)
    verify_lock_free_sql_invariants()?;
    let p13_seed = PostgresClusterStore::connect_with_table(&conn_url, "cluster_jobs_p13_oracle")?;
    p13_seed.init_schema()?;
    let p13_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-p13-pg16-cluster",
        "name": "Pass 13 PG16 Cluster Job",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Compute",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            { "name": "jobNum", "value": "={{ $json.seq }}", "type": "number" },
                            { "name": "engine", "value": "pg16-lock-free", "type": "string" }
                        ]
                    }
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Compute", "type": "main", "index": 0 }]] } }
    }))?;

    let p13_now = now_unix_ms();
    let p13_total_jobs = 24usize;
    for i in 0..p13_total_jobs {
        let mut req = EnqueueClusterJob::from_workflow(&p13_wf, vec![json!({"seq": i + 1})], 3)?;
        req.job_id = Some(format!("pg16-job-{i:02}"));
        req.dedupe_key = Some(format!("pg16-dedupe-{i:02}"));
        req.traceparent = Some(TraceContext::new_root(true).to_traceparent());
        p13_seed.enqueue(req, p13_now)?;
    }
    // Idempotent dedupe enqueue check on live PG16
    let mut dup_req = EnqueueClusterJob::from_workflow(&p13_wf, vec![json!({"seq": 1})], 3)?;
    dup_req.dedupe_key = Some("pg16-dedupe-00".to_string());
    let dup_res = p13_seed.enqueue(dup_req, p13_now + 1)?;
    if dup_res.job_id != "pg16-job-00" {
        return Err(format!(
            "Pass 13 PG16 dedupe enqueue failed: expected pg16-job-00, got {}",
            dup_res.job_id
        )
        .into());
    }

    // Dead worker claims 3 jobs with short 80ms lease and crashes
    let p13_dead = PostgresClusterStore::connect_with_table(&conn_url, "cluster_jobs_p13_oracle")?;
    let mut zombie_claims = Vec::new();
    for _ in 0..3 {
        let c = p13_dead
            .claim_next("pg16-dead-worker", p13_now, 80)?
            .ok_or("PG16 dead worker claim failed")?;
        zombie_claims.push(c);
    }
    thread::sleep(Duration::from_millis(130));

    // Spawn 6 competing worker threads each with its OWN independent TCP connection to PG16!
    let p13_collector = Arc::new(TraceCollector::new("n8n-rs-pg16-cluster"));
    let mut p13_workers: Vec<(String, Arc<dyn ClusterQueueStore>)> = Vec::new();
    for w in 0..6 {
        let store = PostgresClusterStore::connect_with_table(&conn_url, "cluster_jobs_p13_oracle")?;
        p13_workers.push((format!("pg16-worker-{w}"), Arc::new(store)));
    }
    let p13_reports = run_competing_cluster_workers(
        p13_workers,
        5_000,
        500,
        ExecutionOptions::default(),
        Some(Arc::clone(&p13_collector)),
        Duration::from_secs(20),
    )?;
    let _p13_owners = verify_zero_double_execution(&p13_reports, p13_total_jobs)?;

    // Zombie worker stale-lease heartbeat & completion MUST be rejected on PG16
    for z in &zombie_claims {
        let ztok = z.lease_token.as_deref().unwrap_or("");
        let zhb = p13_dead.renew_lease(
            &z.job_id,
            "pg16-dead-worker",
            ztok,
            z.lease_version,
            now_unix_ms(),
            5_000,
        )?;
        let zcomp = p13_dead.complete_job(
            &z.job_id,
            "pg16-dead-worker",
            ztok,
            z.lease_version,
            now_unix_ms(),
            "exec-zombie",
            &json!({"stale": true}),
        )?;
        if zhb != HeartbeatOutcome::LostLease
            || !matches!(zcomp, CompleteOutcome::StaleLease { .. })
        {
            return Err(format!(
                "Pass 13 PG16 zombie fencing failed for {}: hb={:?} comp={:?}",
                z.job_id, zhb, zcomp
            )
            .into());
        }
    }
    // Verify idempotent completion replay on an already-completed PG16 job
    let finished_0 = p13_seed
        .get_job("pg16-job-00")?
        .ok_or("pg16-job-00 missing")?;
    let idem_again = p13_seed.complete_job(
        &finished_0.job_id,
        finished_0.worker_id.as_deref().unwrap_or(""),
        finished_0.lease_token.as_deref().unwrap_or(""),
        finished_0.lease_version,
        now_unix_ms(),
        finished_0.execution_id.as_deref().unwrap_or("exec-0"),
        &json!({"ok": true}),
    )?;
    if idem_again != CompleteOutcome::AlreadyCompletedIdempotent {
        return Err(format!(
            "Pass 13 PG16 idempotent completion failed: {:?}",
            idem_again
        )
        .into());
    }

    let p13_stats = p13_seed.stats(now_unix_ms())?;
    let p13_otlp = p13_collector.export_otlp_json();
    let p13_otlp_val = validate_otlp_span_tree(&p13_otlp, None);
    if p13_stats.completed != p13_total_jobs as u64
        || p13_stats.total_takeovers < 3
        || !p13_otlp_val.valid
        || p13_otlp_val.distinct_trace_ids.len() != p13_total_jobs
    {
        return Err(format!(
            "Pass 13 live PG16 cluster/OTLP check failed: stats={:?} otlp={:?}",
            p13_stats, p13_otlp_val
        )
        .into());
    }

    // Pass 14 live PG16 verification:
    // Canary workflow traffic splitter & auto-rollback controller + SchemaValidate Draft-2020-12
    // contract gate + in-memory SqlTransform analytical rollup LIVE over loopback HTTP & PostgreSQL 16!
    let p14_setup_wf: Workflow = serde_json::from_value(json!({
        "name": "Pass 14 PG16 DDL",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "DDL",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": conn_url,
                    "operation": "executeQuery",
                    "query": "CREATE TABLE IF NOT EXISTS p14_canary_rollups (req_key TEXT NOT NULL, version TEXT NOT NULL, region TEXT NOT NULL, total_amount INTEGER NOT NULL, PRIMARY KEY (req_key, region))"
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "DDL", "type": "main", "index": 0 }]] } }
    }))?;
    execute_workflow_with_options(
        &p14_setup_wf,
        vec![json!({})],
        &ExecutionOptions {
            live_postgres: true,
            ..ExecutionOptions::default()
        },
    )?;

    let make_p14_pg_wf = |ver: &str| -> Result<Workflow, Box<dyn std::error::Error>> {
        Ok(serde_json::from_value(json!({
            "id": "wf-p14-pg16-canary",
            "name": format!("Pass 14 PG16 Canary {ver}"),
            "active": true,
            "nodes": [
                {
                    "id": "1",
                    "name": "Hook",
                    "type": "n8n-nodes-base.webhook",
                    "parameters": { "path": "p14-pg16-orders", "httpMethod": "POST" }
                },
                {
                    "id": "2",
                    "name": "SplitLines",
                    "type": "n8n-nodes-base.splitOut",
                    "parameters": { "fieldToSplitOut": "body.lines" }
                },
                {
                    "id": "3",
                    "name": "ValidateContract",
                    "type": "n8n-nodes-base.schemaValidate",
                    "parameters": {
                        "schema": {
                            "type": "object",
                            "required": ["reqKey", "region", "amount"],
                            "additionalProperties": false,
                            "properties": {
                                "reqKey": { "type": "string", "minLength": 2 },
                                "region": { "enum": ["EU", "US"] },
                                "amount": { "type": "number", "minimum": 1 }
                            }
                        }
                    }
                },
                {
                    "id": "4",
                    "name": "SqlRollup",
                    "type": "n8n-nodes-base.sqlTransform",
                    "parameters": {
                        "query": format!("SELECT reqKey, '{}' AS version, region, SUM(amount) AS total_amount FROM items GROUP BY reqKey, region ORDER BY region ASC", ver)
                    }
                },
                {
                    "id": "5",
                    "name": "PgUpsert",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "executeQuery",
                        "query": "INSERT INTO p14_canary_rollups (req_key, version, region, total_amount) VALUES ($1, $2, $3, $4) ON CONFLICT (req_key, region) DO UPDATE SET version = EXCLUDED.version, total_amount = EXCLUDED.total_amount RETURNING req_key, version, region, total_amount",
                        "queryParams": ["={{ $json.reqKey }}", "={{ $json.version }}", "={{ $json.region }}", "={{ $json.total_amount }}"]
                    }
                },
                {
                    "id": "6",
                    "name": "Agg",
                    "type": "n8n-nodes-base.aggregate",
                    "parameters": { "aggregate": "aggregateAllItemData", "destinationFieldName": "persisted" }
                },
                {
                    "id": "7",
                    "name": "RespondOk",
                    "type": "n8n-nodes-base.respondToWebhook",
                    "parameters": {
                        "respondWith": "json",
                        "responseCode": 200,
                        "responseBody": format!("={{{{ {{ \"version\": \"{ver}\", \"persisted\": $json.persisted }} }}}}")
                    }
                },
                {
                    "id": "8",
                    "name": "RespondInvalid",
                    "type": "n8n-nodes-base.respondToWebhook",
                    "parameters": {
                        "respondWith": "json",
                        "responseCode": 422,
                        "responseBody": "={{ { \"rejected\": true, \"errors\": $json.errors } }}"
                    }
                }
            ],
            "connections": {
                "Hook": { "main": [[{ "node": "SplitLines", "type": "main", "index": 0 }]] },
                "SplitLines": { "main": [[{ "node": "ValidateContract", "type": "main", "index": 0 }]] },
                "ValidateContract": {
                    "main": [
                        [{ "node": "SqlRollup", "type": "main", "index": 0 }],
                        [{ "node": "RespondInvalid", "type": "main", "index": 0 }]
                    ]
                },
                "SqlRollup": { "main": [[{ "node": "PgUpsert", "type": "main", "index": 0 }]] },
                "PgUpsert": { "main": [[{ "node": "Agg", "type": "main", "index": 0 }]] },
                "Agg": { "main": [[{ "node": "RespondOk", "type": "main", "index": 0 }]] }
            }
        }))?)
    };

    let p14_v1 = make_p14_pg_wf("v1-stable")?;
    let p14_v2_bad =
        p14_versioned_webhook_wf("wf-p14-pg16-canary", "p14-pg16-orders", "v2-broken", true)?;
    let p14_v3_good = make_p14_pg_wf("v3-canary")?;
    let p14_api_key = "p14-pg16-admin";
    let p14_srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        inline_workflows: vec![p14_v1],
        api_keys: vec![ApiKeySpec {
            key: p14_api_key.into(),
            tenant_id: "default".into(),
            role: TenantRole::Admin,
            subject: "pg16-ops".into(),
            scopes: vec!["*".into()],
        }],
        live_postgres: true,
        enable_cron_runner: false,
        ..ServerConfig::default()
    })?;
    let p14_hdrs = BTreeMap::from([
        ("X-N8N-API-KEY".into(), p14_api_key.into()),
        ("Content-Type".into(), "application/json".into()),
    ]);
    let _ = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/workflows/wf-p14-pg16-canary/canary",
            p14_srv.base_url()
        ),
        headers: p14_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "canaryWorkflow": p14_v2_bad,
            "weightPct": 100,
            "maxErrorRatePct": 10.0,
            "minSamples": 3
        })),
        timeout_ms: 5_000,
    })?;
    for i in 1..=3 {
        let r = execute_http_request(&HttpRequestSpec {
            method: "POST".into(),
            url: format!("{}/webhook/p14-pg16-orders", p14_srv.base_url()),
            headers: BTreeMap::from([
                ("Content-Type".into(), "application/json".into()),
                ("Idempotency-Key".into(), format!("pg14-rb-{i}")),
            ]),
            query: BTreeMap::new(),
            body: None,
            body_json: Some(
                json!({ "lines": [{ "reqKey": format!("rk-{i}"), "region": "EU", "amount": 50 }] }),
            ),
            timeout_ms: 5_000,
        })?;
        if r.status != 500 {
            p14_srv.shutdown();
            return Err("Pass 14 PG16 broken canary did not return 500".into());
        }
    }
    // Retry key 3 -> auto-rolled back to stable v1 -> SchemaValidate -> SqlTransform -> PG16 UPSERT RETURNING *!
    let p14_recov = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p14-pg16-orders", p14_srv.base_url()),
        headers: BTreeMap::from([
            ("Content-Type".into(), "application/json".into()),
            ("Idempotency-Key".into(), "pg14-rb-3".into()),
        ]),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "lines": [
                { "reqKey": "rk-3", "region": "EU", "amount": 40 },
                { "reqKey": "rk-3", "region": "EU", "amount": 60 }
            ]
        })),
        timeout_ms: 5_000,
    })?;
    // Invalid contract -> 422 JSON-Pointer errors, zero bad PG16 rows
    let p14_bad_contract = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p14-pg16-orders", p14_srv.base_url()),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(
            json!({ "lines": [{ "reqKey": "rk-bad", "region": "MARS", "amount": -5 }] }),
        ),
        timeout_ms: 5_000,
    })?;
    // Stage fixed v3 canary at 50% -> promote -> live PG16 write with version=v3-canary
    let _ = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/workflows/wf-p14-pg16-canary/canary",
            p14_srv.base_url()
        ),
        headers: p14_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "stableVersion": 1,
            "canaryWorkflow": p14_v3_good,
            "weightPct": 50
        })),
        timeout_ms: 5_000,
    })?;
    let _ = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/workflows/wf-p14-pg16-canary/canary/promote",
            p14_srv.base_url()
        ),
        headers: p14_hdrs,
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: None,
        timeout_ms: 5_000,
    })?;
    let p14_v3_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p14-pg16-orders", p14_srv.base_url()),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "lines": [
                { "reqKey": "rk-v3", "region": "US", "amount": 250 },
                { "reqKey": "rk-v3", "region": "US", "amount": 150 }
            ]
        })),
        timeout_ms: 5_000,
    })?;
    p14_srv.shutdown();

    if p14_recov.status != 200
        || p14_recov.body_json["version"] != json!("v1-stable")
        || p14_recov.body_json["persisted"][0]["total_amount"] != json!(100)
        || p14_bad_contract.status != 422
        || p14_v3_resp.status != 200
        || p14_v3_resp.body_json["version"] != json!("v3-canary")
        || p14_v3_resp.body_json["persisted"][0]["total_amount"] != json!(400)
    {
        return Err(format!(
            "Pass 14 live PG16 canary/SchemaValidate/SqlTransform oracle failed: recov={} bad={} v3={}",
            p14_recov.body_text, p14_bad_contract.body_text, p14_v3_resp.body_text
        )
        .into());
    }

    println!("Live PostgreSQL 16 Docker Oracle: PASS (RETURNING * + SQLi + tx + batch UPSERT + JOIN ETL + errorTrigger DLQ + Multi-Integration Webhook->Stripe->PG16->Redis->S3->AI->Slack + Pass 7 Persistent DLQ Recovery + Pass 8 Multi-Tenant Isolation & Webhook Idempotency + Pass 9 Shopify HMAC->YAML->TOML->PG16->FTS5 Search->Debugger/Profiler + Pass 10 Public REST API v1 + Circuit Breaker/Bulkhead + Idempotent DLQ Replay + Pass 11 External Secrets + Atomic Key Rotation + SSE Stream/Resume + Redacted Webhook Replay + Pass 12 GraphQL OAuth2/Pagination -> Protobuf Wire Codec -> Metered PG16 -> 429 Quota + /api/v1/usage + SARIF 2.1.0 Lint + Pass 13 Lock-Free PG16 Multi-Worker Cluster Queue (6 workers / 24 jobs / 0 double-exec / 3 dead-worker takeovers / zombie fencing / idempotent complete) + W3C OTLP/JSON Trace Tree + Pass 14 Live Canary Splitter & Auto-Rollback Controller -> SchemaValidate Draft-2020-12 Gate -> In-Memory SqlTransform -> PG16 UPSERT RETURNING * verified, container cleaned up)");
    Ok(())
}

fn run_etl_benchmark(item_count: usize, label: &str) -> Result<(), Box<dyn std::error::Error>> {
    let wf: Workflow = serde_json::from_value(json!({
        "name": format!("{label} ETL Throughput Benchmark"),
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Start",
                "type": "n8n-nodes-base.manualTrigger",
                "parameters": {}
            },
            {
                "id": "2",
                "name": "Enrich",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            {"id": "a1", "name": "total", "value": "={{ $json.price * $json.qty }}", "type": "number"},
                            {"id": "a2", "name": "tier", "value": "={{ $json.price * $json.qty >= 200 ? 'vip' : 'std' }}", "type": "string"},
                            {"id": "a3", "name": "skuNorm", "value": "={{ $json.sku.trim().toUpperCase() }}", "type": "string"}
                        ]
                    }
                }
            },
            {
                "id": "3",
                "name": "OnlyActiveHighValue",
                "type": "n8n-nodes-base.filter",
                "parameters": {
                    "conditions": {
                        "combinator": "and",
                        "conditions": [
                            {"leftValue": "={{ $json.active }}", "rightValue": true, "operator": {"type": "boolean", "operation": "equals"}},
                            {"leftValue": "={{ $json.total }}", "rightValue": 100, "operator": {"type": "number", "operation": "gte"}}
                        ]
                    }
                }
            },
            {
                "id": "4",
                "name": "SortByTotalDesc",
                "type": "n8n-nodes-base.sort",
                "parameters": {
                    "sortFieldsUi": {
                        "sortField": [
                            {"fieldName": "total", "order": "descending"},
                            {"fieldName": "id", "order": "ascending"}
                        ]
                    }
                }
            },
            {
                "id": "5",
                "name": "Top500",
                "type": "n8n-nodes-base.limit",
                "parameters": {
                    "maxItems": 500,
                    "keep": "firstItems"
                }
            },
            {
                "id": "6",
                "name": "AggregateTop",
                "type": "n8n-nodes-base.aggregate",
                "parameters": {
                    "aggregate": "aggregateAllItemData",
                    "destinationFieldName": "topOrders"
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Enrich", "type": "main", "index": 0}]]},
            "Enrich": {"main": [[{"node": "OnlyActiveHighValue", "type": "main", "index": 0}]]},
            "OnlyActiveHighValue": {"main": [[{"node": "SortByTotalDesc", "type": "main", "index": 0}]]},
            "SortByTotalDesc": {"main": [[{"node": "Top500", "type": "main", "index": 0}]]},
            "Top500": {"main": [[{"node": "AggregateTop", "type": "main", "index": 0}]]}
        }
    }))?;

    let mut items = Vec::with_capacity(item_count);
    for i in 0..item_count {
        items.push(json!({
            "id": i,
            "sku": format!("  sku-{:05}  ", i % 250),
            "price": ((i * 37) % 150) + 10,
            "qty": (i % 5) + 1,
            "active": i % 4 != 0
        }));
    }

    let opts = ExecutionOptions {
        max_items: item_count.saturating_mul(10).max(100_000),
        max_value_nodes: item_count.saturating_mul(200).max(2_000_000),
        ..ExecutionOptions::default()
    };

    let t0 = Instant::now();
    let res = execute_workflow_with_options(&wf, items, &opts)?;
    let elapsed = t0.elapsed();
    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
    let items_per_sec = (item_count as f64) / elapsed.as_secs_f64();

    let agg_len = res
        .node_outputs
        .get("AggregateTop")
        .and_then(|b| b.first())
        .and_then(|v| v.first())
        .and_then(|o| o.get("topOrders"))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if agg_len != 500 {
        return Err(
            format!("{label} ETL benchmark expected 500 aggregated orders, got {agg_len}").into(),
        );
    }

    println!(
        "{label} ETL benchmark (Set+Expr -> Filter -> Sort -> Limit -> Aggregate): {:.2} ms ({:.0} items/sec, {} top orders verified)",
        elapsed_ms, items_per_sec, agg_len
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Verify {
            strict,
            live_oracle,
        } => {
            let _ = run_verify(strict, live_oracle, true)?;
            Ok(())
        }
        Command::Bench => {
            run_etl_benchmark(10_000, "10,000-item")?;
            run_etl_benchmark(100_000, "100,000-item")?;

            let t0 = Instant::now();
            const ITERS: usize = 10;
            let mut total_cases = 0usize;
            for _ in 0..ITERS {
                let rep = run_verify(true, false, false)?;
                total_cases = rep.total;
            }
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{ITERS} full parity suite iterations ({total_cases} fixtures incl. live HTTP mock + live webhook server) completed in {:.2} ms ({:.2} ms/iter)",
                elapsed_ms,
                elapsed_ms / (ITERS as f64)
            );
            Ok(())
        }
    }
}
