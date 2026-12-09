#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use n8n_rs_core::{
    execute_http_request, execute_workflow_with_options, validate_workflow, CredentialCipher,
    ExecutionOptions, ExecutionResult, HttpRequestSpec, ServerConfig, Storage, WebhookServer,
    Workflow,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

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
    body: Value,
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
    body: Value,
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
    items: Vec<FixtureCredentialSpec>,
}

#[derive(Debug, Deserialize)]
struct FixtureOptions {
    #[serde(default)]
    max_code_instructions: Option<usize>,
    #[serde(default)]
    max_subworkflow_depth: Option<usize>,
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
struct LiveWebhookRequestSpec {
    method: String,
    path: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    query: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<Value>,
    expected_status: u16,
    #[serde(default)]
    expected_headers: BTreeMap<String, String>,
    #[serde(default)]
    expected_body: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct CronTickSpec {
    timestamp: String,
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

struct CapturedServerRequest {
    raw_head: String,
    raw_body: String,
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
        let mut route_hits: Vec<usize> = vec![0; routes.len()];
        for _ in 0..expected_count {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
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

            let (status, status_text, body_str) = match matched_idx {
                Some(ridx) => {
                    let r = &routes[ridx];
                    let hit = route_hits[ridx];
                    route_hits[ridx] = hit.saturating_add(1);
                    if !r.sequence.is_empty() {
                        let step = &r.sequence[hit.min(r.sequence.len() - 1)];
                        (
                            step.status,
                            step.status_text.as_str(),
                            serde_json::to_string(&step.body).unwrap_or_else(|_| "{}".to_string()),
                        )
                    } else {
                        (
                            r.status,
                            r.status_text.as_str(),
                            serde_json::to_string(&r.body).unwrap_or_else(|_| "{}".to_string()),
                        )
                    }
                }
                None => (
                    404,
                    "Not Found",
                    r#"{"error":"route not found"}"#.to_string(),
                ),
            };

            let resp = format!(
                "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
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
                    let wire_json: Value = serde_json::from_str(&srv.raw_body).map_err(|e| {
                        format!("mock HTTP server wire req {i} body not valid JSON: {e}")
                    })?;
                    if &wire_json != exp_body {
                        return Err(format!(
                            "mock HTTP server wire req {i} JSON body mismatch: expected {exp_body}, got {wire_json}"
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
    // Optional companion mock HTTP server for workflows that call external HTTP APIs
    let mock_server = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_reqs = fixture
            .get("mock_http_expected_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(routes.len());
        let server = spawn_mock_http_server(routes, expected_reqs)?;
        if let Some(wf_val) = fixture.get_mut("workflow") {
            replace_placeholder(wf_val, "{{MOCK_SERVER_URL}}", &server.base_url);
        }
        if let Some(wfs_val) = fixture.get_mut("workflows") {
            replace_placeholder(wfs_val, "{{MOCK_SERVER_URL}}", &server.base_url);
        }
        Some(server.handle)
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

    for (idx, req_spec) in requests.iter().enumerate() {
        let mut headers = req_spec.headers.clone();
        let body_str = req_spec
            .body
            .as_ref()
            .map(|b| serde_json::to_string(b).unwrap_or_default());
        if body_str.is_some()
            && !headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            headers.insert("Content-Type".into(), "application/json".into());
        }
        let spec = HttpRequestSpec {
            method: req_spec.method.clone(),
            url: format!("{base}{}", req_spec.path),
            headers,
            query: req_spec.query.clone(),
            body: body_str,
            body_json: req_spec.body.clone(),
            timeout_ms: 5_000,
        };
        let resp = execute_http_request(&spec)?;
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
    }

    if let Some(handle) = mock_server {
        let _ = handle.join();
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
                .filter(|r| r.expected_status != 401 && r.expected_status != 404)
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
        let report = server.run_cron_tick_at(dt, tick.dry_run)?;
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

fn eval_fixture(mut fixture: Value) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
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
        if let Some(wf_val) = fixture.get_mut("workflow") {
            replace_placeholder(wf_val, "{{MOCK_SERVER_URL}}", &server.base_url);
        }
        Some((server.captured, server.handle))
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

    if let Some(cred_val) = fixture.get("encrypted_credentials") {
        let spec: FixtureEncryptedCredentials = serde_json::from_value(cred_val.clone())?;
        let cipher = CredentialCipher::from_passphrase(&spec.encryption_key)?;
        let storage = Storage::open_in_memory()?;
        for item in &spec.items {
            storage.save_credential(&cipher, &item.id, &item.name, &item.cred_type, &item.data)?;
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
        opts.credentials = storage.load_all_credentials(&cipher)?;
    }

    let items: Vec<Value> = serde_json::from_value(fixture["input_items"].clone())?;
    let exec_res = execute_workflow_with_options(&wf, items, &opts);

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
