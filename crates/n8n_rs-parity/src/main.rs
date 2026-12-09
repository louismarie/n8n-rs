#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use n8n_rs_core::{execute_workflow, validate_workflow, ExecutionResult, Workflow};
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

#[derive(Debug, Deserialize)]
struct MockHttpRoute {
    method: String,
    path_prefix: String,
    status: u16,
    #[serde(default = "default_status_text")]
    status_text: String,
    body: Value,
}

fn default_status_text() -> String {
    "OK".to_string()
}

#[derive(Debug, Deserialize)]
struct ExpectedHttpCheck {
    method: String,
    url_contains: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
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
    trace: ExpectedTraceChecks,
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
        for _ in 0..expected_count {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];

            // Read headers first, then exact Content-Length bytes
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

            let matched = routes.iter().find(|r| {
                r.method.eq_ignore_ascii_case(req_method) && req_target.starts_with(&r.path_prefix)
            });

            let (status, status_text, body_str) = match matched {
                Some(r) => (
                    r.status,
                    r.status_text.as_str(),
                    serde_json::to_string(&r.body).unwrap_or_else(|_| "{}".to_string()),
                ),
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

    // 4. Recorded HTTP request checks + server-side side-effect verification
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

            // Also verify the live TCP mock server actually received this request over the wire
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
                for (hk, hv) in &exp_req.headers {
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

    Ok(())
}

fn eval_fixture(mut fixture: Value) -> Result<(bool, usize, String), Box<dyn std::error::Error>> {
    let mock_server = if let Some(routes_val) = fixture.get("mock_http") {
        let routes: Vec<MockHttpRoute> = serde_json::from_value(routes_val.clone())?;
        let expected_reqs = fixture
            .get("expected")
            .and_then(|e| e.get("http_requests"))
            .and_then(Value::as_array)
            .map(Vec::len)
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

    let items: Vec<Value> = serde_json::from_value(fixture["input_items"].clone())?;
    let res = execute_workflow(&wf, items)?;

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

    if let Some(exp_val) = fixture.get("expected") {
        let expected: ExpectedAssertions = serde_json::from_value(exp_val.clone())?;
        match verify_assertions(&res, &expected, server_reqs.as_deref()) {
            Ok(()) => {
                let extra = if !res.http_requests.is_empty() {
                    format!(
                        "{} nodes, {} HTTP req(s) verified",
                        res.trace.len(),
                        res.http_requests.len()
                    )
                } else if !res.errors.is_empty() {
                    format!(
                        "{} nodes, {} error(s) routed",
                        res.trace.len(),
                        res.errors.len()
                    )
                } else {
                    format!("{} node run(s), exact output match", res.trace.len())
                };
                return Ok((true, res.trace.len(), extra));
            }
            Err(msg) => return Ok((false, res.trace.len(), msg)),
        }
    }

    Ok((
        false,
        res.trace.len(),
        "fixture missing 'expected' assertion block".to_string(),
    ))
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

fn run_etl_10k_benchmark() -> Result<(), Box<dyn std::error::Error>> {
    const ITEM_COUNT: usize = 10_000;
    let wf: Workflow = serde_json::from_value(json!({
        "name": "10k ETL Throughput Benchmark",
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

    let mut items = Vec::with_capacity(ITEM_COUNT);
    for i in 0..ITEM_COUNT {
        items.push(json!({
            "id": i,
            "sku": format!("  sku-{:05}  ", i % 250),
            "price": ((i * 37) % 150) + 10,
            "qty": (i % 5) + 1,
            "active": i % 4 != 0
        }));
    }

    let t0 = Instant::now();
    let res = execute_workflow(&wf, items)?;
    let elapsed = t0.elapsed();
    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
    let items_per_sec = (ITEM_COUNT as f64) / elapsed.as_secs_f64();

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
            format!("10k ETL benchmark expected 500 aggregated orders, got {agg_len}").into(),
        );
    }

    println!(
        "10,000-item ETL benchmark (Set+Expr -> Filter -> Sort -> Limit -> Aggregate): {:.2} ms ({:.0} items/sec, {} top orders verified)",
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
            run_etl_10k_benchmark()?;

            let t0 = Instant::now();
            const ITERS: usize = 25;
            for _ in 0..ITERS {
                let _ = run_verify(true, false, false)?;
            }
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{ITERS} full parity suite iterations (16 fixtures incl. live HTTP mock) completed in {:.2} ms ({:.2} ms/iter)",
                elapsed_ms,
                elapsed_ms / (ITERS as f64)
            );
            Ok(())
        }
    }
}
