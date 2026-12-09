use crate::engine::{execute_workflow_with_options, ExecutionOptions};
use crate::error::EngineError;
use crate::storage::{CredentialCipher, Storage};
use crate::workflow::{parse_workflow, validate_workflow, Workflow};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_REQUEST_BYTES: usize = 10 * 1024 * 1024;

/// Configuration for [`WebhookServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub workflows_dir: Option<PathBuf>,
    pub inline_workflows: Vec<Workflow>,
    pub db_path: Option<PathBuf>,
    pub encryption_key: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 5678,
            workflows_dir: None,
            inline_workflows: Vec::new(),
            db_path: None,
            encryption_key: None,
        }
    }
}

/// Registered webhook route metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisteredWebhook {
    pub method: String,
    pub path: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub node_name: String,
}

struct ServerState {
    workflows: BTreeMap<String, Workflow>,
    sub_workflows: BTreeMap<String, Workflow>,
    webhooks: Vec<RegisteredWebhook>,
    storage: Mutex<Storage>,
    cipher: Option<CredentialCipher>,
    listen_addr: SocketAddr,
}

/// Handle to a running background [`WebhookServer`] (ideal for tests and embedded use).
pub struct WebhookServerHandle {
    addr: SocketAddr,
    shutdown_flag: Arc<AtomicBool>,
    state: Arc<ServerState>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl WebhookServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn registered_webhooks(&self) -> &[RegisteredWebhook] {
        &self.state.webhooks
    }

    pub fn workflow_count(&self) -> usize {
        self.state.workflows.len()
    }

    /// Gracefully stops the server listener loop and joins the background thread.
    pub fn shutdown(mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WebhookServerHandle {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Live HTTP webhook & REST API server for `n8n-rs`.
pub struct WebhookServer;

impl WebhookServer {
    /// Starts the webhook server on a background thread and returns a [`WebhookServerHandle`].
    pub fn start(config: ServerConfig) -> Result<WebhookServerHandle, EngineError> {
        let (listener, state) = prepare_server(config)?;
        let addr = state.listen_addr;
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let flag_bg = Arc::clone(&shutdown_flag);
        let state_bg = Arc::clone(&state);

        let join_handle = thread::spawn(move || {
            serve_loop(listener, state_bg, flag_bg);
        });

        Ok(WebhookServerHandle {
            addr,
            shutdown_flag,
            state,
            join_handle: Some(join_handle),
        })
    }

    /// Runs the webhook server in the foreground, printing listening info to stdout.
    pub fn run_blocking(config: ServerConfig) -> Result<(), EngineError> {
        let (listener, state) = prepare_server(config)?;
        println!("Listening on http://{}", state.listen_addr);
        println!(
            "Loaded {} workflow(s), {} webhook route(s)",
            state.workflows.len(),
            state.webhooks.len()
        );
        for wh in &state.webhooks {
            println!(
                "  - {} /webhook/{} -> {} ({})",
                wh.method,
                wh.path.trim_start_matches('/'),
                wh.workflow_name,
                wh.node_name
            );
        }
        let _ = std::io::stdout().flush();

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        serve_loop(listener, state, shutdown_flag);
        Ok(())
    }
}

fn prepare_server(config: ServerConfig) -> Result<(TcpListener, Arc<ServerState>), EngineError> {
    let storage = match &config.db_path {
        Some(p) if p.to_string_lossy() != ":memory:" => Storage::open(p)?,
        _ => Storage::open_in_memory()?,
    };

    let cipher = match config
        .encryption_key
        .clone()
        .or_else(|| std::env::var("N8N_ENCRYPTION_KEY").ok())
    {
        Some(k) if !k.is_empty() => Some(CredentialCipher::from_passphrase(&k)?),
        _ => None,
    };

    let mut loaded_workflows: Vec<Workflow> = Vec::new();
    if let Some(ref dir) = config.workflows_dir {
        let entries = fs::read_dir(dir).map_err(|e| {
            EngineError::Server(format!(
                "failed reading workflows directory '{}': {e}",
                dir.display()
            ))
        })?;
        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = entry
                .map_err(|e| EngineError::Server(format!("directory entry read error: {e}")))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                paths.push(path);
            }
        }
        paths.sort();
        for path in paths {
            let raw = fs::read_to_string(&path).map_err(|e| {
                EngineError::Server(format!("failed reading '{}': {e}", path.display()))
            })?;
            let wf = parse_workflow(&raw).map_err(|e| {
                EngineError::Server(format!("invalid workflow JSON '{}': {e}", path.display()))
            })?;
            let report = validate_workflow(&wf);
            if !report.valid {
                return Err(EngineError::Server(format!(
                    "workflow '{}' failed validation: {}",
                    path.display(),
                    report.errors.join("; ")
                )));
            }
            loaded_workflows.push(wf);
        }
    }
    loaded_workflows.extend(config.inline_workflows);

    let mut workflows_map = BTreeMap::new();
    let mut sub_workflows = BTreeMap::new();
    let mut webhooks = Vec::new();

    for wf in loaded_workflows {
        let wf_id = storage.upsert_workflow(&wf)?;
        for node in &wf.nodes {
            if node.node_type == "n8n-nodes-base.webhook" && !node.disabled {
                let raw_path = node
                    .parameters
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or(&node.name);
                let clean_path = raw_path.trim().trim_matches('/').to_string();
                let method = node
                    .parameters
                    .get("httpMethod")
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .trim()
                    .to_ascii_uppercase();
                webhooks.push(RegisteredWebhook {
                    method,
                    path: clean_path,
                    workflow_id: wf_id.clone(),
                    workflow_name: wf.name.clone(),
                    node_name: node.name.clone(),
                });
            }
        }
        sub_workflows.insert(wf_id.clone(), wf.clone());
        if !wf.name.is_empty() {
            sub_workflows.insert(wf.name.clone(), wf.clone());
        }
        workflows_map.insert(wf_id, wf);
    }

    let bind_addr = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| EngineError::Server(format!("failed binding '{bind_addr}': {e}")))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| EngineError::Server(format!("failed reading local_addr: {e}")))?;

    let state = Arc::new(ServerState {
        workflows: workflows_map,
        sub_workflows,
        webhooks,
        storage: Mutex::new(storage),
        cipher,
        listen_addr,
    });

    Ok((listener, state))
}

fn serve_loop(listener: TcpListener, state: Arc<ServerState>, shutdown_flag: Arc<AtomicBool>) {
    for incoming in listener.incoming() {
        if shutdown_flag.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = incoming else {
            continue;
        };
        if shutdown_flag.load(Ordering::SeqCst) {
            break;
        }
        let st = Arc::clone(&state);
        thread::spawn(move || {
            handle_connection(stream, &st);
        });
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body_bytes: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length = 0usize;

    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_REQUEST_BYTES {
            return Err("request body exceeds 10MB limit".into());
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none() {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos);
                let head = String::from_utf8_lossy(raw.get(..pos).unwrap_or(&[]));
                for line in head.split("\r\n").skip(1) {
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

    let hend = header_end.ok_or_else(|| "malformed HTTP request".to_string())?;
    let head_str = String::from_utf8_lossy(raw.get(..hend).unwrap_or(&[]));
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| "empty request line".to_string())?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let raw_target = parts.next().unwrap_or("/");

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query_string(q)),
        None => (raw_target.to_string(), BTreeMap::new()),
    };

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_start = (hend + 4).min(raw.len());
    let body_end = body_start.saturating_add(content_length).min(raw.len());
    let body_bytes = raw.get(body_start..body_end).unwrap_or(&[]).to_vec();

    Ok(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body_bytes,
    })
}

fn parse_query_string(q: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (url_decode(k), url_decode(v)),
            None => (url_decode(pair), String::new()),
        };
        if !k.is_empty() {
            out.insert(k, v);
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'+' {
            out.push(b' ');
            i += 1;
        } else if b == b'%' && i + 2 < bytes.len() {
            let h1 = bytes.get(i + 1).copied().unwrap_or(0);
            let h2 = bytes.get(i + 2).copied().unwrap_or(0);
            if let Ok(hex_str) = std::str::from_utf8(&[h1, h2]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(b);
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &BTreeMap<String, String>,
    body: &str,
) {
    let reason = status_reason(status);
    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        let sk = k.replace(['\r', '\n'], "");
        let sv = v.replace(['\r', '\n'], "");
        if !sk.eq_ignore_ascii_case("content-type")
            && !sk.eq_ignore_ascii_case("content-length")
            && !sk.eq_ignore_ascii_case("connection")
        {
            resp.push_str(&format!("{sk}: {sv}\r\n"));
        }
    }
    resp.push_str("\r\n");
    resp.push_str(body);
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

fn handle_connection(mut stream: TcpStream, state: &ServerState) {
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(msg) => {
            let body = json!({"error": msg}).to_string();
            write_http_response(
                &mut stream,
                400,
                "application/json",
                &BTreeMap::new(),
                &body,
            );
            return;
        }
    };

    // 1. Health endpoint
    if req.method == "GET" && req.path == "/healthz" {
        let body = json!({
            "status": "ok",
            "workflows": state.workflows.len(),
            "webhooks": state.webhooks.len(),
            "routes": state.webhooks,
        })
        .to_string();
        write_http_response(
            &mut stream,
            200,
            "application/json",
            &BTreeMap::new(),
            &body,
        );
        return;
    }

    // 2. REST API: GET /api/v1/workflows
    if req.method == "GET" && req.path == "/api/v1/workflows" {
        let list: Vec<Value> = state
            .workflows
            .iter()
            .map(|(id, wf)| {
                let whs: Vec<&RegisteredWebhook> = state
                    .webhooks
                    .iter()
                    .filter(|w| &w.workflow_id == id)
                    .collect();
                json!({
                    "id": id,
                    "name": wf.name,
                    "active": wf.active,
                    "nodeCount": wf.nodes.len(),
                    "webhooks": whs,
                })
            })
            .collect();
        let body = json!({"data": list}).to_string();
        write_http_response(
            &mut stream,
            200,
            "application/json",
            &BTreeMap::new(),
            &body,
        );
        return;
    }

    // 3. REST API: GET /api/v1/workflows/:id
    if req.method == "GET" {
        if let Some(wf_id) = req.path.strip_prefix("/api/v1/workflows/") {
            if let Some(wf) = state.workflows.get(wf_id) {
                let body = serde_json::to_string(wf).unwrap_or_else(|_| "{}".into());
                write_http_response(
                    &mut stream,
                    200,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
            } else {
                let body = json!({"error": format!("workflow '{wf_id}' not found")}).to_string();
                write_http_response(
                    &mut stream,
                    404,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
            }
            return;
        }
    }

    // 4. REST API: GET /api/v1/executions
    if req.method == "GET" && req.path == "/api/v1/executions" {
        let limit = req
            .query
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50);
        let wf_filter = req.query.get("workflowId").map(String::as_str);
        let rows_res = match state.storage.lock() {
            Ok(guard) => guard.list_executions(wf_filter, limit),
            Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
        };
        match rows_res {
            Ok(rows) => {
                let body = json!({"data": rows}).to_string();
                write_http_response(
                    &mut stream,
                    200,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
            }
            Err(e) => {
                let body = json!({"error": e.to_string()}).to_string();
                write_http_response(
                    &mut stream,
                    500,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
            }
        }
        return;
    }

    // 5. REST API: GET /api/v1/executions/:id
    if req.method == "GET" {
        if let Some(exec_id) = req.path.strip_prefix("/api/v1/executions/") {
            let row_res = match state.storage.lock() {
                Ok(guard) => guard.get_execution(exec_id),
                Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
            };
            match row_res {
                Ok(Some(rec)) => {
                    let body = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into());
                    write_http_response(
                        &mut stream,
                        200,
                        "application/json",
                        &BTreeMap::new(),
                        &body,
                    );
                }
                Ok(None) => {
                    let body =
                        json!({"error": format!("execution '{exec_id}' not found")}).to_string();
                    write_http_response(
                        &mut stream,
                        404,
                        "application/json",
                        &BTreeMap::new(),
                        &body,
                    );
                }
                Err(e) => {
                    let body = json!({"error": e.to_string()}).to_string();
                    write_http_response(
                        &mut stream,
                        500,
                        "application/json",
                        &BTreeMap::new(),
                        &body,
                    );
                }
            }
            return;
        }
    }

    // 6. Live webhook matching (`/webhook/<path>`, `/webhook-test/<path>`, or `/<path>`)
    let norm_req_path = req
        .path
        .strip_prefix("/webhook/")
        .or_else(|| req.path.strip_prefix("/webhook-test/"))
        .unwrap_or(&req.path)
        .trim_matches('/');

    let matched = state.webhooks.iter().find(|wh| {
        wh.path == norm_req_path
            && (wh.method == "*" || wh.method == "ANY" || wh.method == req.method)
    });

    let Some(wh) = matched else {
        let body = json!({"error": "webhook or API route not found", "path": req.path}).to_string();
        write_http_response(
            &mut stream,
            404,
            "application/json",
            &BTreeMap::new(),
            &body,
        );
        return;
    };

    let Some(wf) = state.workflows.get(&wh.workflow_id) else {
        let body = json!({"error": "registered workflow missing"}).to_string();
        write_http_response(
            &mut stream,
            500,
            "application/json",
            &BTreeMap::new(),
            &body,
        );
        return;
    };

    // Build n8n webhook payload item
    let body_text = String::from_utf8_lossy(&req.body_bytes).to_string();
    let parsed_body = if body_text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str::<Value>(&body_text)
            .unwrap_or_else(|_| Value::String(body_text.clone()))
    };

    let mut headers_obj = Map::new();
    for (k, v) in &req.headers {
        headers_obj.insert(k.clone(), Value::String(v.clone()));
    }
    let mut query_obj = Map::new();
    for (k, v) in &req.query {
        query_obj.insert(k.clone(), Value::String(v.clone()));
    }
    let webhook_item = json!({
        "headers": Value::Object(headers_obj),
        "params": {},
        "query": Value::Object(query_obj),
        "body": parsed_body,
        "webhookUrl": format!("http://{}{}", state.listen_addr, req.path),
        "executionMode": "production",
    });

    // Load decrypted credentials from SQLite if cipher is configured
    let credentials = if let Some(ref cipher) = state.cipher {
        match state.storage.lock() {
            Ok(guard) => guard.load_all_credentials(cipher).unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        }
    } else {
        BTreeMap::new()
    };

    let opts = ExecutionOptions {
        sub_workflows: state.sub_workflows.clone(),
        credentials,
        ..ExecutionOptions::default()
    };

    let started_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let t0 = Instant::now();
    let exec_res = execute_workflow_with_options(wf, vec![webhook_item], &opts);
    let duration_us = t0.elapsed().as_micros() as u64;
    let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    match exec_res {
        Ok(res) => {
            let exec_id = match state.storage.lock() {
                Ok(guard) => guard
                    .record_execution(
                        &wh.workflow_id,
                        &wh.workflow_name,
                        "webhook",
                        &started_at,
                        &finished_at,
                        duration_us,
                        Ok(&res),
                    )
                    .unwrap_or_else(|_| "unpersisted".to_string()),
                Err(_) => "unpersisted".to_string(),
            };

            if let Some(resp_spec) = res.webhook_response {
                let mut hdrs = resp_spec.headers;
                hdrs.insert("X-Execution-Id".to_string(), exec_id);
                write_http_response(
                    &mut stream,
                    resp_spec.status_code,
                    &resp_spec.content_type,
                    &hdrs,
                    &resp_spec.body,
                );
            } else {
                let last_val = res
                    .trace
                    .last()
                    .and_then(|t| res.node_outputs.get(&t.node_name))
                    .and_then(|b| b.first())
                    .and_then(|items| {
                        if items.len() == 1 {
                            items.first().cloned()
                        } else {
                            Some(Value::Array(items.clone()))
                        }
                    })
                    .unwrap_or_else(|| json!({"status": "ok", "executionId": exec_id}));
                let mut hdrs = BTreeMap::new();
                hdrs.insert("X-Execution-Id".to_string(), exec_id);
                let body = serde_json::to_string(&last_val).unwrap_or_else(|_| "{}".into());
                write_http_response(&mut stream, 200, "application/json", &hdrs, &body);
            }
        }
        Err(err) => {
            let err_str = err.to_string();
            let exec_id = match state.storage.lock() {
                Ok(guard) => guard
                    .record_execution(
                        &wh.workflow_id,
                        &wh.workflow_name,
                        "webhook",
                        &started_at,
                        &finished_at,
                        duration_us,
                        Err(&err_str),
                    )
                    .unwrap_or_else(|_| "unpersisted".to_string()),
                Err(_) => "unpersisted".to_string(),
            };
            let mut hdrs = BTreeMap::new();
            hdrs.insert("X-Execution-Id".to_string(), exec_id.clone());
            let body = json!({"error": err_str, "executionId": exec_id}).to_string();
            write_http_response(&mut stream, 500, "application/json", &hdrs, &body);
        }
    }
}
