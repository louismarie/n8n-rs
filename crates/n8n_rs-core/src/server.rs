use crate::engine::{
    execute_workflow_capturing_failure, execute_workflow_from_node_capturing_failure,
    ExecutionOptions,
};
use crate::error::EngineError;
use crate::http_client::HttpSecurityPolicy;
use crate::metrics::MetricsRegistry;
use crate::multipart::{
    extract_multipart_boundary, parse_multipart_form_data, DEFAULT_MAX_MULTIPART_PARTS,
};
use crate::nodes_ext::{cron_matches, extract_schedule_cron};
use crate::nodes_pass3::{constant_time_eq, make_binary_entry};
use crate::storage::{
    redact_credential_secrets, CredentialCipher, CredentialRecord, DeadLetterRecord,
    DlqReplayOutcome, Storage,
};
use crate::workflow::{parse_workflow, validate_workflow, Workflow, WorkflowNode};
use base64::Engine as _;
use chrono::{DateTime, Timelike, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Default hard cap on incoming HTTP webhook / upload payload bytes (10 MiB).
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 10 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Token-bucket rate limit configuration for a webhook route.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct WebhookRateLimitConfig {
    /// Maximum burst tokens in the bucket (must be >= 1).
    pub capacity: u32,
    /// Sustained token refill rate in tokens per second (must be >= 0.0).
    pub refill_per_sec: f64,
}

impl WebhookRateLimitConfig {
    pub fn new(capacity: u32, refill_per_sec: f64) -> Self {
        let cap = capacity.max(1);
        let rate = if refill_per_sec.is_finite() && refill_per_sec >= 0.0 {
            refill_per_sec
        } else {
            0.0
        };
        Self {
            capacity: cap,
            refill_per_sec: rate,
        }
    }
}

/// Deterministic token-bucket rate limiter supporting both wall-clock (`Instant`) and
/// injected-time (`try_consume_at`) evaluation for property tests.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
    last_refill_secs: f64,
}

impl TokenBucket {
    pub fn new(cfg: WebhookRateLimitConfig) -> Self {
        let cap = f64::from(cfg.capacity.max(1));
        let rate = if cfg.refill_per_sec.is_finite() && cfg.refill_per_sec >= 0.0 {
            cfg.refill_per_sec
        } else {
            0.0
        };
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: rate,
            last_refill: Instant::now(),
            last_refill_secs: 0.0,
        }
    }

    /// Consumes one token using wall-clock time.
    /// Returns `Ok((remaining_tokens, capacity))` or `Err(retry_after_secs)`.
    pub fn try_consume(&mut self) -> Result<(u32, u32), u64> {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.consume_after_elapsed(elapsed)
    }

    /// Consumes one token at an explicit monotonic timestamp `now_secs` (for deterministic tests).
    pub fn try_consume_at(&mut self, now_secs: f64) -> Result<(u32, u32), u64> {
        let safe_now = if now_secs.is_finite() && now_secs >= self.last_refill_secs {
            now_secs
        } else {
            self.last_refill_secs
        };
        let elapsed = (safe_now - self.last_refill_secs).max(0.0);
        self.last_refill_secs = safe_now;
        self.consume_after_elapsed(elapsed)
    }

    fn consume_after_elapsed(&mut self, elapsed_secs: f64) -> Result<(u32, u32), u64> {
        if elapsed_secs > 0.0 && self.refill_per_sec > 0.0 {
            let added = elapsed_secs * self.refill_per_sec;
            if added.is_finite() {
                self.tokens = (self.tokens + added).min(self.capacity);
            }
        }
        let cap_u32 = (self.capacity.round() as u32).max(1);
        if self.tokens >= 1.0 {
            self.tokens = (self.tokens - 1.0).max(0.0);
            Ok((self.tokens.floor() as u32, cap_u32))
        } else {
            let needed = (1.0 - self.tokens).max(0.0);
            let retry_after = if self.refill_per_sec > 0.0 {
                let raw = (needed / self.refill_per_sec).ceil();
                if raw.is_finite() && raw >= 1.0 {
                    (raw as u64).min(86_400)
                } else {
                    1
                }
            } else {
                60
            };
            Err(retry_after)
        }
    }
}

/// Configuration for [`WebhookServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub workflows_dir: Option<PathBuf>,
    pub inline_workflows: Vec<Workflow>,
    pub db_path: Option<PathBuf>,
    pub encryption_key: Option<String>,
    pub enable_cron_runner: bool,
    pub cron_poll_interval_ms: u64,
    pub cron_dry_run: bool,
    pub http_security_policy: HttpSecurityPolicy,
    pub max_upload_bytes: usize,
    pub default_webhook_rate_limit: Option<WebhookRateLimitConfig>,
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
            enable_cron_runner: true,
            cron_poll_interval_ms: 1_000,
            cron_dry_run: false,
            http_security_policy: HttpSecurityPolicy::default(),
            max_upload_bytes: DEFAULT_MAX_UPLOAD_BYTES,
            default_webhook_rate_limit: None,
        }
    }
}

/// Registered webhook route metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegisteredWebhook {
    pub method: String,
    pub path: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub node_name: String,
    #[serde(default = "default_auth_mode")]
    pub authentication: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<WebhookRateLimitConfig>,
}

fn default_auth_mode() -> String {
    "none".to_string()
}

/// Registered cron schedule metadata from `n8n-nodes-base.scheduleTrigger` workflows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisteredSchedule {
    pub workflow_id: String,
    pub workflow_name: String,
    pub node_name: String,
    pub cron_expression: String,
    pub active: bool,
}

/// Result of a single deterministic or background cron scheduler tick.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CronTickReport {
    pub tick_timestamp: String,
    pub evaluated_count: usize,
    pub triggered_workflows: Vec<String>,
    pub execution_ids: Vec<String>,
    pub dry_run: bool,
}

struct PendingWaitRecord {
    workflow_id: String,
    workflow_name: String,
    node_name: String,
    execution_id: String,
    prior_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    paused_items: Vec<Value>,
}

struct ServerState {
    workflows: BTreeMap<String, Workflow>,
    sub_workflows: BTreeMap<String, Workflow>,
    webhooks: Vec<RegisteredWebhook>,
    schedules: Vec<RegisteredSchedule>,
    storage: Mutex<Storage>,
    cipher: Option<CredentialCipher>,
    listen_addr: SocketAddr,
    cron_fired_minutes: Mutex<BTreeSet<(String, String)>>,
    waiting_executions: Mutex<BTreeMap<String, PendingWaitRecord>>,
    http_security_policy: HttpSecurityPolicy,
    max_upload_bytes: usize,
    rate_limiters: Mutex<BTreeMap<String, TokenBucket>>,
    metrics: MetricsRegistry,
    ready: AtomicBool,
}

/// Handle to a running background [`WebhookServer`] (ideal for tests and embedded use).
pub struct WebhookServerHandle {
    addr: SocketAddr,
    shutdown_flag: Arc<AtomicBool>,
    state: Arc<ServerState>,
    join_handle: Option<thread::JoinHandle<()>>,
    cron_handle: Option<thread::JoinHandle<()>>,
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

    pub fn registered_schedules(&self) -> &[RegisteredSchedule] {
        &self.state.schedules
    }

    pub fn workflow_count(&self) -> usize {
        self.state.workflows.len()
    }

    /// Renders the live Prometheus metrics text exposition snapshot.
    pub fn render_prometheus(&self) -> String {
        self.state.metrics.render_prometheus()
    }

    /// Saves an encrypted credential directly into this running server's SQLite store.
    pub fn save_credential(
        &self,
        id: &str,
        name: &str,
        cred_type: &str,
        data: &Value,
    ) -> Result<(), EngineError> {
        let cipher =
            self.state.cipher.as_ref().ok_or_else(|| {
                EngineError::Crypto("server has no encryption_key configured".into())
            })?;
        let guard = self
            .state
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        guard.save_credential(cipher, id, name, cred_type, data)
    }

    /// Evaluates all registered `scheduleTrigger` workflows against an injected deterministic
    /// UTC timestamp `now`. When `dry_run` is `true`, reports matching workflows without
    /// executing or persisting them.
    pub fn run_cron_tick_at(
        &self,
        now: DateTime<Utc>,
        dry_run: bool,
    ) -> Result<CronTickReport, EngineError> {
        evaluate_cron_tick(&self.state, now, dry_run, false)
    }

    /// Lists persisted Dead-Letter Queue records from this server's SQLite store.
    pub fn list_dead_letters(
        &self,
        status: Option<&str>,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeadLetterRecord>, EngineError> {
        let guard = self
            .state
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        guard.list_dead_letters(status, workflow_id, limit)
    }

    /// Replays a persisted Dead-Letter Queue record by ID using this server's workflows and credentials.
    pub fn replay_dead_letter(
        &self,
        dlq_id: &str,
        from_failed_node: bool,
    ) -> Result<DlqReplayOutcome, EngineError> {
        replay_server_dlq(&self.state, dlq_id, from_failed_node, BTreeMap::new())
    }

    /// Gracefully stops the server listener and cron loops and joins background threads.
    pub fn shutdown(mut self) {
        self.state.ready.store(false, Ordering::SeqCst);
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.cron_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WebhookServerHandle {
    fn drop(&mut self) {
        self.state.ready.store(false, Ordering::SeqCst);
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.cron_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Live HTTP webhook, cron scheduler & REST API server for `n8n-rs`.
pub struct WebhookServer;

impl WebhookServer {
    /// Starts the webhook server (and optional cron runner) on background threads.
    pub fn start(config: ServerConfig) -> Result<WebhookServerHandle, EngineError> {
        let enable_cron = config.enable_cron_runner;
        let poll_ms = config.cron_poll_interval_ms;
        let dry_run = config.cron_dry_run;
        let (listener, state) = prepare_server(config)?;
        let addr = state.listen_addr;
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let flag_bg = Arc::clone(&shutdown_flag);
        let state_bg = Arc::clone(&state);

        let join_handle = thread::spawn(move || {
            serve_loop(listener, state_bg, flag_bg);
        });

        let cron_handle = if enable_cron && !state.schedules.is_empty() {
            let flag_cron = Arc::clone(&shutdown_flag);
            let state_cron = Arc::clone(&state);
            Some(thread::spawn(move || {
                cron_runner_loop(state_cron, flag_cron, poll_ms, dry_run);
            }))
        } else {
            None
        };

        Ok(WebhookServerHandle {
            addr,
            shutdown_flag,
            state,
            join_handle: Some(join_handle),
            cron_handle,
        })
    }

    /// Runs the webhook server in the foreground, printing listening info to stdout.
    pub fn run_blocking(config: ServerConfig) -> Result<(), EngineError> {
        let enable_cron = config.enable_cron_runner;
        let poll_ms = config.cron_poll_interval_ms;
        let dry_run = config.cron_dry_run;
        let (listener, state) = prepare_server(config)?;
        println!("Listening on http://{}", state.listen_addr);
        println!(
            "Loaded {} workflow(s), {} webhook route(s), {} schedule(s)",
            state.workflows.len(),
            state.webhooks.len(),
            state.schedules.len()
        );
        for wh in &state.webhooks {
            println!(
                "  - {} /webhook/{} [auth={}] -> {} ({})",
                wh.method,
                wh.path.trim_start_matches('/'),
                wh.authentication,
                wh.workflow_name,
                wh.node_name
            );
        }
        for sc in &state.schedules {
            println!(
                "  - CRON '{}' -> {} ({})",
                sc.cron_expression, sc.workflow_name, sc.node_name
            );
        }
        let _ = std::io::stdout().flush();

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let _cron_handle = if enable_cron && !state.schedules.is_empty() {
            let flag_cron = Arc::clone(&shutdown_flag);
            let state_cron = Arc::clone(&state);
            Some(thread::spawn(move || {
                cron_runner_loop(state_cron, flag_cron, poll_ms, dry_run);
            }))
        } else {
            None
        };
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
    let mut schedules = Vec::new();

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
                let authentication = node
                    .parameters
                    .get("authentication")
                    .and_then(Value::as_str)
                    .unwrap_or("none")
                    .to_string();
                let rate_limit = extract_webhook_rate_limit(&node.parameters)
                    .or(config.default_webhook_rate_limit);
                webhooks.push(RegisteredWebhook {
                    method,
                    path: clean_path,
                    workflow_id: wf_id.clone(),
                    workflow_name: wf.name.clone(),
                    node_name: node.name.clone(),
                    authentication,
                    rate_limit,
                });
            } else if node.node_type == "n8n-nodes-base.scheduleTrigger" && !node.disabled {
                if let Some(cron_expr) = extract_schedule_cron(&node.parameters) {
                    schedules.push(RegisteredSchedule {
                        workflow_id: wf_id.clone(),
                        workflow_name: wf.name.clone(),
                        node_name: node.name.clone(),
                        cron_expression: cron_expr,
                        active: wf.active,
                    });
                }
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

    let wf_count = workflows_map.len();
    let wh_count = webhooks.len();
    let sc_count = schedules.len();
    let max_upload_bytes = config.max_upload_bytes.max(1);

    let mut rate_limiters_map = BTreeMap::new();
    for wh in &webhooks {
        if let Some(rl) = wh.rate_limit {
            rate_limiters_map.insert(
                webhook_rate_limit_key(&wh.method, &wh.path),
                TokenBucket::new(rl),
            );
        }
    }

    let state = Arc::new(ServerState {
        workflows: workflows_map,
        sub_workflows,
        webhooks,
        schedules,
        storage: Mutex::new(storage),
        cipher,
        listen_addr,
        cron_fired_minutes: Mutex::new(BTreeSet::new()),
        waiting_executions: Mutex::new(BTreeMap::new()),
        http_security_policy: config.http_security_policy,
        max_upload_bytes,
        rate_limiters: Mutex::new(rate_limiters_map),
        metrics: MetricsRegistry::new(wf_count, wh_count, sc_count),
        ready: AtomicBool::new(true),
    });

    Ok((listener, state))
}

fn cron_runner_loop(
    state: Arc<ServerState>,
    shutdown_flag: Arc<AtomicBool>,
    poll_interval_ms: u64,
    dry_run: bool,
) {
    let step = Duration::from_millis(poll_interval_ms.clamp(50, 60_000));
    let mut elapsed = Duration::ZERO;
    while !shutdown_flag.load(Ordering::SeqCst) {
        if elapsed >= step {
            elapsed = Duration::ZERO;
            let now = Utc::now();
            let _ = evaluate_cron_tick(&state, now, dry_run, true);
        }
        let nap = Duration::from_millis(25);
        thread::sleep(nap);
        elapsed += nap;
    }
}

fn evaluate_cron_tick(
    state: &ServerState,
    now: DateTime<Utc>,
    dry_run: bool,
    dedup_per_minute: bool,
) -> Result<CronTickReport, EngineError> {
    let tick_ts = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let minute_key = format!("{}-{:02}:{:02}", now.date_naive(), now.hour(), now.minute());

    let mut triggered_workflows = Vec::new();
    let mut execution_ids = Vec::new();
    let mut evaluated_count = 0usize;

    for sched in &state.schedules {
        if !sched.active {
            continue;
        }
        evaluated_count += 1;
        let matched = cron_matches(&sched.cron_expression, now)?;
        if !matched {
            continue;
        }
        if dedup_per_minute {
            if let Ok(mut guard) = state.cron_fired_minutes.lock() {
                let dedup_key = (sched.workflow_id.clone(), minute_key.clone());
                if !guard.insert(dedup_key) {
                    continue;
                }
            }
        }
        triggered_workflows.push(sched.workflow_id.clone());
        if dry_run {
            continue;
        }

        let Some(wf) = state.workflows.get(&sched.workflow_id) else {
            continue;
        };
        let credentials = load_server_credentials(state);
        let opts = ExecutionOptions {
            sub_workflows: state.sub_workflows.clone(),
            error_workflows: state.sub_workflows.clone(),
            credentials,
            execution_mode: "schedule".to_string(),
            now_override: Some(now),
            ..ExecutionOptions::default()
        };
        let trigger_item = json!({
            "timestamp": tick_ts,
            "cronExpression": sched.cron_expression,
            "trigger": "schedule",
        });

        let started_at = tick_ts.clone();
        let t0 = Instant::now();
        state.metrics.inc_active_queue();
        let exec_res = execute_workflow_capturing_failure(wf, vec![trigger_item], &opts);
        state.metrics.dec_active_queue();
        let duration_us = t0.elapsed().as_micros() as u64;
        let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        let exec_id = match state.storage.lock() {
            Ok(guard) => match &exec_res {
                Ok(res) => {
                    state
                        .metrics
                        .record_workflow_execution("success", &res.trace);
                    guard
                        .record_execution(
                            &sched.workflow_id,
                            &sched.workflow_name,
                            "schedule",
                            &started_at,
                            &finished_at,
                            duration_us,
                            Ok(res),
                        )
                        .unwrap_or_else(|_| "unpersisted".to_string())
                }
                Err(snap) => {
                    state
                        .metrics
                        .record_workflow_execution("error", &snap.trace);
                    let es = snap.error.to_string();
                    let eid = guard
                        .record_execution(
                            &sched.workflow_id,
                            &sched.workflow_name,
                            "schedule",
                            &started_at,
                            &finished_at,
                            duration_us,
                            Err(&es),
                        )
                        .unwrap_or_else(|_| "unpersisted".to_string());
                    let _ = guard.record_dead_letter(
                        &eid,
                        &sched.workflow_id,
                        &sched.workflow_name,
                        "schedule",
                        snap.failed_node.as_deref(),
                        &es,
                        std::slice::from_ref(&json!({
                            "timestamp": tick_ts,
                            "cronExpression": sched.cron_expression,
                            "trigger": "schedule",
                        })),
                        &snap.partial_outputs,
                        &opts.credentials,
                    );
                    eid
                }
            },
            Err(_) => "unpersisted".to_string(),
        };
        execution_ids.push(exec_id);
    }

    Ok(CronTickReport {
        tick_timestamp: tick_ts,
        evaluated_count,
        triggered_workflows,
        execution_ids,
        dry_run,
    })
}

fn load_server_credentials(state: &ServerState) -> BTreeMap<String, CredentialRecord> {
    if let Some(ref cipher) = state.cipher {
        match state.storage.lock() {
            Ok(guard) => guard.load_all_credentials(cipher).unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        }
    } else {
        BTreeMap::new()
    }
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

enum ReadRequestError {
    BadRequest(String),
    PayloadTooLarge {
        max_bytes: usize,
        method: String,
        path: String,
    },
}

fn parse_method_and_path_from_head(head: &str) -> (String, String) {
    let req_line = head.split("\r\n").next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("POST").to_ascii_uppercase();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(raw_target)
        .to_string();
    (method, path)
}

fn read_http_request(
    stream: &mut TcpStream,
    max_upload_bytes: usize,
) -> Result<ParsedHttpRequest, ReadRequestError> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length = 0usize;
    let total_wire_cap = max_upload_bytes.saturating_add(MAX_HEADER_BYTES);

    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| ReadRequestError::BadRequest(format!("read error: {e}")))?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > total_wire_cap {
            let head_preview =
                String::from_utf8_lossy(raw.get(..raw.len().min(512)).unwrap_or(&[]));
            let (method, path) = parse_method_and_path_from_head(&head_preview);
            return Err(ReadRequestError::PayloadTooLarge {
                max_bytes: max_upload_bytes,
                method,
                path,
            });
        }
        raw.extend_from_slice(buf.get(..n).unwrap_or(&[]));
        if header_end.is_none() {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos);
                let head = String::from_utf8_lossy(raw.get(..pos).unwrap_or(&[]));
                let (method, path) = parse_method_and_path_from_head(&head);
                for line in head.split("\r\n").skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse::<usize>().unwrap_or(0);
                            if content_length > max_upload_bytes {
                                return Err(ReadRequestError::PayloadTooLarge {
                                    max_bytes: max_upload_bytes,
                                    method,
                                    path,
                                });
                            }
                        }
                    }
                }
            } else if raw.len() > MAX_HEADER_BYTES {
                return Err(ReadRequestError::BadRequest(
                    "HTTP request headers exceed maximum allowed size".into(),
                ));
            }
        }
        if let Some(hend) = header_end {
            let received_body_len = raw.len().saturating_sub(hend.saturating_add(4));
            if received_body_len > max_upload_bytes {
                let head = String::from_utf8_lossy(raw.get(..hend).unwrap_or(&[]));
                let (method, path) = parse_method_and_path_from_head(&head);
                return Err(ReadRequestError::PayloadTooLarge {
                    max_bytes: max_upload_bytes,
                    method,
                    path,
                });
            }
            if raw.len() >= hend.saturating_add(4).saturating_add(content_length) {
                break;
            }
        }
    }

    let hend =
        header_end.ok_or_else(|| ReadRequestError::BadRequest("malformed HTTP request".into()))?;
    let head_str = String::from_utf8_lossy(raw.get(..hend).unwrap_or(&[]));
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| ReadRequestError::BadRequest("empty request line".into()))?;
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
    write_http_response_bytes(stream, status, content_type, extra_headers, body.as_bytes());
}

fn write_http_response_bytes(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &BTreeMap<String, String>,
    body_bytes: &[u8],
) {
    let reason = status_reason(status);
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body_bytes.len()
    );
    for (k, v) in extra_headers {
        let sk = k.replace(['\r', '\n'], "");
        let sv = v.replace(['\r', '\n'], "");
        if !sk.eq_ignore_ascii_case("content-type")
            && !sk.eq_ignore_ascii_case("content-length")
            && !sk.eq_ignore_ascii_case("connection")
        {
            head.push_str(&format!("{sk}: {sv}\r\n"));
        }
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !body_bytes.is_empty() {
        let _ = stream.write_all(body_bytes);
    }
    let _ = stream.flush();
    // Send TCP FIN before closing; on early 4xx/5xx rejections (e.g. 413 Payload Too Large),
    // drain a bounded amount of already-buffered unread request bytes so the OS does not
    // emit a TCP RST that discards the HTTP error response on the client.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    if status >= 400 {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
        let mut drain_buf = [0u8; 4096];
        let mut drained = 0usize;
        while drained < 65_536 {
            match stream.read(&mut drain_buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained = drained.saturating_add(n),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_tracked_response(
    stream: &mut TcpStream,
    state: &ServerState,
    method: &str,
    path: &str,
    status: u16,
    content_type: &str,
    extra_headers: &BTreeMap<String, String>,
    body: &str,
) {
    state.metrics.record_http_request(method, path, status);
    write_http_response(stream, status, content_type, extra_headers, body);
}

#[allow(clippy::too_many_arguments)]
fn write_tracked_response_bytes(
    stream: &mut TcpStream,
    state: &ServerState,
    method: &str,
    path: &str,
    status: u16,
    content_type: &str,
    extra_headers: &BTreeMap<String, String>,
    body_bytes: &[u8],
) {
    state.metrics.record_http_request(method, path, status);
    write_http_response_bytes(stream, status, content_type, extra_headers, body_bytes);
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
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

fn handle_connection(mut stream: TcpStream, state: &ServerState) {
    let req = match read_http_request(&mut stream, state.max_upload_bytes) {
        Ok(r) => r,
        Err(ReadRequestError::PayloadTooLarge {
            max_bytes,
            method,
            path,
        }) => {
            let body = json!({
                "error": "Payload Too Large",
                "maxBytes": max_bytes,
            })
            .to_string();
            write_tracked_response(
                &mut stream,
                state,
                &method,
                &path,
                413,
                "application/json",
                &BTreeMap::new(),
                &body,
            );
            return;
        }
        Err(ReadRequestError::BadRequest(msg)) => {
            let body = json!({"error": msg}).to_string();
            write_tracked_response(
                &mut stream,
                state,
                "OTHER",
                "/other",
                400,
                "application/json",
                &BTreeMap::new(),
                &body,
            );
            return;
        }
    };

    // 1. Health endpoint (`GET /healthz`)
    if req.method == "GET" && req.path == "/healthz" {
        let body = json!({
            "status": "ok",
            "workflows": state.workflows.len(),
            "webhooks": state.webhooks.len(),
            "schedules": state.schedules.len(),
            "routes": state.webhooks,
        })
        .to_string();
        write_tracked_response(
            &mut stream,
            state,
            &req.method,
            &req.path,
            200,
            "application/json",
            &BTreeMap::new(),
            &body,
        );
        return;
    }

    // 1a. Readiness probe (`GET /readyz`)
    if req.method == "GET" && req.path == "/readyz" {
        let storage_ok = state
            .storage
            .lock()
            .ok()
            .and_then(|guard| guard.list_executions(None, 1).ok())
            .is_some();
        let is_ready = state.ready.load(Ordering::SeqCst) && storage_ok;
        let status = if is_ready { 200 } else { 503 };
        let body = json!({
            "status": if is_ready { "ready" } else { "not_ready" },
            "storage": if storage_ok { "ok" } else { "unavailable" },
            "workflows": state.workflows.len(),
            "webhooks": state.webhooks.len(),
            "schedules": state.schedules.len(),
            "activeQueueDepth": state.metrics.active_queue_depth(),
            "waitingExecutions": state.metrics.waiting_executions(),
        })
        .to_string();
        write_tracked_response(
            &mut stream,
            state,
            &req.method,
            &req.path,
            status,
            "application/json",
            &BTreeMap::new(),
            &body,
        );
        return;
    }

    // 1b. Prometheus metrics exposition endpoint (`GET /metrics`)
    if req.method == "GET" && req.path == "/metrics" {
        state
            .metrics
            .record_http_request(&req.method, &req.path, 200);
        let body = state.metrics.render_prometheus();
        write_http_response(
            &mut stream,
            200,
            "text/plain; version=0.0.4; charset=utf-8",
            &BTreeMap::new(),
            &body,
        );
        return;
    }

    // 1c. REST API: GET /api/v1/schedules
    if req.method == "GET" && req.path == "/api/v1/schedules" {
        let body = json!({"data": state.schedules}).to_string();
        write_tracked_response(
            &mut stream,
            state,
            &req.method,
            &req.path,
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
        write_tracked_response(
            &mut stream,
            state,
            &req.method,
            &req.path,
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
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    200,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
            } else {
                let body = json!({"error": format!("workflow '{wf_id}' not found")}).to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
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
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    200,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
            }
            Err(e) => {
                let body = json!({"error": e.to_string()}).to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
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
                    write_tracked_response(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
                        200,
                        "application/json",
                        &BTreeMap::new(),
                        &body,
                    );
                }
                Ok(None) => {
                    let body =
                        json!({"error": format!("execution '{exec_id}' not found")}).to_string();
                    write_tracked_response(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
                        404,
                        "application/json",
                        &BTreeMap::new(),
                        &body,
                    );
                }
                Err(e) => {
                    let body = json!({"error": e.to_string()}).to_string();
                    write_tracked_response(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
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

    // 5a. REST API: Dead-Letter Queue (`GET /api/v1/dlq`, `GET /api/v1/dlq/:id`, `POST /api/v1/dlq/:id/replay`)
    if req.method == "GET" && req.path == "/api/v1/dlq" {
        let limit = req
            .query
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50);
        let status_filter = req.query.get("status").map(String::as_str);
        let wf_filter = req.query.get("workflowId").map(String::as_str);
        let rows_res = match state.storage.lock() {
            Ok(guard) => guard.list_dead_letters(status_filter, wf_filter, limit),
            Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
        };
        match rows_res {
            Ok(rows) => {
                let body = json!({"data": rows}).to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    200,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
            }
            Err(e) => {
                let body = json!({"error": e.to_string()}).to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    500,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
            }
        }
        return;
    }

    if req.method == "POST" {
        if let Some(rest) = req.path.strip_prefix("/api/v1/dlq/") {
            if let Some(dlq_id) = rest.strip_suffix("/replay") {
                let dlq_id = dlq_id.trim_matches('/');
                let body_text = String::from_utf8_lossy(&req.body_bytes);
                let parsed_req: Value = if body_text.trim().is_empty() {
                    json!({})
                } else {
                    serde_json::from_str(&body_text).unwrap_or_else(|_| json!({}))
                };
                let from_failed_node = parsed_req
                    .get("fromFailedNode")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let mut vars_override = BTreeMap::new();
                if let Some(vmap) = parsed_req.get("vars").and_then(Value::as_object) {
                    for (k, v) in vmap {
                        vars_override.insert(k.clone(), v.clone());
                    }
                }

                match replay_server_dlq(state, dlq_id, from_failed_node, vars_override) {
                    Ok(outcome) => {
                        let status = if outcome.status == "replayed" {
                            200
                        } else {
                            500
                        };
                        let body = serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".into());
                        let mut hdrs = BTreeMap::new();
                        hdrs.insert("X-Execution-Id".to_string(), outcome.execution_id.clone());
                        write_tracked_response(
                            &mut stream,
                            state,
                            &req.method,
                            &req.path,
                            status,
                            "application/json",
                            &hdrs,
                            &body,
                        );
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let status = if msg.contains("not found") { 404 } else { 500 };
                        let body = json!({"error": msg}).to_string();
                        write_tracked_response(
                            &mut stream,
                            state,
                            &req.method,
                            &req.path,
                            status,
                            "application/json",
                            &BTreeMap::new(),
                            &body,
                        );
                    }
                }
                return;
            }
        }
    }

    if req.method == "GET" {
        if let Some(dlq_id) = req.path.strip_prefix("/api/v1/dlq/") {
            let dlq_id = dlq_id.trim_matches('/');
            let row_res = match state.storage.lock() {
                Ok(guard) => guard.get_dead_letter(dlq_id),
                Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
            };
            match row_res {
                Ok(Some(rec)) => {
                    let body = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into());
                    write_tracked_response(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
                        200,
                        "application/json",
                        &BTreeMap::new(),
                        &body,
                    );
                }
                Ok(None) => {
                    let body = json!({"error": format!("dead-letter entry '{dlq_id}' not found")})
                        .to_string();
                    write_tracked_response(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
                        404,
                        "application/json",
                        &BTreeMap::new(),
                        &body,
                    );
                }
                Err(e) => {
                    let body = json!({"error": e.to_string()}).to_string();
                    write_tracked_response(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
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

    // 5b. Wait Resume-Webhook endpoint: `/webhook-waiting/:token` (or `/webhook-waiting/:token/...`)
    if let Some(rest) = req.path.strip_prefix("/webhook-waiting/") {
        let token = rest.split('/').next().unwrap_or("").trim();
        let (pending_opt, remaining_waiting) = match state.waiting_executions.lock() {
            Ok(mut map) => {
                let p = map.remove(token);
                (p, map.len())
            }
            Err(_) => (None, 0),
        };
        state.metrics.set_waiting_executions(remaining_waiting);
        let Some(pending) = pending_opt else {
            let body = json!({"error": "waiting execution token not found or already resumed"})
                .to_string();
            write_tracked_response(
                &mut stream,
                state,
                &req.method,
                &req.path,
                404,
                "application/json",
                &BTreeMap::new(),
                &body,
            );
            return;
        };
        let Some(wf) = state.workflows.get(&pending.workflow_id) else {
            let body = json!({"error": "registered workflow missing"}).to_string();
            write_tracked_response(
                &mut stream,
                state,
                &req.method,
                &req.path,
                500,
                "application/json",
                &BTreeMap::new(),
                &body,
            );
            return;
        };
        let body_text = String::from_utf8_lossy(&req.body_bytes).to_string();
        let parsed_body = if body_text.trim().is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_str::<Value>(&body_text)
                .unwrap_or_else(|_| Value::String(body_text.clone()))
        };
        let credentials = load_server_credentials(state);
        let opts = ExecutionOptions {
            sub_workflows: state.sub_workflows.clone(),
            error_workflows: state.sub_workflows.clone(),
            credentials: credentials.clone(),
            execution_id: Some(pending.execution_id.clone()),
            execution_mode: "webhook-resume".to_string(),
            http_security_policy: state.http_security_policy.clone(),
            resume_webhook_token: Some(token.to_string()),
            resume_webhook_payload: Some(parsed_body),
            ..ExecutionOptions::default()
        };
        let started_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let t0 = Instant::now();
        state.metrics.inc_active_queue();
        let exec_res = execute_workflow_from_node_capturing_failure(
            wf,
            &pending.node_name,
            pending.prior_outputs,
            pending.paused_items,
            &opts,
        );
        state.metrics.dec_active_queue();
        let duration_us = t0.elapsed().as_micros() as u64;
        let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        match exec_res {
            Ok(res) => {
                state
                    .metrics
                    .record_workflow_execution("success", &res.trace);
                let exec_id = match state.storage.lock() {
                    Ok(guard) => guard
                        .record_execution(
                            &pending.workflow_id,
                            &pending.workflow_name,
                            "webhook-resume",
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
                    if let Some(ref raw_bytes) = resp_spec.body_bytes {
                        write_tracked_response_bytes(
                            &mut stream,
                            state,
                            &req.method,
                            &req.path,
                            resp_spec.status_code,
                            &resp_spec.content_type,
                            &hdrs,
                            raw_bytes,
                        );
                    } else {
                        write_tracked_response(
                            &mut stream,
                            state,
                            &req.method,
                            &req.path,
                            resp_spec.status_code,
                            &resp_spec.content_type,
                            &hdrs,
                            &resp_spec.body,
                        );
                    }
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
                        .unwrap_or_else(|| json!({"status": "resumed", "executionId": exec_id}));
                    let mut hdrs = BTreeMap::new();
                    hdrs.insert("X-Execution-Id".to_string(), exec_id);
                    let body = serde_json::to_string(&last_val).unwrap_or_else(|_| "{}".into());
                    write_tracked_response(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
                        200,
                        "application/json",
                        &hdrs,
                        &body,
                    );
                }
            }
            Err(snap) => {
                state
                    .metrics
                    .record_workflow_execution("error", &snap.trace);
                let safe_err = redact_credential_secrets(&snap.error.to_string(), &credentials);
                let exec_id = match state.storage.lock() {
                    Ok(guard) => guard
                        .record_execution(
                            &pending.workflow_id,
                            &pending.workflow_name,
                            "webhook-resume",
                            &started_at,
                            &finished_at,
                            duration_us,
                            Err(&safe_err),
                        )
                        .unwrap_or_else(|_| "unpersisted".to_string()),
                    Err(_) => "unpersisted".to_string(),
                };
                let mut hdrs = BTreeMap::new();
                hdrs.insert("X-Execution-Id".to_string(), exec_id.clone());
                let body = json!({"error": safe_err, "executionId": exec_id}).to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    500,
                    "application/json",
                    &hdrs,
                    &body,
                );
            }
        }
        return;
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
        write_tracked_response(
            &mut stream,
            state,
            &req.method,
            &req.path,
            404,
            "application/json",
            &BTreeMap::new(),
            &body,
        );
        return;
    };

    let Some(wf) = state.workflows.get(&wh.workflow_id) else {
        let body = json!({"error": "registered workflow missing"}).to_string();
        write_tracked_response(
            &mut stream,
            state,
            &req.method,
            &req.path,
            500,
            "application/json",
            &BTreeMap::new(),
            &body,
        );
        return;
    };

    // Enforce per-webhook token-bucket rate limit (`429 Too Many Requests` + `Retry-After`)
    let mut rate_limit_headers: BTreeMap<String, String> = BTreeMap::new();
    if wh.rate_limit.is_some() {
        let rl_key = webhook_rate_limit_key(&wh.method, &wh.path);
        let rl_outcome = if let Ok(mut buckets) = state.rate_limiters.lock() {
            buckets.get_mut(&rl_key).map(TokenBucket::try_consume)
        } else {
            None
        };
        match rl_outcome {
            Some(Ok((remaining, cap))) => {
                rate_limit_headers.insert("X-RateLimit-Limit".to_string(), cap.to_string());
                rate_limit_headers
                    .insert("X-RateLimit-Remaining".to_string(), remaining.to_string());
            }
            Some(Err(retry_after)) => {
                let cap = wh.rate_limit.map(|r| r.capacity).unwrap_or(1);
                let mut hdrs = BTreeMap::new();
                hdrs.insert("Retry-After".to_string(), retry_after.to_string());
                hdrs.insert("X-RateLimit-Limit".to_string(), cap.to_string());
                hdrs.insert("X-RateLimit-Remaining".to_string(), "0".to_string());
                let body = json!({
                    "error": "Too Many Requests",
                    "retryAfter": retry_after,
                    "webhookPath": wh.path,
                })
                .to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    429,
                    "application/json",
                    &hdrs,
                    &body,
                );
                return;
            }
            None => {}
        }
    }

    // Load decrypted credentials from SQLite if cipher is configured
    let credentials = load_server_credentials(state);

    // Enforce webhook authentication (none | basicAuth | headerAuth | hmacAuth / Stripe-style HMAC-SHA256)
    if let Some(wh_node) = wf.nodes.iter().find(|n| n.name == wh.node_name) {
        if let Err((reason, www_auth)) = verify_webhook_auth(wh_node, &req, &credentials) {
            let mut hdrs = BTreeMap::new();
            if let Some(challenge) = www_auth {
                hdrs.insert("WWW-Authenticate".to_string(), challenge);
            }
            let body = json!({
                "error": "Unauthorized",
                "reason": reason,
            })
            .to_string();
            write_tracked_response(
                &mut stream,
                state,
                &req.method,
                &req.path,
                401,
                "application/json",
                &hdrs,
                &body,
            );
            return;
        }
    }

    // Build n8n webhook payload item (supporting JSON, plain text, and `multipart/form-data` binary uploads)
    let mut headers_obj = Map::new();
    for (k, v) in &req.headers {
        headers_obj.insert(k.clone(), Value::String(v.clone()));
    }
    let mut query_obj = Map::new();
    for (k, v) in &req.query {
        query_obj.insert(k.clone(), Value::String(v.clone()));
    }

    let content_type_hdr = req
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");

    let mut binary_obj: Option<Map<String, Value>> = None;
    let (parsed_body, raw_body_str) = if let Some(boundary) =
        extract_multipart_boundary(content_type_hdr)
    {
        match parse_multipart_form_data(&req.body_bytes, &boundary, DEFAULT_MAX_MULTIPART_PARTS) {
            Ok(parsed) => {
                let mut fields_map = Map::new();
                for (k, v) in parsed.fields {
                    fields_map.insert(k, v);
                }
                let mut bin_map = Map::new();
                for file in parsed.files {
                    let base_key = if file.field_name.is_empty() {
                        "data".to_string()
                    } else {
                        file.field_name.clone()
                    };
                    let mut key = base_key.clone();
                    let mut dup_idx = 1usize;
                    while bin_map.contains_key(&key) {
                        key = format!("{base_key}_{dup_idx}");
                        dup_idx += 1;
                    }
                    bin_map.insert(
                        key,
                        make_binary_entry(&file.bytes, &file.mime_type, &file.file_name),
                    );
                }
                if !bin_map.is_empty() {
                    binary_obj = Some(bin_map);
                }
                (Value::Object(fields_map), String::new())
            }
            Err(e) => {
                let body = json!({"error": e.to_string()}).to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    400,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
                return;
            }
        }
    } else {
        let body_text = String::from_utf8_lossy(&req.body_bytes).to_string();
        let parsed = if body_text.trim().is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_str::<Value>(&body_text)
                .unwrap_or_else(|_| Value::String(body_text.clone()))
        };
        (parsed, body_text)
    };

    let mut wh_map = Map::new();
    wh_map.insert("headers".to_string(), Value::Object(headers_obj));
    wh_map.insert("params".to_string(), Value::Object(Map::new()));
    wh_map.insert("query".to_string(), Value::Object(query_obj));
    wh_map.insert("body".to_string(), parsed_body);
    wh_map.insert("rawBody".to_string(), Value::String(raw_body_str));
    wh_map.insert(
        "webhookUrl".to_string(),
        Value::String(format!("http://{}{}", state.listen_addr, req.path)),
    );
    wh_map.insert(
        "executionMode".to_string(),
        Value::String("production".to_string()),
    );
    if let Some(bin) = binary_obj {
        wh_map.insert("binary".to_string(), Value::Object(bin));
    }
    let webhook_item = Value::Object(wh_map);

    let opts = ExecutionOptions {
        sub_workflows: state.sub_workflows.clone(),
        error_workflows: state.sub_workflows.clone(),
        credentials: credentials.clone(),
        execution_mode: "webhook".to_string(),
        http_security_policy: state.http_security_policy.clone(),
        ..ExecutionOptions::default()
    };

    let started_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let t0 = Instant::now();
    state.metrics.inc_active_queue();
    let exec_res = execute_workflow_capturing_failure(wf, vec![webhook_item.clone()], &opts);
    state.metrics.dec_active_queue();
    let duration_us = t0.elapsed().as_micros() as u64;
    let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    match exec_res {
        Ok(res) => {
            let status_label = if res.pending_resume.is_some() {
                "waiting"
            } else {
                "success"
            };
            state
                .metrics
                .record_workflow_execution(status_label, &res.trace);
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

            if let Some(wait_tok) = res.pending_resume {
                let waiting_len = if let Ok(mut map) = state.waiting_executions.lock() {
                    map.insert(
                        wait_tok.token.clone(),
                        PendingWaitRecord {
                            workflow_id: wh.workflow_id.clone(),
                            workflow_name: wh.workflow_name.clone(),
                            node_name: wait_tok.node_name.clone(),
                            execution_id: wait_tok.execution_id.clone(),
                            prior_outputs: res.node_outputs.clone(),
                            paused_items: wait_tok.paused_items.clone(),
                        },
                    );
                    map.len()
                } else {
                    0
                };
                state.metrics.set_waiting_executions(waiting_len);
                let mut hdrs = rate_limit_headers.clone();
                hdrs.insert("X-Execution-Id".to_string(), exec_id.clone());
                let body = json!({
                    "status": "waiting",
                    "executionId": exec_id,
                    "resumeToken": wait_tok.token,
                    "resumeUrl": wait_tok.resume_url,
                })
                .to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    202,
                    "application/json",
                    &hdrs,
                    &body,
                );
            } else if let Some(resp_spec) = res.webhook_response {
                let mut hdrs = rate_limit_headers.clone();
                for (k, v) in resp_spec.headers {
                    hdrs.insert(k, v);
                }
                hdrs.insert("X-Execution-Id".to_string(), exec_id);
                if let Some(ref raw_bytes) = resp_spec.body_bytes {
                    write_tracked_response_bytes(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
                        resp_spec.status_code,
                        &resp_spec.content_type,
                        &hdrs,
                        raw_bytes,
                    );
                } else {
                    write_tracked_response(
                        &mut stream,
                        state,
                        &req.method,
                        &req.path,
                        resp_spec.status_code,
                        &resp_spec.content_type,
                        &hdrs,
                        &resp_spec.body,
                    );
                }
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
                let mut hdrs = rate_limit_headers.clone();
                hdrs.insert("X-Execution-Id".to_string(), exec_id);
                let body = serde_json::to_string(&last_val).unwrap_or_else(|_| "{}".into());
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    200,
                    "application/json",
                    &hdrs,
                    &body,
                );
            }
        }
        Err(snap) => {
            state
                .metrics
                .record_workflow_execution("error", &snap.trace);
            let err_str = redact_credential_secrets(&snap.error.to_string(), &credentials);
            let (exec_id, dlq_id) = match state.storage.lock() {
                Ok(guard) => {
                    let eid = guard
                        .record_execution(
                            &wh.workflow_id,
                            &wh.workflow_name,
                            "webhook",
                            &started_at,
                            &finished_at,
                            duration_us,
                            Err(&err_str),
                        )
                        .unwrap_or_else(|_| "unpersisted".to_string());
                    let did = guard
                        .record_dead_letter(
                            &eid,
                            &wh.workflow_id,
                            &wh.workflow_name,
                            "webhook",
                            snap.failed_node.as_deref(),
                            &err_str,
                            std::slice::from_ref(&webhook_item),
                            &snap.partial_outputs,
                            &credentials,
                        )
                        .ok();
                    (eid, did)
                }
                Err(_) => ("unpersisted".to_string(), None),
            };
            let mut hdrs = rate_limit_headers.clone();
            hdrs.insert("X-Execution-Id".to_string(), exec_id.clone());
            if let Some(ref did) = dlq_id {
                hdrs.insert("X-DLQ-Id".to_string(), did.clone());
            }
            let body = json!({
                "error": err_str,
                "executionId": exec_id,
                "dlqId": dlq_id,
            })
            .to_string();
            write_tracked_response(
                &mut stream,
                state,
                &req.method,
                &req.path,
                500,
                "application/json",
                &hdrs,
                &body,
            );
        }
    }
}

/// Computes lowercase hex HMAC-SHA256 for webhook signature verification & tests.
pub fn compute_hmac_sha256_hex(secret: &[u8], payload: &[u8]) -> Result<String, EngineError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(payload);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn webhook_rate_limit_key(method: &str, path: &str) -> String {
    format!("{}:{}", method.to_ascii_uppercase(), path.trim_matches('/'))
}

fn extract_webhook_rate_limit(params: &Value) -> Option<WebhookRateLimitConfig> {
    let rl = params
        .get("rateLimit")
        .or_else(|| params.get("options").and_then(|o| o.get("rateLimit")))?;
    let obj = rl.as_object()?;
    if obj.get("enabled").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    let capacity = obj
        .get("capacity")
        .or_else(|| obj.get("burst"))
        .or_else(|| obj.get("maxRequests"))
        .and_then(Value::as_u64)
        .map(|n| (n as u32).max(1))?;
    let refill_per_sec = if let Some(rate) = obj
        .get("refillPerSec")
        .or_else(|| obj.get("refill_per_sec"))
        .or_else(|| obj.get("requestsPerSecond"))
        .and_then(Value::as_f64)
    {
        rate
    } else if let Some(win) = obj
        .get("windowSeconds")
        .or_else(|| obj.get("windowSec"))
        .and_then(Value::as_f64)
        .filter(|&w| w > 0.0)
    {
        f64::from(capacity) / win
    } else {
        1.0
    };
    Some(WebhookRateLimitConfig::new(capacity, refill_per_sec))
}

fn replay_server_dlq(
    state: &ServerState,
    dlq_id: &str,
    from_failed_node: bool,
    vars_override: BTreeMap<String, Value>,
) -> Result<DlqReplayOutcome, EngineError> {
    let credentials = load_server_credentials(state);
    let opts = ExecutionOptions {
        sub_workflows: state.sub_workflows.clone(),
        error_workflows: state.sub_workflows.clone(),
        credentials,
        vars: vars_override,
        execution_mode: "dlq-replay".to_string(),
        http_security_policy: state.http_security_policy.clone(),
        ..ExecutionOptions::default()
    };
    let guard = state
        .storage
        .lock()
        .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
    let wf_override = guard
        .get_dead_letter(dlq_id)?
        .and_then(|rec| state.workflows.get(&rec.workflow_id));
    state.metrics.inc_active_queue();
    let res = guard.replay_dead_letter(dlq_id, wf_override, &opts, from_failed_node);
    state.metrics.dec_active_queue();
    if let Ok(ref outcome) = res {
        if let Some(ref exec_res) = outcome.result {
            state
                .metrics
                .record_workflow_execution("success", &exec_res.trace);
        } else {
            state.metrics.record_workflow_execution("error", &[]);
        }
    }
    res
}

fn find_node_credential<'a>(
    node: &WorkflowNode,
    credentials: &'a BTreeMap<String, CredentialRecord>,
    preferred_types: &[&str],
) -> Option<&'a CredentialRecord> {
    let cred_obj = node.credentials.as_ref()?.as_object()?;
    for pref in preferred_types {
        if let Some(ref_val) = cred_obj.get(*pref) {
            let lookup_id = ref_val.get("id").and_then(Value::as_str);
            let lookup_name = ref_val.get("name").and_then(Value::as_str);
            if let Some(c) = lookup_id
                .and_then(|id| credentials.get(id))
                .or_else(|| lookup_name.and_then(|n| credentials.get(n)))
            {
                return Some(c);
            }
        }
    }
    for (_k, ref_val) in cred_obj {
        let lookup_id = ref_val.get("id").and_then(Value::as_str);
        let lookup_name = ref_val.get("name").and_then(Value::as_str);
        if let Some(c) = lookup_id
            .and_then(|id| credentials.get(id))
            .or_else(|| lookup_name.and_then(|n| credentials.get(n)))
        {
            return Some(c);
        }
    }
    None
}

/// Verifies webhook authentication modes (`none`, `basicAuth`, `headerAuth`,
/// and `hmacAuth` / `hmacSha256` / `stripeSignature`).
/// Returns `Ok(())` on success or `Err((reason, optional_www_authenticate))` for HTTP 401.
fn verify_webhook_auth(
    node: &WorkflowNode,
    req: &ParsedHttpRequest,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Result<(), (String, Option<String>)> {
    let params = &node.parameters;
    let auth_mode = params
        .get("authentication")
        .and_then(Value::as_str)
        .unwrap_or("none");

    match auth_mode {
        "none" | "" => Ok(()),
        "basicAuth" => {
            let cred = find_node_credential(node, credentials, &["httpBasicAuth"]);
            let expected_user = cred
                .and_then(|c| c.data.get("user").or_else(|| c.data.get("username")))
                .or_else(|| params.get("basicAuth").and_then(|b| b.get("user")))
                .or_else(|| params.get("user"))
                .or_else(|| params.get("username"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let expected_pass = cred
                .and_then(|c| c.data.get("password"))
                .or_else(|| params.get("basicAuth").and_then(|b| b.get("password")))
                .or_else(|| params.get("password"))
                .and_then(Value::as_str)
                .unwrap_or("");

            let Some(auth_hdr) = req.headers.get("authorization") else {
                return Err((
                    "missing Authorization header".into(),
                    Some("Basic realm=\"n8n-rs\"".into()),
                ));
            };
            let Some(b64_part) = auth_hdr
                .strip_prefix("Basic ")
                .or_else(|| auth_hdr.strip_prefix("basic "))
            else {
                return Err((
                    "expected Basic Authorization scheme".into(),
                    Some("Basic realm=\"n8n-rs\"".into()),
                ));
            };
            let expected_b64 = base64::engine::general_purpose::STANDARD
                .encode(format!("{expected_user}:{expected_pass}"));
            if !constant_time_eq(b64_part.trim().as_bytes(), expected_b64.as_bytes()) {
                return Err((
                    "invalid Basic Auth credentials".into(),
                    Some("Basic realm=\"n8n-rs\"".into()),
                ));
            }
            Ok(())
        }
        "headerAuth" => {
            let cred = find_node_credential(node, credentials, &["httpHeaderAuth"]);
            let header_name = cred
                .and_then(|c| c.data.get("name"))
                .or_else(|| params.get("headerAuth").and_then(|h| h.get("name")))
                .or_else(|| params.get("headerName"))
                .and_then(Value::as_str)
                .unwrap_or("x-api-key")
                .to_ascii_lowercase();
            let expected_val = cred
                .and_then(|c| c.data.get("value"))
                .or_else(|| params.get("headerAuth").and_then(|h| h.get("value")))
                .or_else(|| params.get("headerValue"))
                .and_then(Value::as_str)
                .unwrap_or("");

            let Some(actual_val) = req.headers.get(&header_name) else {
                return Err((
                    format!("missing required auth header '{header_name}'"),
                    None,
                ));
            };
            if !constant_time_eq(actual_val.trim().as_bytes(), expected_val.as_bytes()) {
                return Err(("invalid header auth token".into(), None));
            }
            Ok(())
        }
        "hmacAuth" | "hmacSha256" | "hmac" | "stripeSignature" => {
            let cred = find_node_credential(
                node,
                credentials,
                &["hmacAuth", "webhookHmacAuth", "httpHeaderAuth"],
            );
            let secret = cred
                .and_then(|c| c.data.get("secret").or_else(|| c.data.get("value")))
                .or_else(|| params.get("hmacSecret"))
                .or_else(|| params.get("secret"))
                .or_else(|| params.get("options").and_then(|o| o.get("hmacSecret")))
                .and_then(Value::as_str)
                .unwrap_or("");
            if secret.is_empty() {
                return Err(("webhook HMAC secret is not configured".into(), None));
            }

            let explicit_hdr = params
                .get("hmacHeader")
                .or_else(|| params.get("signatureHeader"))
                .or_else(|| params.get("options").and_then(|o| o.get("hmacHeader")))
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);

            let (hdr_name, sig_raw) = if let Some(ref h) = explicit_hdr {
                let Some(v) = req.headers.get(h) else {
                    return Err((format!("missing HMAC signature header '{h}'"), None));
                };
                (h.as_str(), v.as_str())
            } else if let Some(v) = req.headers.get("x-hub-signature-256") {
                ("x-hub-signature-256", v.as_str())
            } else if let Some(v) = req.headers.get("stripe-signature") {
                ("stripe-signature", v.as_str())
            } else if let Some(v) = req.headers.get("x-signature-256") {
                ("x-signature-256", v.as_str())
            } else {
                return Err((
                    "missing HMAC-SHA256 signature header (X-Hub-Signature-256 or Stripe-Signature)"
                        .into(),
                    None,
                ));
            };

            let valid = if hdr_name == "stripe-signature" || sig_raw.contains("v1=") {
                let tol = params
                    .get("toleranceSeconds")
                    .or_else(|| {
                        params
                            .get("options")
                            .and_then(|o| o.get("toleranceSeconds"))
                    })
                    .and_then(Value::as_u64);
                if let Some(tolerance_secs) = tol {
                    let now_unix = params
                        .get("nowOverrideUnix")
                        .and_then(Value::as_i64)
                        .unwrap_or_else(|| Utc::now().timestamp());
                    crate::nodes_integrations::verify_stripe_webhook_signature(
                        secret.as_bytes(),
                        &req.body_bytes,
                        sig_raw,
                        now_unix,
                        tolerance_secs,
                    )
                    .is_ok()
                } else {
                    verify_stripe_style_signature(secret.as_bytes(), &req.body_bytes, sig_raw)
                }
            } else {
                verify_github_style_signature(secret.as_bytes(), &req.body_bytes, sig_raw)
            };

            if !valid {
                return Err(("invalid HMAC-SHA256 signature".into(), None));
            }
            Ok(())
        }
        other => Err((
            format!("unsupported webhook authentication mode '{other}'"),
            None,
        )),
    }
}

/// Verifies a lowercase/uppercase hex HMAC-SHA256 signature in constant time using `hmac::Mac::verify_slice`.
fn verify_hmac_sha256_hex(secret: &[u8], payload: &[u8], supplied_hex: &str) -> bool {
    let Ok(supplied_bytes) = hex::decode(supplied_hex.trim()) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return false;
    };
    mac.update(payload);
    mac.verify_slice(&supplied_bytes).is_ok()
}

fn verify_github_style_signature(secret: &[u8], body: &[u8], sig_header: &str) -> bool {
    let trimmed = sig_header.trim();
    let supplied_hex = trimmed
        .strip_prefix("sha256=")
        .or_else(|| trimmed.strip_prefix("SHA256="))
        .unwrap_or(trimmed);
    verify_hmac_sha256_hex(secret, body, supplied_hex)
}

fn verify_stripe_style_signature(secret: &[u8], body: &[u8], sig_header: &str) -> bool {
    let mut timestamp: Option<&str> = None;
    let mut v1_sigs: Vec<&str> = Vec::new();
    for part in sig_header.split(',') {
        let trimmed = part.trim();
        if let Some(t) = trimmed.strip_prefix("t=") {
            timestamp = Some(t.trim());
        } else if let Some(v1) = trimmed.strip_prefix("v1=") {
            v1_sigs.push(v1.trim());
        }
    }
    let Some(ts) = timestamp else {
        return false;
    };
    if v1_sigs.is_empty() {
        return false;
    }
    let mut signed_payload = Vec::with_capacity(ts.len() + 1 + body.len());
    signed_payload.extend_from_slice(ts.as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(body);
    v1_sigs.iter().fold(false, |acc, s| {
        acc | verify_hmac_sha256_hex(secret, &signed_payload, s)
    })
}
