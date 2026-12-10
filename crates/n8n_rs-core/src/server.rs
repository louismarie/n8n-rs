use crate::api_v1::{
    authorize_scope, build_live_audit_report, format_credential_summary_v1, format_execution_v1,
    format_workflow_v1, paginate_items, parse_limit_param, ApiKeySpec, AuditRequest,
    SCOPE_AUDIT_READ, SCOPE_CREDENTIAL_READ, SCOPE_CREDENTIAL_WRITE, SCOPE_DLQ_READ,
    SCOPE_DLQ_WRITE, SCOPE_EXECUTION_READ, SCOPE_EXECUTION_WRITE, SCOPE_TAG_READ, SCOPE_TAG_WRITE,
    SCOPE_USAGE_READ, SCOPE_WORKFLOW_READ, SCOPE_WORKFLOW_WRITE,
};
use crate::canary::{
    extract_canary_routing_key, CanaryController, CanaryOutcomeReport, CanaryPolicyConfig,
    CanaryRoutingDecision, DEFAULT_CANARY_MAX_ERROR_RATE_PCT, DEFAULT_CANARY_MIN_SAMPLES,
    DEFAULT_CANARY_WINDOW_SIZE,
};
use crate::engine::{
    execute_workflow_capturing_failure, execute_workflow_from_node_capturing_failure,
    ExecutionOptions,
};
use crate::error::EngineError;
use crate::event_stream::{
    format_sse_frame, synthesize_events_from_execution, ExecutionEventBus, ExecutionStreamEvent,
};
use crate::http_client::HttpSecurityPolicy;
use crate::metering::{
    QuotaRejection, TenantExecutionGuard, TenantMeteringController, TenantQuotaConfig,
};
use crate::metrics::MetricsRegistry;
use crate::multipart::{
    extract_multipart_boundary, parse_multipart_form_data, DEFAULT_MAX_MULTIPART_PARTS,
};
use crate::nodes_ext::extract_schedule_cron;
use crate::nodes_pass3::{constant_time_eq, make_binary_entry};
use crate::resilience::ResilienceController;
use crate::schedule::{CronSchedule, MisfirePolicy, ScheduleTimezone};
use crate::secrets::{KeyRotationReport, SecretsManager};
use crate::storage::{
    redact_credential_secrets, CapturedWebhookRecord, CredentialCipher, CredentialRecord,
    DeadLetterRecord, DlqReplayOutcome, Storage, WebhookIdempotencyRecord, WebhookReplayOutcome,
    DEFAULT_TENANT_ID,
};
use crate::telemetry::{
    now_unix_nanos, OtlpAnyValue, OtlpSpan, OtlpSpanKind, OtlpStatusCode, TraceCollector,
    TraceContext,
};
use crate::workflow::{parse_workflow, validate_workflow, Workflow, WorkflowNode};
use base64::Engine as _;
use chrono::{DateTime, Timelike, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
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

/// Default TTL for webhook `Idempotency-Key` deduplication entries (24 hours).
pub const DEFAULT_WEBHOOK_IDEMPOTENCY_TTL_SECS: u64 = 86_400;

/// Role-Based Access Control (RBAC) level assigned to a tenant API token.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum TenantRole {
    Viewer,
    Executor,
    Editor,
    Admin,
}

impl TenantRole {
    pub fn can_read(self) -> bool {
        true
    }

    pub fn can_execute(self) -> bool {
        matches!(self, Self::Executor | Self::Editor | Self::Admin)
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::Editor | Self::Admin)
    }

    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// Scoped API token granting a subject an explicit [`TenantRole`] inside a single workspace tenant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantApiToken {
    pub token: String,
    pub tenant_id: String,
    pub role: TenantRole,
    #[serde(default = "default_token_subject")]
    pub subject: String,
}

fn default_token_subject() -> String {
    "api-user".to_string()
}

fn default_tenant_id_string() -> String {
    DEFAULT_TENANT_ID.to_string()
}

/// Configuration for [`WebhookServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub workflows_dir: Option<PathBuf>,
    pub inline_workflows: Vec<Workflow>,
    /// Multi-tenant workflows grouped by `tenant_id`.
    pub tenant_workflows: BTreeMap<String, Vec<Workflow>>,
    /// Tenant API tokens enabling strict multi-tenant isolation & RBAC when non-empty.
    pub tenant_tokens: Vec<TenantApiToken>,
    /// Scoped API keys compatible with `X-N8N-API-KEY` header authentication for `/api/v1/*`.
    pub api_keys: Vec<ApiKeySpec>,
    /// Optional shared Circuit Breaker & Concurrency Bulkhead resilience controller.
    pub resilience: Option<Arc<ResilienceController>>,
    /// Optional external secrets manager (`{{$secrets.vault.*}}`, `{{$secrets.aws.*}}`, `{{$secrets.env.*}}`).
    pub secrets: Option<Arc<SecretsManager>>,
    /// Optional shared real-time SSE execution event bus.
    pub event_bus: Option<Arc<ExecutionEventBus>>,
    /// Optional default quota/rate-limit policy applied to tenants without an explicit override.
    pub default_tenant_quota: Option<TenantQuotaConfig>,
    /// Per-tenant quota & rate-limit governance policies keyed by `tenant_id`.
    pub tenant_quotas: BTreeMap<String, TenantQuotaConfig>,
    /// Optional shared multi-tenant metering & quota controller.
    pub metering: Option<Arc<TenantMeteringController>>,
    /// Optional shared OpenTelemetry OTLP/JSON distributed trace collector.
    pub trace_collector: Option<Arc<TraceCollector>>,
    /// Optional shared canary traffic splitter & auto-rollback controller.
    pub canary: Option<Arc<CanaryController>>,
    pub db_path: Option<PathBuf>,
    pub encryption_key: Option<String>,
    pub enable_cron_runner: bool,
    pub cron_poll_interval_ms: u64,
    pub cron_dry_run: bool,
    pub http_security_policy: HttpSecurityPolicy,
    pub max_upload_bytes: usize,
    pub default_webhook_rate_limit: Option<WebhookRateLimitConfig>,
    /// Default TTL in seconds for webhook `Idempotency-Key` deduplication records.
    pub webhook_idempotency_ttl_secs: u64,
    /// Optional deterministic Unix clock override for webhook idempotency TTL tests.
    pub now_override_unix: Option<i64>,
    /// Enable live PostgreSQL wire protocol execution for Postgres nodes in webhook workflows.
    pub live_postgres: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 5678,
            workflows_dir: None,
            inline_workflows: Vec::new(),
            tenant_workflows: BTreeMap::new(),
            tenant_tokens: Vec::new(),
            api_keys: Vec::new(),
            resilience: None,
            secrets: None,
            event_bus: None,
            default_tenant_quota: None,
            tenant_quotas: BTreeMap::new(),
            metering: None,
            trace_collector: None,
            canary: None,
            db_path: None,
            encryption_key: None,
            enable_cron_runner: true,
            cron_poll_interval_ms: 1_000,
            cron_dry_run: false,
            http_security_policy: HttpSecurityPolicy::default(),
            max_upload_bytes: DEFAULT_MAX_UPLOAD_BYTES,
            default_webhook_rate_limit: None,
            webhook_idempotency_ttl_secs: DEFAULT_WEBHOOK_IDEMPOTENCY_TTL_SECS,
            now_override_unix: None,
            live_postgres: false,
        }
    }
}

/// Registered webhook route metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegisteredWebhook {
    #[serde(default = "default_tenant_id_string")]
    pub tenant_id: String,
    pub method: String,
    pub path: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub node_name: String,
    #[serde(default = "default_auth_mode")]
    pub authentication: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<WebhookRateLimitConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_ttl_secs: Option<u64>,
}

fn default_auth_mode() -> String {
    "none".to_string()
}

fn default_schedule_tz() -> String {
    "UTC".to_string()
}

fn default_misfire_policy_str() -> String {
    "skip".to_string()
}

/// Registered cron schedule metadata from `n8n-nodes-base.scheduleTrigger` workflows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisteredSchedule {
    #[serde(default = "default_tenant_id_string")]
    pub tenant_id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub node_name: String,
    pub cron_expression: String,
    pub active: bool,
    #[serde(default = "default_schedule_tz")]
    pub timezone: String,
    #[serde(default = "default_misfire_policy_str")]
    pub misfire_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_catch_up: Option<usize>,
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
    tenant_id: String,
    workflow_id: String,
    workflow_name: String,
    node_name: String,
    execution_id: String,
    prior_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    paused_items: Vec<Value>,
}

#[derive(Debug, Clone)]
struct CallerIdentity {
    tenant_id: String,
    role: TenantRole,
    subject: String,
    scopes: BTreeSet<String>,
}

struct ServerState {
    workflows: Mutex<BTreeMap<(String, String), Workflow>>,
    sub_workflows: Mutex<BTreeMap<String, BTreeMap<String, Workflow>>>,
    webhooks: Mutex<Vec<RegisteredWebhook>>,
    schedules: Mutex<Vec<RegisteredSchedule>>,
    tenant_tokens: Vec<TenantApiToken>,
    api_keys: Vec<ApiKeySpec>,
    resilience: Arc<ResilienceController>,
    secrets: Option<Arc<SecretsManager>>,
    event_bus: Arc<ExecutionEventBus>,
    metering: Arc<TenantMeteringController>,
    trace_collector: Arc<TraceCollector>,
    canary: Arc<CanaryController>,
    storage: Mutex<Storage>,
    db_path: Option<String>,
    cipher: RwLock<Option<CredentialCipher>>,
    listen_addr: SocketAddr,
    cron_fired_minutes: Mutex<BTreeSet<(String, String, String)>>,
    waiting_executions: Mutex<BTreeMap<String, PendingWaitRecord>>,
    http_security_policy: HttpSecurityPolicy,
    max_upload_bytes: usize,
    default_webhook_rate_limit: Option<WebhookRateLimitConfig>,
    webhook_idempotency_ttl_secs: u64,
    now_override_unix: Mutex<Option<i64>>,
    live_postgres: bool,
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

    pub fn trace_collector(&self) -> Arc<TraceCollector> {
        Arc::clone(&self.state.trace_collector)
    }

    pub fn canary(&self) -> Arc<CanaryController> {
        Arc::clone(&self.state.canary)
    }

    pub fn registered_webhooks(&self) -> Vec<RegisteredWebhook> {
        self.state
            .webhooks
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn registered_schedules(&self) -> Vec<RegisteredSchedule> {
        self.state
            .schedules
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn resilience(&self) -> Arc<ResilienceController> {
        Arc::clone(&self.state.resilience)
    }

    pub fn event_bus(&self) -> Arc<ExecutionEventBus> {
        Arc::clone(&self.state.event_bus)
    }

    pub fn secrets(&self) -> Option<Arc<SecretsManager>> {
        self.state.secrets.clone()
    }

    pub fn metering(&self) -> Arc<TenantMeteringController> {
        Arc::clone(&self.state.metering)
    }

    /// Atomically rotates all encrypted SQLite credentials from `old_passphrase` to `new_passphrase`
    /// and hot-swaps the running server's in-memory cipher with zero downtime.
    pub fn rotate_encryption_key(
        &self,
        old_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<KeyRotationReport, EngineError> {
        rotate_server_encryption_key(&self.state, old_passphrase, new_passphrase)
    }

    /// Lists captured webhook envelopes scoped to `tenant_id`.
    pub fn list_captured_webhooks_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CapturedWebhookRecord>, EngineError> {
        let guard = self
            .state
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        guard.list_captured_webhooks_for_tenant(tenant_id, workflow_id, limit)
    }

    /// Replays a captured webhook envelope scoped to `tenant_id` in `--dry-run` or `--apply` mode.
    pub fn replay_captured_webhook_for_tenant(
        &self,
        tenant_id: &str,
        capture_id: &str,
        dry_run: bool,
    ) -> Result<WebhookReplayOutcome, EngineError> {
        replay_server_captured_webhook(&self.state, tenant_id, capture_id, dry_run)
    }

    pub fn workflow_count(&self) -> usize {
        self.state.workflows.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Overrides the server's clock (Unix seconds) for deterministic webhook idempotency TTL
    /// and multi-tenant metering/quota/rate-limit tests.
    pub fn set_clock_override_unix(&self, ts_unix: Option<i64>) {
        if let Ok(mut g) = self.state.now_override_unix.lock() {
            *g = ts_unix;
        }
        self.state.metering.set_clock_unix(ts_unix);
    }

    /// Renders the live Prometheus metrics text exposition snapshot.
    pub fn render_prometheus(&self) -> String {
        self.state.metrics.render_prometheus()
    }

    /// Saves an encrypted credential directly into this running server's SQLite store (default tenant).
    pub fn save_credential(
        &self,
        id: &str,
        name: &str,
        cred_type: &str,
        data: &Value,
    ) -> Result<(), EngineError> {
        self.save_credential_for_tenant(DEFAULT_TENANT_ID, id, name, cred_type, data)
    }

    /// Saves an encrypted credential scoped strictly to `tenant_id`.
    pub fn save_credential_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
        name: &str,
        cred_type: &str,
        data: &Value,
    ) -> Result<(), EngineError> {
        let cipher = current_cipher(&self.state)
            .ok_or_else(|| EngineError::Crypto("server has no encryption_key configured".into()))?;
        let guard = self
            .state
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        guard.save_credential_for_tenant(tenant_id, &cipher, id, name, cred_type, data)
    }

    /// Evaluates all registered `scheduleTrigger` workflows against an injected deterministic
    /// UTC timestamp `now`. When `dry_run` is `true`, reports matching workflows without
    /// executing or persisting them.
    pub fn run_cron_tick_at(
        &self,
        now: DateTime<Utc>,
        dry_run: bool,
    ) -> Result<CronTickReport, EngineError> {
        evaluate_cron_tick(&self.state, now, dry_run, false, None)
    }

    /// Evaluates registered `scheduleTrigger` workflows over a misfire recovery window
    /// `(last_run, now]`, honoring each schedule's configured timezone and misfire policy
    /// (`skip`, `run-once`, or bounded `catch-up`).
    pub fn run_cron_tick_with_misfire(
        &self,
        last_run: DateTime<Utc>,
        now: DateTime<Utc>,
        dry_run: bool,
    ) -> Result<CronTickReport, EngineError> {
        evaluate_cron_tick(&self.state, now, dry_run, false, Some(last_run))
    }

    /// Lists persisted Dead-Letter Queue records from this server's SQLite store (default tenant).
    pub fn list_dead_letters(
        &self,
        status: Option<&str>,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeadLetterRecord>, EngineError> {
        self.list_dead_letters_for_tenant(DEFAULT_TENANT_ID, status, workflow_id, limit)
    }

    /// Lists persisted Dead-Letter Queue records scoped strictly to `tenant_id`.
    pub fn list_dead_letters_for_tenant(
        &self,
        tenant_id: &str,
        status: Option<&str>,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeadLetterRecord>, EngineError> {
        let guard = self
            .state
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        guard.list_dead_letters_for_tenant(tenant_id, status, workflow_id, limit)
    }

    /// Replays a persisted Dead-Letter Queue record by ID using this server's workflows and credentials.
    pub fn replay_dead_letter(
        &self,
        dlq_id: &str,
        from_failed_node: bool,
    ) -> Result<DlqReplayOutcome, EngineError> {
        replay_server_dlq(
            &self.state,
            DEFAULT_TENANT_ID,
            dlq_id,
            from_failed_node,
            BTreeMap::new(),
        )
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

        let has_schedules = state
            .schedules
            .lock()
            .map(|g| !g.is_empty())
            .unwrap_or(false);
        let cron_handle = if enable_cron && has_schedules {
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
        let wf_len = state.workflows.lock().map(|g| g.len()).unwrap_or(0);
        let wh_snapshot = state.webhooks.lock().map(|g| g.clone()).unwrap_or_default();
        let sched_snapshot = state
            .schedules
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        println!(
            "Loaded {} workflow(s), {} webhook route(s), {} schedule(s)",
            wf_len,
            wh_snapshot.len(),
            sched_snapshot.len()
        );
        for wh in &wh_snapshot {
            println!(
                "  - [tenant={}] {} /webhook/{} [auth={}] -> {} ({})",
                wh.tenant_id,
                wh.method,
                wh.path.trim_start_matches('/'),
                wh.authentication,
                wh.workflow_name,
                wh.node_name
            );
        }
        for sc in &sched_snapshot {
            println!(
                "  - CRON '{}' -> {} ({})",
                sc.cron_expression, sc.workflow_name, sc.node_name
            );
        }
        let _ = std::io::stdout().flush();

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let _cron_handle = if enable_cron && !sched_snapshot.is_empty() {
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
    let db_path_str = match &config.db_path {
        Some(p) if p.to_string_lossy() != ":memory:" => Some(p.to_string_lossy().into_owned()),
        _ => None,
    };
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

    let mut tenant_workflow_list: Vec<(String, Workflow)> = Vec::new();
    for wf in loaded_workflows {
        let tid = wf
            .settings
            .extra
            .get("tenantId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TENANT_ID)
            .to_string();
        tenant_workflow_list.push((tid, wf));
    }
    for (tid, wfs) in config.tenant_workflows {
        let norm_tid = if tid.trim().is_empty() {
            DEFAULT_TENANT_ID.to_string()
        } else {
            tid.trim().to_string()
        };
        for wf in wfs {
            tenant_workflow_list.push((norm_tid.clone(), wf));
        }
    }

    let mut workflows_map: BTreeMap<(String, String), Workflow> = BTreeMap::new();
    let mut sub_workflows: BTreeMap<String, BTreeMap<String, Workflow>> = BTreeMap::new();
    let mut webhooks = Vec::new();
    let mut schedules = Vec::new();

    for (tid, wf) in tenant_workflow_list {
        let wf_id = storage.upsert_workflow_for_tenant(&tid, &wf)?;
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
                let idempotency_ttl_secs = extract_webhook_idempotency_ttl(&node.parameters);
                webhooks.push(RegisteredWebhook {
                    tenant_id: tid.clone(),
                    method,
                    path: clean_path,
                    workflow_id: wf_id.clone(),
                    workflow_name: wf.name.clone(),
                    node_name: node.name.clone(),
                    authentication,
                    rate_limit,
                    idempotency_ttl_secs,
                });
            } else if node.node_type == "n8n-nodes-base.scheduleTrigger" && !node.disabled {
                if let Some(cron_expr) = extract_schedule_cron(&node.parameters) {
                    let (timezone, misfire_policy, max_catch_up) =
                        extract_schedule_meta(&node.parameters);
                    schedules.push(RegisteredSchedule {
                        tenant_id: tid.clone(),
                        workflow_id: wf_id.clone(),
                        workflow_name: wf.name.clone(),
                        node_name: node.name.clone(),
                        cron_expression: cron_expr,
                        active: wf.active,
                        timezone,
                        misfire_policy,
                        max_catch_up,
                    });
                }
            }
        }
        let tenant_subs = sub_workflows.entry(tid.clone()).or_default();
        tenant_subs.insert(wf_id.clone(), wf.clone());
        if !wf.name.is_empty() {
            tenant_subs.insert(wf.name.clone(), wf.clone());
        }
        workflows_map.insert((tid, wf_id), wf);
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
                webhook_rate_limit_key(&wh.tenant_id, &wh.method, &wh.path),
                TokenBucket::new(rl),
            );
        }
    }

    let metering = config.metering.unwrap_or_else(|| {
        Arc::new(TenantMeteringController::new(
            config.default_tenant_quota.clone(),
            config.tenant_quotas.clone(),
            config.now_override_unix,
        ))
    });
    let current_period = metering.current_period();
    let metrics = MetricsRegistry::new(wf_count, wh_count, sc_count);
    if let Ok(existing_counts) = storage.list_tenant_monthly_execution_counts(&current_period) {
        for (tid, cnt) in existing_counts {
            metering.seed_monthly_count(&tid, &current_period, cnt);
        }
    }
    for (tid, qcfg) in &config.tenant_quotas {
        if let Some(cap) = qcfg.monthly_execution_quota {
            let used = metering.monthly_used(tid, &current_period);
            metrics.set_tenant_quota_remaining(tid, cap.saturating_sub(used));
        }
    }

    let canary = config
        .canary
        .unwrap_or_else(|| Arc::new(CanaryController::new()));
    if let Ok(saved_canaries) = storage.list_all_canary_bundles() {
        for bundle in saved_canaries {
            let tid = bundle.record.tenant_id.clone();
            let wfid = bundle.record.workflow_id.clone();
            let stable_wf = storage
                .get_workflow_revision_for_tenant(&tid, &wfid, bundle.record.stable_version)
                .ok()
                .flatten()
                .and_then(|r| parse_workflow(&r.json).ok());
            let canary_wf = storage
                .get_workflow_revision_for_tenant(&tid, &wfid, bundle.record.canary_version)
                .ok()
                .flatten()
                .and_then(|r| parse_workflow(&r.json).ok());
            let w_pct = bundle.record.weight_pct;
            if canary.restore_bundle(bundle, stable_wf, canary_wf).is_ok() {
                metrics.set_canary_weight_pct(&tid, &wfid, w_pct);
            }
        }
    }

    let state = Arc::new(ServerState {
        workflows: Mutex::new(workflows_map),
        sub_workflows: Mutex::new(sub_workflows),
        webhooks: Mutex::new(webhooks),
        schedules: Mutex::new(schedules),
        tenant_tokens: config.tenant_tokens,
        api_keys: config.api_keys,
        resilience: config
            .resilience
            .unwrap_or_else(|| Arc::new(ResilienceController::new())),
        secrets: config.secrets,
        event_bus: config
            .event_bus
            .unwrap_or_else(|| Arc::new(ExecutionEventBus::new())),
        metering,
        trace_collector: config
            .trace_collector
            .unwrap_or_else(|| Arc::new(TraceCollector::new("n8n-rs-server"))),
        canary,
        storage: Mutex::new(storage),
        db_path: db_path_str,
        cipher: RwLock::new(cipher),
        listen_addr,
        cron_fired_minutes: Mutex::new(BTreeSet::new()),
        waiting_executions: Mutex::new(BTreeMap::new()),
        http_security_policy: config.http_security_policy,
        max_upload_bytes,
        default_webhook_rate_limit: config.default_webhook_rate_limit,
        webhook_idempotency_ttl_secs: config.webhook_idempotency_ttl_secs.max(1),
        now_override_unix: Mutex::new(config.now_override_unix),
        live_postgres: config.live_postgres,
        rate_limiters: Mutex::new(rate_limiters_map),
        metrics,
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
            let _ = evaluate_cron_tick(&state, now, dry_run, true, None);
        }
        let nap = Duration::from_millis(25);
        thread::sleep(nap);
        elapsed += nap;
    }
}

fn extract_schedule_meta(params: &Value) -> (String, String, Option<usize>) {
    let timezone = params
        .get("timezone")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UTC")
        .to_string();
    let misfire_policy = params
        .get("misfirePolicy")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("skip")
        .to_string();
    let max_catch_up = params
        .get("maxCatchUp")
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    (timezone, misfire_policy, max_catch_up)
}

fn current_cipher(state: &ServerState) -> Option<CredentialCipher> {
    state.cipher.read().ok().and_then(|g| g.clone())
}

fn rotate_server_encryption_key(
    state: &ServerState,
    old_passphrase: &str,
    new_passphrase: &str,
) -> Result<KeyRotationReport, EngineError> {
    let old_cipher = CredentialCipher::from_passphrase(old_passphrase)?;
    let new_cipher = CredentialCipher::from_passphrase(new_passphrase)?;
    let mut cipher_guard = state
        .cipher
        .write()
        .map_err(|_| EngineError::Crypto("cipher lock poisoned".into()))?;
    let storage_guard = state
        .storage
        .lock()
        .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
    let report = storage_guard.rotate_credentials_atomic(&old_cipher, &new_cipher)?;
    *cipher_guard = Some(new_cipher);
    Ok(report)
}

fn replay_server_captured_webhook(
    state: &ServerState,
    tenant_id: &str,
    capture_id: &str,
    dry_run: bool,
) -> Result<WebhookReplayOutcome, EngineError> {
    let cap = {
        let guard = state
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        guard
            .get_captured_webhook_for_tenant(tenant_id, capture_id)?
            .ok_or_else(|| {
                EngineError::InvalidInput(format!("captured webhook '{capture_id}' not found"))
            })?
    };

    let wf_override = state.workflows.lock().ok().and_then(|g| {
        g.get(&(tenant_id.to_string(), cap.workflow_id.clone()))
            .cloned()
    });
    let tenant_subs = state
        .sub_workflows
        .lock()
        .ok()
        .and_then(|g| g.get(tenant_id).cloned())
        .unwrap_or_default();
    let credentials = load_server_credentials_for_tenant(state, tenant_id);
    let opts = ExecutionOptions {
        sub_workflows: tenant_subs.clone(),
        error_workflows: tenant_subs,
        credentials,
        http_security_policy: state.http_security_policy.clone(),
        live_postgres: state.live_postgres,
        credential_store_path: state.db_path.clone(),
        credential_cipher: current_cipher(state),
        credential_tenant_id: tenant_id.to_string(),
        resilience: Some(Arc::clone(&state.resilience)),
        secrets: state.secrets.clone(),
        event_bus: if dry_run {
            None
        } else {
            Some(Arc::clone(&state.event_bus))
        },
        ..ExecutionOptions::default()
    };

    let exec_guard_opt = if !dry_run {
        match acquire_tenant_execution_slot(state, tenant_id) {
            Ok(g) => Some(g),
            Err(rej) => return Err(EngineError::Server(format!("429: {}", rej.message()))),
        }
    } else {
        None
    };

    let t0 = Instant::now();
    let outcome_res = {
        let guard = state
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        guard.replay_captured_webhook_for_tenant(
            tenant_id,
            capture_id,
            wf_override.as_ref(),
            &opts,
            dry_run,
        )
    };
    let duration_us = t0.elapsed().as_micros() as u64;

    if let Some(exec_guard) = exec_guard_opt {
        match &outcome_res {
            Ok(outcome) => {
                let status = if outcome.status == "error" {
                    "error"
                } else {
                    "success"
                };
                let steps = outcome
                    .trace
                    .as_array()
                    .map(|a| a.len() as u64)
                    .unwrap_or(0);
                finish_tenant_execution(
                    state,
                    exec_guard,
                    &outcome.workflow_id,
                    &outcome.workflow_name,
                    status,
                    steps,
                    duration_us,
                );
            }
            Err(_) => {
                finish_tenant_execution(
                    state,
                    exec_guard,
                    &cap.workflow_id,
                    &cap.workflow_name,
                    "error",
                    0,
                    duration_us,
                );
            }
        }
    }

    outcome_res
}

fn evaluate_cron_tick(
    state: &ServerState,
    now: DateTime<Utc>,
    dry_run: bool,
    dedup_per_minute: bool,
    last_run_override: Option<DateTime<Utc>>,
) -> Result<CronTickReport, EngineError> {
    let tick_ts = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let minute_key = format!("{}-{:02}:{:02}", now.date_naive(), now.hour(), now.minute());

    let mut triggered_workflows = Vec::new();
    let mut execution_ids = Vec::new();
    let mut evaluated_count = 0usize;

    let schedules_snapshot = state
        .schedules
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    for sched in &schedules_snapshot {
        if !sched.active {
            continue;
        }
        evaluated_count += 1;
        let parsed_sched = CronSchedule::parse(&sched.cron_expression)?;
        let tz = ScheduleTimezone::parse(&sched.timezone)?;
        let fire_times: Vec<DateTime<Utc>> = if let Some(last_run) = last_run_override {
            let policy = MisfirePolicy::parse(&sched.misfire_policy, sched.max_catch_up)?;
            let decision = parsed_sched.evaluate_misfire_window(&tz, last_run, now, policy)?;
            decision.to_fire.into_iter().map(|o| o.utc).collect()
        } else if parsed_sched.matches_in_timezone(now, &tz) {
            vec![now]
        } else {
            Vec::new()
        };

        if fire_times.is_empty() {
            continue;
        }

        for fire_dt in fire_times {
            let fire_ts = fire_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            if dedup_per_minute {
                if let Ok(mut guard) = state.cron_fired_minutes.lock() {
                    let dedup_key = (
                        sched.tenant_id.clone(),
                        sched.workflow_id.clone(),
                        minute_key.clone(),
                    );
                    if !guard.insert(dedup_key) {
                        continue;
                    }
                }
            }
            triggered_workflows.push(sched.workflow_id.clone());
            if dry_run {
                continue;
            }

            let wf_opt = state.workflows.lock().ok().and_then(|g| {
                g.get(&(sched.tenant_id.clone(), sched.workflow_id.clone()))
                    .cloned()
            });
            let Some(wf) = wf_opt else {
                continue;
            };
            let tenant_subs = state
                .sub_workflows
                .lock()
                .ok()
                .and_then(|g| g.get(&sched.tenant_id).cloned())
                .unwrap_or_default();
            let credentials = load_server_credentials_for_tenant(state, &sched.tenant_id);
            let pre_exec_id = Storage::generate_execution_id();
            let opts = ExecutionOptions {
                sub_workflows: tenant_subs.clone(),
                error_workflows: tenant_subs,
                credentials: credentials.clone(),
                execution_id: Some(pre_exec_id.clone()),
                execution_mode: "schedule".to_string(),
                now_override: Some(fire_dt),
                http_security_policy: state.http_security_policy.clone(),
                live_postgres: state.live_postgres,
                credential_store_path: state.db_path.clone(),
                credential_cipher: current_cipher(state),
                credential_tenant_id: sched.tenant_id.clone(),
                resilience: Some(Arc::clone(&state.resilience)),
                secrets: state.secrets.clone(),
                event_bus: Some(Arc::clone(&state.event_bus)),
                ..ExecutionOptions::default()
            };
            let trigger_item = json!({
                "timestamp": fire_ts,
                "cronExpression": sched.cron_expression,
                "timezone": sched.timezone,
                "trigger": "schedule",
            });

            let Ok(exec_guard) = acquire_tenant_execution_slot(state, &sched.tenant_id) else {
                continue;
            };

            let canary_key = format!("cron:{}:{fire_ts}", sched.workflow_id);
            let cron_canary = state
                .canary
                .route(&sched.tenant_id, &sched.workflow_id, &canary_key);
            let exec_wf = cron_canary
                .as_ref()
                .and_then(|(_, routed)| routed.clone())
                .unwrap_or_else(|| wf.clone());

            let started_at = fire_ts.clone();
            let t0 = Instant::now();
            state.metrics.inc_active_queue();
            let exec_res = execute_workflow_capturing_failure(&exec_wf, vec![trigger_item], &opts);
            state.metrics.dec_active_queue();
            let duration_us = t0.elapsed().as_micros() as u64;
            let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

            if let Some((ref decision, _)) = cron_canary {
                let now_u = state
                    .now_override_unix
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .unwrap_or_else(|| Utc::now().timestamp());
                let ok_flag = exec_res.is_ok();
                state.metrics.record_canary_request(
                    &sched.tenant_id,
                    &sched.workflow_id,
                    decision.track.as_str(),
                    if ok_flag { "success" } else { "error" },
                );
                if let Ok(Some((outcome, bundle))) = state.canary.record_outcome(
                    &sched.tenant_id,
                    &sched.workflow_id,
                    decision.track,
                    ok_flag,
                    duration_us,
                    now_u,
                ) {
                    if let Ok(guard) = state.storage.lock() {
                        let _ = guard.save_canary_bundle(&bundle);
                        if outcome.auto_rolled_back {
                            let _ = guard.record_canary_audit_for_tenant(
                                &sched.tenant_id,
                                &sched.workflow_id,
                                "canary_auto_rollback",
                                Some(bundle.record.canary_version),
                                bundle.record.stable_version,
                                "canary-controller",
                                outcome
                                    .rollback_reason
                                    .as_deref()
                                    .unwrap_or("auto-rollback"),
                            );
                        }
                    }
                    if outcome.auto_rolled_back {
                        state.metrics.record_canary_rollback(
                            &sched.tenant_id,
                            &sched.workflow_id,
                            "auto",
                        );
                        state.metrics.set_canary_weight_pct(
                            &sched.tenant_id,
                            &sched.workflow_id,
                            0,
                        );
                    }
                }
            }

            let (meter_status, meter_steps) = match &exec_res {
                Ok(res) => ("success", res.trace.len() as u64),
                Err(snap) => ("error", snap.trace.len() as u64),
            };
            finish_tenant_execution(
                state,
                exec_guard,
                &sched.workflow_id,
                &sched.workflow_name,
                meter_status,
                meter_steps,
                duration_us,
            );

            let exec_id = match state.storage.lock() {
                Ok(guard) => {
                    let eid = match &exec_res {
                        Ok(res) => {
                            state
                                .metrics
                                .record_workflow_execution("success", &res.trace);
                            guard
                                .record_execution_with_id_for_tenant(
                                    &pre_exec_id,
                                    &sched.tenant_id,
                                    &sched.workflow_id,
                                    &sched.workflow_name,
                                    "schedule",
                                    &started_at,
                                    &finished_at,
                                    duration_us,
                                    Ok(res),
                                    &credentials,
                                    state.secrets.as_deref(),
                                )
                                .unwrap_or_else(|_| pre_exec_id.clone())
                        }
                        Err(snap) => {
                            state
                                .metrics
                                .record_workflow_execution("error", &snap.trace);
                            let es = snap.error.to_string();
                            let eid = guard
                                .record_execution_with_id_for_tenant(
                                    &pre_exec_id,
                                    &sched.tenant_id,
                                    &sched.workflow_id,
                                    &sched.workflow_name,
                                    "schedule",
                                    &started_at,
                                    &finished_at,
                                    duration_us,
                                    Err(&es),
                                    &credentials,
                                    state.secrets.as_deref(),
                                )
                                .unwrap_or_else(|_| pre_exec_id.clone());
                            let _ = guard.record_dead_letter_for_tenant(
                                &sched.tenant_id,
                                &eid,
                                &sched.workflow_id,
                                &sched.workflow_name,
                                "schedule",
                                snap.failed_node.as_deref(),
                                &es,
                                std::slice::from_ref(&json!({
                                    "timestamp": fire_ts,
                                    "cronExpression": sched.cron_expression,
                                    "trigger": "schedule",
                                })),
                                &snap.partial_outputs,
                                &opts.credentials,
                            );
                            eid
                        }
                    };
                    if let Some((evs, _)) =
                        state.event_bus.snapshot_events(&sched.tenant_id, &eid, 0)
                    {
                        let _ = guard.record_execution_events_for_tenant(&sched.tenant_id, &evs);
                    }
                    eid
                }
                Err(_) => "unpersisted".to_string(),
            };
            execution_ids.push(exec_id);
        }
    }

    Ok(CronTickReport {
        tick_timestamp: tick_ts,
        evaluated_count,
        triggered_workflows,
        execution_ids,
        dry_run,
    })
}

fn load_server_credentials_for_tenant(
    state: &ServerState,
    tenant_id: &str,
) -> BTreeMap<String, CredentialRecord> {
    if let Some(cipher) = current_cipher(state) {
        match state.storage.lock() {
            Ok(guard) => guard
                .load_all_credentials_for_tenant(tenant_id, &cipher)
                .unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        }
    } else {
        BTreeMap::new()
    }
}

fn authenticate_request(
    state: &ServerState,
    req: &ParsedHttpRequest,
) -> Result<CallerIdentity, (u16, String)> {
    if state.tenant_tokens.is_empty() && state.api_keys.is_empty() {
        return Ok(CallerIdentity {
            tenant_id: DEFAULT_TENANT_ID.to_string(),
            role: TenantRole::Admin,
            subject: "local".to_string(),
            scopes: BTreeSet::new(),
        });
    }
    let supplied = req
        .headers
        .get("x-n8n-api-key")
        .map(String::as_str)
        .or_else(|| {
            req.headers.get("authorization").and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
        })
        .or_else(|| req.headers.get("x-api-key").map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(tok_str) = supplied else {
        return Err((
            401,
            "missing API key (X-N8N-API-KEY, Authorization: Bearer, or X-API-Key)".into(),
        ));
    };

    // Constant-time scan across all configured API keys and tenant tokens without early exit.
    let mut matched_api_key: Option<&ApiKeySpec> = None;
    for candidate in &state.api_keys {
        if constant_time_eq(tok_str.as_bytes(), candidate.key.as_bytes()) {
            matched_api_key = Some(candidate);
        }
    }
    let mut matched_tenant_tok: Option<&TenantApiToken> = None;
    for candidate in &state.tenant_tokens {
        if constant_time_eq(tok_str.as_bytes(), candidate.token.as_bytes()) {
            matched_tenant_tok = Some(candidate);
        }
    }

    if let Some(ak) = matched_api_key {
        let scopes: BTreeSet<String> = ak
            .scopes
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        return Ok(CallerIdentity {
            tenant_id: ak.tenant_id.clone(),
            role: ak.role,
            subject: ak.subject.clone(),
            scopes,
        });
    }
    if let Some(t) = matched_tenant_tok {
        return Ok(CallerIdentity {
            tenant_id: t.tenant_id.clone(),
            role: t.role,
            subject: t.subject.clone(),
            scopes: BTreeSet::new(),
        });
    }
    Err((401, "invalid API key or tenant token".into()))
}

fn sync_workflow_into_memory_with_activation(
    state: &ServerState,
    tenant_id: &str,
    wf_id: &str,
    wf: &Workflow,
    register_webhooks_when_inactive: bool,
) {
    if let Ok(mut wfs) = state.workflows.lock() {
        wfs.insert((tenant_id.to_string(), wf_id.to_string()), wf.clone());
    }
    if let Ok(mut subs) = state.sub_workflows.lock() {
        let tenant_subs = subs.entry(tenant_id.to_string()).or_default();
        tenant_subs.insert(wf_id.to_string(), wf.clone());
        if !wf.name.is_empty() {
            tenant_subs.insert(wf.name.clone(), wf.clone());
        }
    }
    if let Ok(mut whs) = state.webhooks.lock() {
        whs.retain(|w| !(w.tenant_id == tenant_id && w.workflow_id == wf_id));
        if wf.active || register_webhooks_when_inactive {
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
                        .or(state.default_webhook_rate_limit);
                    let idempotency_ttl_secs = extract_webhook_idempotency_ttl(&node.parameters);
                    if let Some(rl) = rate_limit {
                        if let Ok(mut buckets) = state.rate_limiters.lock() {
                            buckets
                                .entry(webhook_rate_limit_key(tenant_id, &method, &clean_path))
                                .or_insert_with(|| TokenBucket::new(rl));
                        }
                    }
                    whs.push(RegisteredWebhook {
                        tenant_id: tenant_id.to_string(),
                        method,
                        path: clean_path,
                        workflow_id: wf_id.to_string(),
                        workflow_name: wf.name.clone(),
                        node_name: node.name.clone(),
                        authentication,
                        rate_limit,
                        idempotency_ttl_secs,
                    });
                }
            }
        }
    }
    if let Ok(mut scheds) = state.schedules.lock() {
        scheds.retain(|s| !(s.tenant_id == tenant_id && s.workflow_id == wf_id));
        for node in &wf.nodes {
            if node.node_type == "n8n-nodes-base.scheduleTrigger" && !node.disabled {
                if let Some(cron_expr) = extract_schedule_cron(&node.parameters) {
                    let (timezone, misfire_policy, max_catch_up) =
                        extract_schedule_meta(&node.parameters);
                    scheds.push(RegisteredSchedule {
                        tenant_id: tenant_id.to_string(),
                        workflow_id: wf_id.to_string(),
                        workflow_name: wf.name.clone(),
                        node_name: node.name.clone(),
                        cron_expression: cron_expr,
                        active: wf.active,
                        timezone,
                        misfire_policy,
                        max_catch_up,
                    });
                }
            }
        }
    }
}

fn sync_workflow_into_memory(state: &ServerState, tenant_id: &str, wf_id: &str, wf: &Workflow) {
    sync_workflow_into_memory_with_activation(state, tenant_id, wf_id, wf, true);
}

fn remove_workflow_from_memory(state: &ServerState, tenant_id: &str, wf_id: &str) {
    let old_name = if let Ok(mut wfs) = state.workflows.lock() {
        wfs.remove(&(tenant_id.to_string(), wf_id.to_string()))
            .map(|w| w.name)
    } else {
        None
    };
    if let Ok(mut subs) = state.sub_workflows.lock() {
        if let Some(tenant_subs) = subs.get_mut(tenant_id) {
            tenant_subs.remove(wf_id);
            if let Some(name) = old_name {
                tenant_subs.remove(&name);
            }
        }
    }
    if let Ok(mut whs) = state.webhooks.lock() {
        whs.retain(|w| !(w.tenant_id == tenant_id && w.workflow_id == wf_id));
    }
    if let Ok(mut scheds) = state.schedules.lock() {
        scheds.retain(|s| !(s.tenant_id == tenant_id && s.workflow_id == wf_id));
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
    raw_target: String,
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
        raw_target: raw_target.to_string(),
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
        409 => "Conflict",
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
        let wf_len = state.workflows.lock().map(|g| g.len()).unwrap_or(0);
        let wh_snapshot = state.webhooks.lock().map(|g| g.clone()).unwrap_or_default();
        let routes_json = if state.tenant_tokens.is_empty() {
            serde_json::to_value(&wh_snapshot).unwrap_or(Value::Array(Vec::new()))
        } else {
            Value::Array(Vec::new())
        };
        let sched_len = state.schedules.lock().map(|g| g.len()).unwrap_or(0);
        let body = json!({
            "status": "ok",
            "workflows": wf_len,
            "webhooks": wh_snapshot.len(),
            "schedules": sched_len,
            "multiTenant": !state.tenant_tokens.is_empty() || !state.api_keys.is_empty(),
            "routes": routes_json,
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
        let wf_len = state.workflows.lock().map(|g| g.len()).unwrap_or(0);
        let wh_len = state.webhooks.lock().map(|g| g.len()).unwrap_or(0);
        let sched_len = state.schedules.lock().map(|g| g.len()).unwrap_or(0);
        let body = json!({
            "status": if is_ready { "ready" } else { "not_ready" },
            "storage": if storage_ok { "ok" } else { "unavailable" },
            "workflows": wf_len,
            "webhooks": wh_len,
            "schedules": sched_len,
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

    // Enforce tenant authentication for all `/api/v1/*` endpoints
    if req.path.starts_with("/api/v1/") {
        let caller = match authenticate_request(state, &req) {
            Ok(id) => id,
            Err((status, msg)) => {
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
                return;
            }
        };

        // Enforce per-tenant `/api/v1/*` token-bucket rate limit (`429 Too Many Requests` + `Retry-After`)
        if let Err(rej) = state.metering.check_api_rate_limit(&caller.tenant_id) {
            record_tenant_rejection(state, &rej);
            send_quota_rejection(&mut stream, state, &req, &rej);
            return;
        }

        // 1b-2. REST API: GET /api/v1/usage (per-tenant/per-workflow auditable metering & quota status)
        if req.method == "GET" && req.path == "/api/v1/usage" {
            if let Err((st, msg)) = authorize_scope(caller.role, &caller.scopes, SCOPE_USAGE_READ) {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let period = match req.query.get("period").map(|s| s.trim()) {
                Some(p) if !p.is_empty() => {
                    if !is_valid_period_ym(p) {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            "invalid 'period' query parameter (expected YYYY-MM)",
                        );
                        return;
                    }
                    p.to_string()
                }
                _ => state.metering.current_period(),
            };
            let stored_res = match state.storage.lock() {
                Ok(guard) => guard.get_tenant_usage(&caller.tenant_id, &period),
                Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
            };
            match stored_res {
                Ok(stored) => {
                    let report =
                        state
                            .metering
                            .build_usage_report(&caller.tenant_id, &period, stored);
                    let body = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
                    send_api_json(&mut stream, state, &req, 200, &body);
                }
                Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
            }
            return;
        }

        // 1b-3. REST API: GET /api/v1/traces & GET /api/v1/traces/{trace_id} (OTLP/JSON resourceSpans)
        if req.method == "GET"
            && (req.path == "/api/v1/traces" || req.path.starts_with("/api/v1/traces/"))
        {
            if let Err((st, msg)) =
                authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_READ)
            {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let all = state.trace_collector.all_spans();
            let enforce_tenant = !state.tenant_tokens.is_empty() || !state.api_keys.is_empty();
            let allowed_trace_ids: BTreeSet<String> = if enforce_tenant {
                all.iter()
                    .filter(|s| {
                        matches!(
                            s.attributes.get("n8n.tenant.id"),
                            Some(OtlpAnyValue::String(tid)) if tid == &caller.tenant_id
                        )
                    })
                    .map(|s| s.trace_id.clone())
                    .collect()
            } else {
                all.iter().map(|s| s.trace_id.clone()).collect()
            };
            let filter_tid = req
                .path
                .strip_prefix("/api/v1/traces/")
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(target_tid) = filter_tid {
                if !allowed_trace_ids.contains(target_tid) {
                    send_api_error(&mut stream, state, &req, 404, "trace not found");
                    return;
                }
                let payload = state.trace_collector.export_otlp_for_trace(target_tid);
                let body = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
                send_api_json(&mut stream, state, &req, 200, &body);
                return;
            }
            let filtered_collector = TraceCollector::new("n8n-rs-server");
            let empty_creds = BTreeMap::new();
            for sp in all {
                if allowed_trace_ids.contains(&sp.trace_id) {
                    filtered_collector.record_span(sp, &empty_creds, None);
                }
            }
            let payload = filtered_collector.export_otlp_json();
            let body = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
            send_api_json(&mut stream, state, &req, 200, &body);
            return;
        }

        // 1c. REST API: GET /api/v1/schedules
        if req.method == "GET" && req.path == "/api/v1/schedules" {
            if let Err((st, msg)) =
                authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_READ)
            {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let scheds_snapshot = state
                .schedules
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let tenant_scheds: Vec<RegisteredSchedule> = scheds_snapshot
                .into_iter()
                .filter(|s| s.tenant_id == caller.tenant_id)
                .collect();
            let body = json!({"data": tenant_scheds}).to_string();
            send_api_json(&mut stream, state, &req, 200, &body);
            return;
        }

        // 1c-2. REST API: GET /api/v1/resilience (circuit breaker & bulkhead telemetry)
        if req.method == "GET" && req.path == "/api/v1/resilience" {
            if let Err((st, msg)) =
                authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_READ)
            {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let snap = state.resilience.snapshot();
            let body = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into());
            send_api_json(&mut stream, state, &req, 200, &body);
            return;
        }

        // 1c-3. REST API: POST /api/v1/audit (live tenant-scoped security & risk audit report)
        if req.method == "POST" && req.path == "/api/v1/audit" {
            if let Err((st, msg)) = authorize_scope(caller.role, &caller.scopes, SCOPE_AUDIT_READ) {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let body_text = String::from_utf8_lossy(&req.body_bytes);
            let audit_req: AuditRequest = if body_text.trim().is_empty() {
                AuditRequest::default()
            } else {
                match serde_json::from_str(&body_text) {
                    Ok(v) => v,
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid JSON: {e}"),
                        );
                        return;
                    }
                }
            };
            let tenant_wfs: BTreeMap<String, Workflow> = state
                .workflows
                .lock()
                .map(|g| {
                    g.iter()
                        .filter(|((tid, _), _)| tid == &caller.tenant_id)
                        .map(|((_, id), wf)| (id.clone(), wf.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let audit_data = match state.storage.lock() {
                Ok(guard) => {
                    let stored_wfs = guard
                        .list_workflows_for_tenant(&caller.tenant_id)
                        .unwrap_or_default();
                    let cred_summaries = guard
                        .list_credential_summaries_for_tenant(&caller.tenant_id)
                        .unwrap_or_default();
                    let execs = guard
                        .list_executions_for_tenant(&caller.tenant_id, None, 1000)
                        .unwrap_or_default();
                    let dlq = guard
                        .list_dead_letters_for_tenant(&caller.tenant_id, None, None, 1000)
                        .unwrap_or_default();
                    Ok((stored_wfs, cred_summaries, execs, dlq))
                }
                Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
            };
            match audit_data {
                Ok((stored_wfs, cred_summaries, execs, dlq)) => {
                    let now_utc = state
                        .now_override_unix
                        .lock()
                        .ok()
                        .and_then(|g| *g)
                        .and_then(|ts| DateTime::from_timestamp(ts, 0))
                        .unwrap_or_else(Utc::now);
                    let report = build_live_audit_report(
                        &caller.tenant_id,
                        &tenant_wfs,
                        &stored_wfs,
                        &cred_summaries,
                        &execs,
                        &dlq,
                        current_cipher(state).is_some(),
                        &audit_req.additional_options,
                        now_utc,
                    );
                    let body = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
                    send_api_json(&mut stream, state, &req, 200, &body);
                }
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 500, &e.to_string());
                }
            }
            return;
        }

        // 1d. REST API: GET/POST /api/v1/credentials & DELETE /api/v1/credentials/{id} (never returns plaintext secrets!)
        if req.path == "/api/v1/credentials" {
            if req.method == "GET" {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_CREDENTIAL_READ)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let limit = match parse_limit_param(&req.query) {
                    Ok(l) => l,
                    Err(e) => {
                        send_api_error(&mut stream, state, &req, 400, &e.to_string());
                        return;
                    }
                };
                let cursor = req.query.get("cursor").map(String::as_str);
                let type_filter = req.query.get("type").map(String::as_str);
                let res = match state.storage.lock() {
                    Ok(guard) => guard.list_credential_summaries_for_tenant(&caller.tenant_id),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match res {
                    Ok(list) => {
                        let items: Vec<Value> = list
                            .iter()
                            .filter(|c| type_filter.map(|tf| c.cred_type == tf).unwrap_or(true))
                            .map(format_credential_summary_v1)
                            .collect();
                        match paginate_items(items, limit, cursor) {
                            Ok(page) => {
                                let body =
                                    serde_json::to_string(&page).unwrap_or_else(|_| "{}".into());
                                send_api_json(&mut stream, state, &req, 200, &body);
                            }
                            Err(e) => {
                                send_api_error(&mut stream, state, &req, 400, &e.to_string());
                            }
                        }
                    }
                    Err(e) => {
                        send_api_error(&mut stream, state, &req, 500, &e.to_string());
                    }
                }
                return;
            }
            if req.method == "POST" {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_CREDENTIAL_WRITE)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let Some(cipher) = current_cipher(state) else {
                    send_api_error(
                        &mut stream,
                        state,
                        &req,
                        500,
                        "server has no encryption_key configured",
                    );
                    return;
                };
                let body_text = String::from_utf8_lossy(&req.body_bytes);
                let parsed: Value = match serde_json::from_str(&body_text) {
                    Ok(v) => v,
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid JSON: {e}"),
                        );
                        return;
                    }
                };
                let explicit_id = parsed
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let id = explicit_id.unwrap_or_else(Storage::generate_credential_id);
                let name = parsed
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let cred_type = parsed
                    .get("type")
                    .or_else(|| parsed.get("cred_type"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let data = parsed.get("data").cloned().unwrap_or(Value::Null);
                if name.is_empty() || cred_type.is_empty() || data.is_null() {
                    send_api_error(
                        &mut stream,
                        state,
                        &req,
                        400,
                        "credential requires name, type, and data",
                    );
                    return;
                }
                let save_res = match state.storage.lock() {
                    Ok(guard) => guard.save_credential_for_tenant(
                        &caller.tenant_id,
                        &cipher,
                        &id,
                        name,
                        cred_type,
                        &data,
                    ),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match save_res {
                    Ok(()) => {
                        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                        let body = json!({
                            "id": id,
                            "name": name,
                            "type": cred_type,
                            "tenantId": caller.tenant_id,
                            "createdAt": now,
                            "updatedAt": now,
                            "stored": true,
                        })
                        .to_string();
                        send_api_json(&mut stream, state, &req, 201, &body);
                    }
                    Err(e) => {
                        send_api_error(&mut stream, state, &req, 500, &e.to_string());
                    }
                }
                return;
            }
        }

        // 1e. REST API: POST /api/v1/secrets/rotate (zero-downtime atomic SQLite envelope key rotation)
        if req.method == "POST" && req.path == "/api/v1/secrets/rotate" {
            if let Err((st, msg)) =
                authorize_scope(caller.role, &caller.scopes, SCOPE_CREDENTIAL_WRITE)
            {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let body_text = String::from_utf8_lossy(&req.body_bytes);
            let parsed: Value = match serde_json::from_str(&body_text) {
                Ok(v) => v,
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 400, &format!("invalid JSON: {e}"));
                    return;
                }
            };
            let old_key = parsed.get("oldKey").and_then(Value::as_str).unwrap_or("");
            let new_key = parsed.get("newKey").and_then(Value::as_str).unwrap_or("");
            if old_key.is_empty() || new_key.is_empty() {
                send_api_error(
                    &mut stream,
                    state,
                    &req,
                    400,
                    "both 'oldKey' and 'newKey' must be non-empty",
                );
                return;
            }
            match rotate_server_encryption_key(state, old_key, new_key) {
                Ok(report) => {
                    let body = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
                    send_api_json(&mut stream, state, &req, 200, &body);
                }
                Err(EngineError::Crypto(msg)) => {
                    send_api_error(&mut stream, state, &req, 400, &msg);
                }
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 500, &e.to_string());
                }
            }
            return;
        }

        // 1f. REST API: POST /api/v1/schedules/next (DST-aware next-N + misfire calculator)
        if req.method == "POST" && req.path == "/api/v1/schedules/next" {
            if let Err((st, msg)) =
                authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_READ)
            {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let body_text = String::from_utf8_lossy(&req.body_bytes);
            let parsed: Value = match serde_json::from_str(&body_text) {
                Ok(v) => v,
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 400, &format!("invalid JSON: {e}"));
                    return;
                }
            };
            let cron_expr = parsed
                .get("cron")
                .or_else(|| parsed.get("cronExpression"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let tz_spec = parsed
                .get("timezone")
                .and_then(Value::as_str)
                .unwrap_or("UTC");
            let count = parsed
                .get("count")
                .and_then(Value::as_u64)
                .unwrap_or(5)
                .min(100) as usize;
            let from_dt = match parsed.get("from").and_then(Value::as_str) {
                Some(s) => match chrono::DateTime::parse_from_rfc3339(s) {
                    Ok(dt) => dt.with_timezone(&Utc),
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid 'from' timestamp: {e}"),
                        );
                        return;
                    }
                },
                None => Utc::now(),
            };
            let sched = match CronSchedule::parse(cron_expr) {
                Ok(s) => s,
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 400, &e.to_string());
                    return;
                }
            };
            let tz = match ScheduleTimezone::parse(tz_spec) {
                Ok(t) => t,
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 400, &e.to_string());
                    return;
                }
            };
            let occurrences = match sched.next_n(from_dt, count, &tz) {
                Ok(v) => v,
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 400, &e.to_string());
                    return;
                }
            };
            let misfire = if let Some(lr_str) = parsed.get("lastRun").and_then(Value::as_str) {
                let lr_dt = match chrono::DateTime::parse_from_rfc3339(lr_str) {
                    Ok(dt) => dt.with_timezone(&Utc),
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid 'lastRun' timestamp: {e}"),
                        );
                        return;
                    }
                };
                let pol_name = parsed
                    .get("misfirePolicy")
                    .and_then(Value::as_str)
                    .unwrap_or("skip");
                let max_cu = parsed
                    .get("maxCatchUp")
                    .and_then(Value::as_u64)
                    .map(|v| v as usize);
                let pol = match MisfirePolicy::parse(pol_name, max_cu) {
                    Ok(p) => p,
                    Err(e) => {
                        send_api_error(&mut stream, state, &req, 400, &e.to_string());
                        return;
                    }
                };
                match sched.evaluate_misfire_window(&tz, lr_dt, from_dt, pol) {
                    Ok(dec) => Some(dec),
                    Err(e) => {
                        send_api_error(&mut stream, state, &req, 400, &e.to_string());
                        return;
                    }
                }
            } else {
                None
            };
            let body = json!({
                "cron": sched.expression(),
                "timezone": tz.name(),
                "from": from_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                "occurrences": occurrences,
                "misfire": misfire,
            })
            .to_string();
            send_api_json(&mut stream, state, &req, 200, &body);
            return;
        }

        // 1g. REST API: Captured Webhook Inspector & Replay (`/api/v1/webhooks/captures`)
        if req.method == "GET" && req.path == "/api/v1/webhooks/captures" {
            if let Err((st, msg)) =
                authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_READ)
            {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let limit = match parse_limit_param(&req.query) {
                Ok(l) => l,
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 400, &e.to_string());
                    return;
                }
            };
            let cursor = req.query.get("cursor").map(String::as_str);
            let wf_filter = req.query.get("workflowId").map(String::as_str);
            let rows_res = match state.storage.lock() {
                Ok(guard) => {
                    guard.list_captured_webhooks_for_tenant(&caller.tenant_id, wf_filter, 1000)
                }
                Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
            };
            match rows_res {
                Ok(rows) => match paginate_items(rows, limit, cursor) {
                    Ok(page) => {
                        let body = serde_json::to_string(&page).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Err(e) => send_api_error(&mut stream, state, &req, 400, &e.to_string()),
                },
                Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
            }
            return;
        }

        if let Some(rest) = req.path.strip_prefix("/api/v1/webhooks/captures/") {
            if req.method == "POST" {
                if let Some(cap_id) = rest.strip_suffix("/replay") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let cap_id = cap_id.trim_matches('/');
                    let body_text = String::from_utf8_lossy(&req.body_bytes);
                    let parsed_req: Value = if body_text.trim().is_empty() {
                        json!({})
                    } else {
                        serde_json::from_str(&body_text).unwrap_or_else(|_| json!({}))
                    };
                    let dry_run = parsed_req
                        .get("dryRun")
                        .or_else(|| parsed_req.get("dry_run"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    match replay_server_captured_webhook(state, &caller.tenant_id, cap_id, dry_run)
                    {
                        Ok(outcome) => {
                            let body =
                                serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".into());
                            let mut hdrs = BTreeMap::new();
                            if let Some(ref eid) = outcome.execution_id {
                                hdrs.insert("X-Execution-Id".to_string(), eid.clone());
                            }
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
                        Err(EngineError::InvalidInput(msg)) => {
                            send_api_error(&mut stream, state, &req, 404, &msg);
                        }
                        Err(EngineError::Server(msg)) if msg.starts_with("429:") => {
                            let mut hdrs = BTreeMap::new();
                            hdrs.insert("Retry-After".to_string(), "1".to_string());
                            let body = json!({
                                "error": "Too Many Requests",
                                "reason": msg.trim_start_matches("429:").trim(),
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
                        }
                        Err(e) => {
                            send_api_error(&mut stream, state, &req, 500, &e.to_string());
                        }
                    }
                    return;
                }
            }
            if req.method == "GET" && !rest.contains('/') {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_READ)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let cap_id = rest.trim_matches('/');
                let row_res = match state.storage.lock() {
                    Ok(guard) => guard.get_captured_webhook_for_tenant(&caller.tenant_id, cap_id),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match row_res {
                    Ok(Some(rec)) => {
                        let body = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Ok(None) => send_api_error(
                        &mut stream,
                        state,
                        &req,
                        404,
                        &format!("captured webhook '{cap_id}' not found"),
                    ),
                    Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                }
                return;
            }
        }

        if let Some(cred_id) = req.path.strip_prefix("/api/v1/credentials/") {
            let cred_id = cred_id.trim_matches('/');
            if req.method == "DELETE" && !cred_id.is_empty() {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_CREDENTIAL_WRITE)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let del_res = match state.storage.lock() {
                    Ok(guard) => guard.delete_credential_for_tenant(&caller.tenant_id, cred_id),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match del_res {
                    Ok(Some(summary)) => {
                        let mut val = format_credential_summary_v1(&summary);
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("deleted".to_string(), Value::Bool(true));
                        }
                        let body = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Ok(None) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("credential '{cred_id}' not found"),
                        );
                    }
                    Err(e) => {
                        send_api_error(&mut stream, state, &req, 500, &e.to_string());
                    }
                }
                return;
            }
        }

        // 1e. REST API: GET/POST /api/v1/tags & GET/PUT/DELETE /api/v1/tags/{id}
        if req.path == "/api/v1/tags" {
            if req.method == "GET" {
                if let Err((st, msg)) = authorize_scope(caller.role, &caller.scopes, SCOPE_TAG_READ)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let limit = match parse_limit_param(&req.query) {
                    Ok(l) => l,
                    Err(e) => {
                        send_api_error(&mut stream, state, &req, 400, &e.to_string());
                        return;
                    }
                };
                let cursor = req.query.get("cursor").map(String::as_str);
                let tags_res = match state.storage.lock() {
                    Ok(guard) => guard.list_tags_for_tenant(&caller.tenant_id),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match tags_res {
                    Ok(tags) => match paginate_items(tags, limit, cursor) {
                        Ok(page) => {
                            let body = serde_json::to_string(&page).unwrap_or_else(|_| "{}".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Err(e) => send_api_error(&mut stream, state, &req, 400, &e.to_string()),
                    },
                    Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                }
                return;
            }
            if req.method == "POST" {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_TAG_WRITE)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let body_text = String::from_utf8_lossy(&req.body_bytes);
                let parsed: Value = match serde_json::from_str(&body_text) {
                    Ok(v) => v,
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid JSON: {e}"),
                        );
                        return;
                    }
                };
                let name = parsed.get("name").and_then(Value::as_str).unwrap_or("");
                let explicit_id = parsed.get("id").and_then(Value::as_str);
                let res = match state.storage.lock() {
                    Ok(guard) => guard.create_tag_for_tenant(&caller.tenant_id, explicit_id, name),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match res {
                    Ok(tag) => {
                        let body = serde_json::to_string(&tag).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 201, &body);
                    }
                    Err(EngineError::InvalidInput(msg)) => {
                        let st = if msg.contains("already exists") {
                            409
                        } else {
                            400
                        };
                        send_api_error(&mut stream, state, &req, st, &msg);
                    }
                    Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                }
                return;
            }
        }

        if let Some(tag_id) = req.path.strip_prefix("/api/v1/tags/") {
            let tag_id = tag_id.trim_matches('/');
            if !tag_id.is_empty() {
                if req.method == "GET" {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_TAG_READ)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let res = match state.storage.lock() {
                        Ok(guard) => guard.get_tag_for_tenant(&caller.tenant_id, tag_id),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match res {
                        Ok(Some(tag)) => {
                            let body = serde_json::to_string(&tag).unwrap_or_else(|_| "{}".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Ok(None) => send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("tag '{tag_id}' not found"),
                        ),
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
                if req.method == "PUT" {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_TAG_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let body_text = String::from_utf8_lossy(&req.body_bytes);
                    let parsed: Value = match serde_json::from_str(&body_text) {
                        Ok(v) => v,
                        Err(e) => {
                            send_api_error(
                                &mut stream,
                                state,
                                &req,
                                400,
                                &format!("invalid JSON: {e}"),
                            );
                            return;
                        }
                    };
                    let name = parsed.get("name").and_then(Value::as_str).unwrap_or("");
                    let res = match state.storage.lock() {
                        Ok(guard) => guard.update_tag_for_tenant(&caller.tenant_id, tag_id, name),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match res {
                        Ok(Some(tag)) => {
                            let body = serde_json::to_string(&tag).unwrap_or_else(|_| "{}".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Ok(None) => send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("tag '{tag_id}' not found"),
                        ),
                        Err(EngineError::InvalidInput(msg)) => {
                            let st = if msg.contains("already exists") {
                                409
                            } else {
                                400
                            };
                            send_api_error(&mut stream, state, &req, st, &msg);
                        }
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
                if req.method == "DELETE" {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_TAG_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let res = match state.storage.lock() {
                        Ok(guard) => guard.delete_tag_for_tenant(&caller.tenant_id, tag_id),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match res {
                        Ok(Some(tag)) => {
                            let body = serde_json::to_string(&tag).unwrap_or_else(|_| "{}".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Ok(None) => send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("tag '{tag_id}' not found"),
                        ),
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
            }
        }

        // 2. REST API: GET /api/v1/workflows & POST /api/v1/workflows
        if req.path == "/api/v1/workflows" {
            if req.method == "GET" {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_READ)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let limit = match parse_limit_param(&req.query) {
                    Ok(l) => l,
                    Err(e) => {
                        send_api_error(&mut stream, state, &req, 400, &e.to_string());
                        return;
                    }
                };
                let cursor = req.query.get("cursor").map(String::as_str);
                let active_filter = req.query.get("active").and_then(|v| match v.as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => None,
                });
                let name_filter = req.query.get("name").map(|s| s.to_ascii_lowercase());
                let tag_filter: Vec<String> = req
                    .query
                    .get("tags")
                    .map(|s| {
                        s.split(',')
                            .map(|t| t.trim().to_string())
                            .filter(|t| !t.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();

                let wfs = state
                    .workflows
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let whs_all = state.webhooks.lock().map(|g| g.clone()).unwrap_or_default();
                let (wf_tags_map, wf_updated_map) = match state.storage.lock() {
                    Ok(guard) => {
                        let stored = guard
                            .list_workflows_for_tenant(&caller.tenant_id)
                            .unwrap_or_default();
                        let updated_map: BTreeMap<String, String> =
                            stored.into_iter().map(|r| (r.id, r.updated_at)).collect();
                        let mut tags_map = BTreeMap::new();
                        for (tid, id) in wfs.keys() {
                            if tid == &caller.tenant_id {
                                let t = guard
                                    .get_workflow_tags_for_tenant(&caller.tenant_id, id)
                                    .unwrap_or_default();
                                tags_map.insert(id.clone(), t);
                            }
                        }
                        (tags_map, updated_map)
                    }
                    Err(_) => (BTreeMap::new(), BTreeMap::new()),
                };

                let mut list: Vec<Value> = Vec::new();
                for ((tid, id), wf) in &wfs {
                    if tid != &caller.tenant_id {
                        continue;
                    }
                    if let Some(req_active) = active_filter {
                        if wf.active != req_active {
                            continue;
                        }
                    }
                    if let Some(ref nf) = name_filter {
                        if !wf.name.to_ascii_lowercase().contains(nf) {
                            continue;
                        }
                    }
                    let tags = wf_tags_map.get(id).cloned().unwrap_or_default();
                    if !tag_filter.is_empty() {
                        let matches_tags = tag_filter.iter().all(|wanted| {
                            tags.iter().any(|t| t.name == *wanted || t.id == *wanted)
                        });
                        if !matches_tags {
                            continue;
                        }
                    }
                    let whs: Vec<&RegisteredWebhook> = whs_all
                        .iter()
                        .filter(|w| w.tenant_id == caller.tenant_id && &w.workflow_id == id)
                        .collect();
                    list.push(format_workflow_v1(
                        id,
                        wf,
                        &tags,
                        &whs,
                        wf_updated_map.get(id).map(String::as_str),
                    ));
                }
                match paginate_items(list, limit, cursor) {
                    Ok(page) => {
                        let body = serde_json::to_string(&page).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Err(e) => send_api_error(&mut stream, state, &req, 400, &e.to_string()),
                }
                return;
            }
            if req.method == "POST" {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let body_text = String::from_utf8_lossy(&req.body_bytes);
                let parsed_req: Value = match serde_json::from_str(&body_text) {
                    Ok(v) => v,
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid workflow JSON: {e}"),
                        );
                        return;
                    }
                };
                let message = parsed_req
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let wf_val = parsed_req.get("workflow").cloned().unwrap_or(parsed_req);
                let mut wf: Workflow = match serde_json::from_value(wf_val) {
                    Ok(w) => w,
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid workflow schema: {e}"),
                        );
                        return;
                    }
                };
                let report = validate_workflow(&wf);
                if !report.valid {
                    send_api_error(&mut stream, state, &req, 422, &report.errors.join("; "));
                    return;
                }
                let rev_res = match state.storage.lock() {
                    Ok(guard) => guard.save_workflow_revision_for_tenant(
                        &caller.tenant_id,
                        &wf,
                        &caller.subject,
                        &message,
                    ),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match rev_res {
                    Ok(rev) => {
                        wf.id = Some(rev.workflow_id.clone());
                        sync_workflow_into_memory(state, &caller.tenant_id, &rev.workflow_id, &wf);
                        let mut resp_val = serde_json::to_value(&rev).unwrap_or_else(|_| json!({}));
                        if let Some(obj) = resp_val.as_object_mut() {
                            obj.insert("id".to_string(), Value::String(rev.workflow_id.clone()));
                            obj.insert("name".to_string(), Value::String(wf.name.clone()));
                            obj.insert("active".to_string(), Value::Bool(wf.active));
                            obj.insert(
                                "nodes".to_string(),
                                serde_json::to_value(&wf.nodes).unwrap_or(Value::Array(Vec::new())),
                            );
                            obj.insert(
                                "connections".to_string(),
                                serde_json::to_value(&wf.connections).unwrap_or_else(|_| json!({})),
                            );
                            obj.insert(
                                "settings".to_string(),
                                serde_json::to_value(&wf.settings).unwrap_or_else(|_| json!({})),
                            );
                            obj.insert("tags".to_string(), Value::Array(Vec::new()));
                            obj.insert(
                                "createdAt".to_string(),
                                Value::String(rev.created_at.clone()),
                            );
                            obj.insert(
                                "updatedAt".to_string(),
                                Value::String(rev.created_at.clone()),
                            );
                        }
                        let body = serde_json::to_string(&resp_val).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 201, &body);
                    }
                    Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                }
                return;
            }
        }

        // 3. REST API: /api/v1/workflows/:id[/history|/diff|/rollback]
        if let Some(rest) = req.path.strip_prefix("/api/v1/workflows/") {
            if req.method == "GET" {
                if let Some(wf_id) = rest.strip_suffix("/history") {
                    let wf_id = wf_id.trim_matches('/');
                    let limit = req
                        .query
                        .get("limit")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(50);
                    let res = match state.storage.lock() {
                        Ok(guard) => guard.list_workflow_revisions_for_tenant(
                            &caller.tenant_id,
                            wf_id,
                            limit,
                        ),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match res {
                        Ok(revs) if !revs.is_empty() => {
                            let body = json!({"data": revs}).to_string();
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
                        Ok(_) => {
                            let body = json!({"error": format!("workflow '{wf_id}' not found")})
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
                if let Some(wf_id) = rest.strip_suffix("/diff") {
                    let wf_id = wf_id.trim_matches('/');
                    let from_v = req.query.get("from").and_then(|s| s.parse::<u64>().ok());
                    let to_v = req.query.get("to").and_then(|s| s.parse::<u64>().ok());
                    let (Some(fv), Some(tv)) = (from_v, to_v) else {
                        let body =
                            json!({"error": "query parameters 'from' and 'to' are required"})
                                .to_string();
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
                    };
                    let res = match state.storage.lock() {
                        Ok(guard) => guard.diff_workflow_revisions_for_tenant(
                            &caller.tenant_id,
                            wf_id,
                            fv,
                            tv,
                        ),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match res {
                        Ok(diff) => {
                            let body = serde_json::to_string(&diff).unwrap_or_else(|_| "{}".into());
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
                if let Some(wf_id) = rest.strip_suffix("/canary") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_READ)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let rec_opt = state.canary.status(&caller.tenant_id, wf_id).or_else(|| {
                        state
                            .storage
                            .lock()
                            .ok()
                            .and_then(|g| {
                                g.get_canary_bundle_for_tenant(&caller.tenant_id, wf_id)
                                    .ok()
                                    .flatten()
                            })
                            .map(|b| b.record)
                    });
                    match rec_opt {
                        Some(rec) => {
                            let body = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        None => send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("no canary rollout configured for workflow '{wf_id}'"),
                        ),
                    }
                    return;
                }
                if let Some(wf_id) = rest.strip_suffix("/tags") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_READ)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let exists = state
                        .workflows
                        .lock()
                        .ok()
                        .map(|g| g.contains_key(&(caller.tenant_id.clone(), wf_id.to_string())))
                        .unwrap_or(false);
                    if !exists {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("workflow '{wf_id}' not found"),
                        );
                        return;
                    }
                    let res = match state.storage.lock() {
                        Ok(guard) => guard.get_workflow_tags_for_tenant(&caller.tenant_id, wf_id),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match res {
                        Ok(tags) => {
                            let body = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_READ)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let wf_id = rest.trim_matches('/');
                let wf_opt = state.workflows.lock().ok().and_then(|g| {
                    g.get(&(caller.tenant_id.clone(), wf_id.to_string()))
                        .cloned()
                });
                if let Some(wf) = wf_opt {
                    let whs_all = state.webhooks.lock().map(|g| g.clone()).unwrap_or_default();
                    let whs: Vec<&RegisteredWebhook> = whs_all
                        .iter()
                        .filter(|w| w.tenant_id == caller.tenant_id && w.workflow_id == wf_id)
                        .collect();
                    let (tags, updated_at) = match state.storage.lock() {
                        Ok(guard) => (
                            guard
                                .get_workflow_tags_for_tenant(&caller.tenant_id, wf_id)
                                .unwrap_or_default(),
                            guard
                                .get_workflow_for_tenant(&caller.tenant_id, wf_id)
                                .ok()
                                .flatten()
                                .map(|r| r.updated_at),
                        ),
                        Err(_) => (Vec::new(), None),
                    };
                    let val = format_workflow_v1(wf_id, &wf, &tags, &whs, updated_at.as_deref());
                    let body = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                    send_api_json(&mut stream, state, &req, 200, &body);
                } else {
                    send_api_error(
                        &mut stream,
                        state,
                        &req,
                        404,
                        &format!("workflow '{wf_id}' not found"),
                    );
                }
                return;
            }
            if req.method == "PUT" {
                if let Some(wf_id) = rest.strip_suffix("/tags") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let exists = state
                        .workflows
                        .lock()
                        .ok()
                        .map(|g| g.contains_key(&(caller.tenant_id.clone(), wf_id.to_string())))
                        .unwrap_or(false);
                    if !exists {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("workflow '{wf_id}' not found"),
                        );
                        return;
                    }
                    let body_text = String::from_utf8_lossy(&req.body_bytes);
                    let parsed: Value = match serde_json::from_str(&body_text) {
                        Ok(v) => v,
                        Err(e) => {
                            send_api_error(
                                &mut stream,
                                state,
                                &req,
                                400,
                                &format!("invalid JSON: {e}"),
                            );
                            return;
                        }
                    };
                    let raw_arr = parsed
                        .as_array()
                        .or_else(|| parsed.get("tags").and_then(Value::as_array));
                    let Some(arr) = raw_arr else {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            "expected JSON array of tag objects `[{\"id\": \"...\"}]`",
                        );
                        return;
                    };
                    let mut tag_ids = Vec::with_capacity(arr.len());
                    for entry in arr {
                        if let Some(id_str) = entry
                            .as_str()
                            .or_else(|| entry.get("id").and_then(Value::as_str))
                        {
                            tag_ids.push(id_str.to_string());
                        } else {
                            send_api_error(
                                &mut stream,
                                state,
                                &req,
                                400,
                                "each tag entry must contain a string 'id'",
                            );
                            return;
                        }
                    }
                    let res = match state.storage.lock() {
                        Ok(guard) => {
                            guard.set_workflow_tags_for_tenant(&caller.tenant_id, wf_id, &tag_ids)
                        }
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match res {
                        Ok(tags) => {
                            let body = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let st = if msg.contains("not found") { 404 } else { 500 };
                            send_api_error(&mut stream, state, &req, st, &msg);
                        }
                    }
                    return;
                }
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let wf_id = rest.trim_matches('/');
                let exists = state
                    .workflows
                    .lock()
                    .ok()
                    .map(|g| g.contains_key(&(caller.tenant_id.clone(), wf_id.to_string())))
                    .unwrap_or(false);
                if !exists {
                    send_api_error(
                        &mut stream,
                        state,
                        &req,
                        404,
                        &format!("workflow '{wf_id}' not found"),
                    );
                    return;
                }
                let body_text = String::from_utf8_lossy(&req.body_bytes);
                let parsed_req: Value = match serde_json::from_str(&body_text) {
                    Ok(v) => v,
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid workflow JSON: {e}"),
                        );
                        return;
                    }
                };
                let message = parsed_req
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("api update")
                    .to_string();
                let wf_val = parsed_req.get("workflow").cloned().unwrap_or(parsed_req);
                let mut wf: Workflow = match serde_json::from_value(wf_val) {
                    Ok(w) => w,
                    Err(e) => {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            400,
                            &format!("invalid workflow schema: {e}"),
                        );
                        return;
                    }
                };
                wf.id = Some(wf_id.to_string());
                let report = validate_workflow(&wf);
                if !report.valid {
                    send_api_error(&mut stream, state, &req, 422, &report.errors.join("; "));
                    return;
                }
                let save_res = match state.storage.lock() {
                    Ok(guard) => (|| {
                        let rev = guard.save_workflow_revision_for_tenant(
                            &caller.tenant_id,
                            &wf,
                            &caller.subject,
                            &message,
                        )?;
                        let tags = guard
                            .get_workflow_tags_for_tenant(&caller.tenant_id, wf_id)
                            .unwrap_or_default();
                        Ok((rev, tags))
                    })(),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match save_res {
                    Ok((rev, tags)) => {
                        sync_workflow_into_memory_with_activation(
                            state,
                            &caller.tenant_id,
                            wf_id,
                            &wf,
                            false,
                        );
                        let whs_all = state.webhooks.lock().map(|g| g.clone()).unwrap_or_default();
                        let whs: Vec<&RegisteredWebhook> = whs_all
                            .iter()
                            .filter(|w| w.tenant_id == caller.tenant_id && w.workflow_id == wf_id)
                            .collect();
                        let mut val =
                            format_workflow_v1(wf_id, &wf, &tags, &whs, Some(&rev.created_at));
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("version".to_string(), json!(rev.version));
                            obj.insert("sha256".to_string(), Value::String(rev.sha256));
                        }
                        let body = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                }
                return;
            }
            if req.method == "DELETE" {
                if let Some(wf_id) = rest.strip_suffix("/canary") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let mem_removed = state.canary.remove(&caller.tenant_id, wf_id).is_some();
                    let db_removed = state
                        .storage
                        .lock()
                        .ok()
                        .and_then(|g| g.delete_canary_for_tenant(&caller.tenant_id, wf_id).ok())
                        .unwrap_or(false);
                    if mem_removed || db_removed {
                        state
                            .metrics
                            .set_canary_weight_pct(&caller.tenant_id, wf_id, 0);
                        let body = json!({
                            "workflowId": wf_id,
                            "deleted": true,
                        })
                        .to_string();
                        send_api_json(&mut stream, state, &req, 200, &body);
                    } else {
                        send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("no canary rollout configured for workflow '{wf_id}'"),
                        );
                    }
                    return;
                }
            }
            if req.method == "DELETE" && !rest.contains('/') {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let wf_id = rest.trim_matches('/');
                let del_res = match state.storage.lock() {
                    Ok(guard) => guard.delete_workflow_for_tenant(&caller.tenant_id, wf_id),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match del_res {
                    Ok(Some(rec)) => {
                        remove_workflow_from_memory(state, &caller.tenant_id, wf_id);
                        let body = json!({
                            "id": rec.id,
                            "name": rec.name,
                            "active": rec.active,
                            "deleted": true,
                        })
                        .to_string();
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Ok(None) => send_api_error(
                        &mut stream,
                        state,
                        &req,
                        404,
                        &format!("workflow '{wf_id}' not found"),
                    ),
                    Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                }
                return;
            }
            if req.method == "POST" {
                if let Some(wf_id) = rest.strip_suffix("/canary/promote") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let prom_res = match state.storage.lock() {
                        Ok(guard) => guard.promote_canary_for_tenant(
                            &caller.tenant_id,
                            wf_id,
                            &caller.subject,
                        ),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match prom_res {
                        Ok((mut bundle, promoted_wf)) => {
                            if let Ok((mem_bundle, _)) =
                                state.canary.promote(&caller.tenant_id, wf_id)
                            {
                                bundle.record.stable_stats = mem_bundle.record.stable_stats;
                                bundle.record.canary_stats = mem_bundle.record.canary_stats;
                                bundle.stable_samples = mem_bundle.stable_samples;
                                bundle.canary_samples = mem_bundle.canary_samples;
                                if let Ok(guard) = state.storage.lock() {
                                    let _ = guard.save_canary_bundle(&bundle);
                                }
                            } else {
                                let _ = state.canary.restore_bundle(
                                    bundle.clone(),
                                    Some(promoted_wf.clone()),
                                    Some(promoted_wf.clone()),
                                );
                            }
                            sync_workflow_into_memory(
                                state,
                                &caller.tenant_id,
                                wf_id,
                                &promoted_wf,
                            );
                            state
                                .metrics
                                .set_canary_weight_pct(&caller.tenant_id, wf_id, 0);
                            let body = serde_json::to_string(&bundle.record)
                                .unwrap_or_else(|_| "{}".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Err(EngineError::InvalidInput(msg)) => {
                            send_api_error(&mut stream, state, &req, 404, &msg);
                        }
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
                if let Some(wf_id) = rest.strip_suffix("/canary/rollback") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let body_text = String::from_utf8_lossy(&req.body_bytes);
                    let parsed_req: Value = if body_text.trim().is_empty() {
                        json!({})
                    } else {
                        serde_json::from_str(&body_text).unwrap_or_else(|_| json!({}))
                    };
                    let reason = parsed_req
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("manual rollback");
                    let rb_res = match state.storage.lock() {
                        Ok(guard) => guard.rollback_canary_for_tenant(
                            &caller.tenant_id,
                            wf_id,
                            &caller.subject,
                            reason,
                            false,
                        ),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match rb_res {
                        Ok((mut bundle, stable_wf)) => {
                            if let Ok((mem_bundle, _)) =
                                state.canary.rollback(&caller.tenant_id, wf_id, reason)
                            {
                                bundle.record.stable_stats = mem_bundle.record.stable_stats;
                                bundle.record.canary_stats = mem_bundle.record.canary_stats;
                                bundle.stable_samples = mem_bundle.stable_samples;
                                bundle.canary_samples = mem_bundle.canary_samples;
                                if let Ok(guard) = state.storage.lock() {
                                    let _ = guard.save_canary_bundle(&bundle);
                                }
                            }
                            sync_workflow_into_memory(state, &caller.tenant_id, wf_id, &stable_wf);
                            state.metrics.record_canary_rollback(
                                &caller.tenant_id,
                                wf_id,
                                "manual",
                            );
                            state
                                .metrics
                                .set_canary_weight_pct(&caller.tenant_id, wf_id, 0);
                            let body = serde_json::to_string(&bundle.record)
                                .unwrap_or_else(|_| "{}".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Err(EngineError::InvalidInput(msg)) => {
                            send_api_error(&mut stream, state, &req, 404, &msg);
                        }
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
                if let Some(wf_id) = rest.strip_suffix("/canary") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let body_text = String::from_utf8_lossy(&req.body_bytes);
                    let parsed_req: Value = match serde_json::from_str(&body_text) {
                        Ok(v) => v,
                        Err(e) => {
                            send_api_error(
                                &mut stream,
                                state,
                                &req,
                                400,
                                &format!("invalid canary JSON: {e}"),
                            );
                            return;
                        }
                    };
                    let weight_u64 = match parsed_req
                        .get("weightPct")
                        .or_else(|| parsed_req.get("weight_pct"))
                        .and_then(Value::as_u64)
                    {
                        Some(w) if w <= 100 => w as u8,
                        Some(w) => {
                            send_api_error(
                                &mut stream,
                                state,
                                &req,
                                400,
                                &format!("canary weight_pct ({w}) must be between 0 and 100"),
                            );
                            return;
                        }
                        None => {
                            send_api_error(
                                &mut stream,
                                state,
                                &req,
                                400,
                                "canary request requires integer 'weight_pct' / 'weightPct' (0..100)",
                            );
                            return;
                        }
                    };
                    let max_error_rate_pct = parsed_req
                        .get("maxErrorRatePct")
                        .or_else(|| parsed_req.get("max_error_rate_pct"))
                        .and_then(Value::as_f64)
                        .unwrap_or(DEFAULT_CANARY_MAX_ERROR_RATE_PCT);
                    let min_samples = parsed_req
                        .get("minSamples")
                        .or_else(|| parsed_req.get("min_samples"))
                        .and_then(Value::as_u64)
                        .unwrap_or(DEFAULT_CANARY_MIN_SAMPLES);
                    let window_size = parsed_req
                        .get("windowSize")
                        .or_else(|| parsed_req.get("window_size"))
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                        .unwrap_or(DEFAULT_CANARY_WINDOW_SIZE);
                    let max_p95_latency_us = parsed_req
                        .get("maxP95LatencyUs")
                        .or_else(|| parsed_req.get("max_p95_latency_us"))
                        .and_then(Value::as_u64);
                    let auto_rollback = parsed_req
                        .get("autoRollback")
                        .or_else(|| parsed_req.get("auto_rollback"))
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let inline_canary_wf: Option<Workflow> = match parsed_req
                        .get("canaryWorkflow")
                        .or_else(|| parsed_req.get("canary_workflow"))
                    {
                        Some(wf_val) => match serde_json::from_value::<Workflow>(wf_val.clone()) {
                            Ok(mut w) => {
                                w.id = Some(wf_id.to_string());
                                let vrep = validate_workflow(&w);
                                if !vrep.valid {
                                    send_api_error(
                                        &mut stream,
                                        state,
                                        &req,
                                        422,
                                        &vrep.errors.join("; "),
                                    );
                                    return;
                                }
                                Some(w)
                            }
                            Err(e) => {
                                send_api_error(
                                    &mut stream,
                                    state,
                                    &req,
                                    400,
                                    &format!("invalid canaryWorkflow schema: {e}"),
                                );
                                return;
                            }
                        },
                        None => None,
                    };
                    let req_stable_v = parsed_req
                        .get("stableVersion")
                        .or_else(|| parsed_req.get("stable_version"))
                        .and_then(Value::as_u64);
                    let req_canary_v = parsed_req
                        .get("canaryVersion")
                        .or_else(|| parsed_req.get("canary_version"))
                        .and_then(Value::as_u64);
                    let message = parsed_req
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("canary rollout candidate");

                    let cfg_res: Result<(CanaryPolicyConfig, Workflow, Workflow), (u16, String)> =
                        match state.storage.lock() {
                            Ok(guard) => (|| {
                                let revs = guard
                                    .list_workflow_revisions_for_tenant(
                                        &caller.tenant_id,
                                        wf_id,
                                        50,
                                    )
                                    .map_err(|e| (500, e.to_string()))?;
                                if revs.is_empty() {
                                    return Err((404, format!("workflow '{wf_id}' not found")));
                                }
                                let (stable_ver, canary_ver) = if let Some(ref cand_wf) =
                                    inline_canary_wf
                                {
                                    let sv = req_stable_v.unwrap_or_else(|| {
                                        revs.first().map(|r| r.version).unwrap_or(1)
                                    });
                                    let cand_rev = guard
                                        .save_canary_candidate_revision_for_tenant(
                                            &caller.tenant_id,
                                            wf_id,
                                            cand_wf,
                                            &caller.subject,
                                            message,
                                        )
                                        .map_err(|e| (400, e.to_string()))?;
                                    (sv, cand_rev.version)
                                } else {
                                    let cv = req_canary_v.ok_or_else(|| {
                                        (
                                            400,
                                            "canary request requires 'canary_version'/'canaryVersion' or inline 'canaryWorkflow'".to_string(),
                                        )
                                    })?;
                                    let sv = req_stable_v.unwrap_or_else(|| {
                                        revs.iter()
                                            .find(|r| r.version != cv)
                                            .map(|r| r.version)
                                            .unwrap_or_else(|| cv.saturating_sub(1).max(1))
                                    });
                                    (sv, cv)
                                };

                                let policy = CanaryPolicyConfig {
                                    stable_version: stable_ver,
                                    canary_version: canary_ver,
                                    weight_pct: weight_u64,
                                    max_error_rate_pct,
                                    min_samples,
                                    window_size,
                                    max_p95_latency_us,
                                    auto_rollback,
                                }
                                .validate()
                                .map_err(|e| (400, e.to_string()))?;

                                let stable_rev = guard
                                    .get_workflow_revision_for_tenant(
                                        &caller.tenant_id,
                                        wf_id,
                                        policy.stable_version,
                                    )
                                    .map_err(|e| (500, e.to_string()))?
                                    .ok_or_else(|| {
                                        (
                                            404,
                                            format!(
                                                "workflow '{wf_id}' stable revision v{} not found",
                                                policy.stable_version
                                            ),
                                        )
                                    })?;
                                let canary_rev = guard
                                    .get_workflow_revision_for_tenant(
                                        &caller.tenant_id,
                                        wf_id,
                                        policy.canary_version,
                                    )
                                    .map_err(|e| (500, e.to_string()))?
                                    .ok_or_else(|| {
                                        (
                                            404,
                                            format!(
                                                "workflow '{wf_id}' canary revision v{} not found",
                                                policy.canary_version
                                            ),
                                        )
                                    })?;
                                let stable_wf = parse_workflow(&stable_rev.json)
                                    .map_err(|e| (500, e.to_string()))?;
                                let canary_wf = parse_workflow(&canary_rev.json)
                                    .map_err(|e| (500, e.to_string()))?;
                                let _ = guard.record_canary_audit_for_tenant(
                                    &caller.tenant_id,
                                    wf_id,
                                    "canary_configure",
                                    Some(policy.stable_version),
                                    policy.canary_version,
                                    &caller.subject,
                                    &format!(
                                        "weight={}%, max_error_rate={}%, min_samples={}",
                                        policy.weight_pct,
                                        policy.max_error_rate_pct,
                                        policy.min_samples
                                    ),
                                );
                                Ok((policy, stable_wf, canary_wf))
                            })(),
                            Err(_) => Err((500, "storage lock poisoned".to_string())),
                        };

                    match cfg_res {
                        Ok((policy, stable_wf, canary_wf)) => {
                            match state.canary.configure(
                                &caller.tenant_id,
                                wf_id,
                                &policy,
                                Some(stable_wf),
                                Some(canary_wf),
                            ) {
                                Ok(rec) => {
                                    if let Some(bundle) =
                                        state.canary.snapshot_bundle(&caller.tenant_id, wf_id)
                                    {
                                        if let Ok(guard) = state.storage.lock() {
                                            let _ = guard.save_canary_bundle(&bundle);
                                        }
                                    }
                                    state.metrics.set_canary_weight_pct(
                                        &caller.tenant_id,
                                        wf_id,
                                        rec.weight_pct,
                                    );
                                    let body =
                                        serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into());
                                    send_api_json(&mut stream, state, &req, 200, &body);
                                }
                                Err(e) => {
                                    send_api_error(&mut stream, state, &req, 400, &e.to_string())
                                }
                            }
                        }
                        Err((st, msg)) => send_api_error(&mut stream, state, &req, st, &msg),
                    }
                    return;
                }
                if let Some(wf_id) = rest.strip_suffix("/activate") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let act_res = match state.storage.lock() {
                        Ok(guard) => (|| {
                            let rec = guard.set_workflow_active_for_tenant(
                                &caller.tenant_id,
                                wf_id,
                                true,
                            )?;
                            let tags = guard
                                .get_workflow_tags_for_tenant(&caller.tenant_id, wf_id)
                                .unwrap_or_default();
                            Ok((rec, tags))
                        })(),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match act_res {
                        Ok((Some(rec), tags)) => {
                            let wf = parse_workflow(&rec.json).ok();
                            if let Some(ref parsed_wf) = wf {
                                sync_workflow_into_memory_with_activation(
                                    state,
                                    &caller.tenant_id,
                                    wf_id,
                                    parsed_wf,
                                    false,
                                );
                                let whs_all =
                                    state.webhooks.lock().map(|g| g.clone()).unwrap_or_default();
                                let whs: Vec<&RegisteredWebhook> = whs_all
                                    .iter()
                                    .filter(|w| {
                                        w.tenant_id == caller.tenant_id && w.workflow_id == wf_id
                                    })
                                    .collect();
                                let val = format_workflow_v1(
                                    wf_id,
                                    parsed_wf,
                                    &tags,
                                    &whs,
                                    Some(&rec.updated_at),
                                );
                                let body =
                                    serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                                send_api_json(&mut stream, state, &req, 200, &body);
                            } else {
                                let body = json!({
                                    "id": rec.id,
                                    "name": rec.name,
                                    "active": true,
                                    "updatedAt": rec.updated_at,
                                })
                                .to_string();
                                send_api_json(&mut stream, state, &req, 200, &body);
                            }
                        }
                        Ok((None, _)) => send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("workflow '{wf_id}' not found"),
                        ),
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
                if let Some(wf_id) = rest.strip_suffix("/deactivate") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_WORKFLOW_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let deact_res = match state.storage.lock() {
                        Ok(guard) => (|| {
                            let rec = guard.set_workflow_active_for_tenant(
                                &caller.tenant_id,
                                wf_id,
                                false,
                            )?;
                            let tags = guard
                                .get_workflow_tags_for_tenant(&caller.tenant_id, wf_id)
                                .unwrap_or_default();
                            Ok((rec, tags))
                        })(),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match deact_res {
                        Ok((Some(rec), tags)) => {
                            let wf = parse_workflow(&rec.json).ok();
                            if let Some(ref parsed_wf) = wf {
                                sync_workflow_into_memory_with_activation(
                                    state,
                                    &caller.tenant_id,
                                    wf_id,
                                    parsed_wf,
                                    false,
                                );
                                let val = format_workflow_v1(
                                    wf_id,
                                    parsed_wf,
                                    &tags,
                                    &[],
                                    Some(&rec.updated_at),
                                );
                                let body =
                                    serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                                send_api_json(&mut stream, state, &req, 200, &body);
                            } else {
                                let body = json!({
                                    "id": rec.id,
                                    "name": rec.name,
                                    "active": false,
                                    "updatedAt": rec.updated_at,
                                })
                                .to_string();
                                send_api_json(&mut stream, state, &req, 200, &body);
                            }
                        }
                        Ok((None, _)) => send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("workflow '{wf_id}' not found"),
                        ),
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
                if let Some(wf_id) = rest.strip_suffix("/rollback") {
                    if !caller.role.can_write() {
                        let body = json!({"error": "Forbidden: editor or admin role required"})
                            .to_string();
                        write_tracked_response(
                            &mut stream,
                            state,
                            &req.method,
                            &req.path,
                            403,
                            "application/json",
                            &BTreeMap::new(),
                            &body,
                        );
                        return;
                    }
                    let wf_id = wf_id.trim_matches('/');
                    let body_text = String::from_utf8_lossy(&req.body_bytes);
                    let parsed_req: Value =
                        serde_json::from_str(&body_text).unwrap_or_else(|_| json!({}));
                    let Some(target_v) = parsed_req
                        .get("version")
                        .or_else(|| parsed_req.get("to"))
                        .and_then(Value::as_u64)
                    else {
                        let body = json!({"error": "rollback requires numeric 'version' field"})
                            .to_string();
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
                    };
                    let reason = parsed_req
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let rb_res = match state.storage.lock() {
                        Ok(guard) => (|| {
                            let outcome = guard.rollback_workflow_for_tenant(
                                &caller.tenant_id,
                                wf_id,
                                target_v,
                                &caller.subject,
                                reason,
                            )?;
                            let restored = guard
                                .get_workflow_for_tenant(&caller.tenant_id, wf_id)?
                                .and_then(|rec| parse_workflow(&rec.json).ok());
                            Ok((outcome, restored))
                        })(),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match rb_res {
                        Ok((outcome, restored_wf)) => {
                            if let Some(wf) = restored_wf {
                                sync_workflow_into_memory(state, &caller.tenant_id, wf_id, &wf);
                            }
                            let body =
                                serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".into());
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
                            let msg = e.to_string();
                            let status = if msg.contains("not found") || msg.contains("no revision")
                            {
                                404
                            } else {
                                500
                            };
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

        // 4. REST API: GET /api/v1/executions (cursor paginated + workflowId/status/includeData filters)
        if req.method == "GET" && req.path == "/api/v1/executions" {
            if let Err((st, msg)) =
                authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_READ)
            {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let limit = match parse_limit_param(&req.query) {
                Ok(l) => l,
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 400, &e.to_string());
                    return;
                }
            };
            let cursor = req.query.get("cursor").map(String::as_str);
            let wf_filter = req.query.get("workflowId").map(String::as_str);
            let status_filter = req.query.get("status").map(String::as_str);
            let include_data = req
                .query
                .get("includeData")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true);
            let rows_res = match state.storage.lock() {
                Ok(guard) => guard.list_executions_filtered_for_tenant(
                    &caller.tenant_id,
                    wf_filter,
                    status_filter,
                    1000,
                ),
                Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
            };
            match rows_res {
                Ok(rows) => {
                    let items: Vec<Value> = rows
                        .iter()
                        .map(|r| format_execution_v1(r, include_data))
                        .collect();
                    match paginate_items(items, limit, cursor) {
                        Ok(page) => {
                            let body = serde_json::to_string(&page).unwrap_or_else(|_| "{}".into());
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Err(e) => send_api_error(&mut stream, state, &req, 400, &e.to_string()),
                    }
                }
                Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
            }
            return;
        }

        // 4b. REST API: GET /api/v1/executions/search?q=<query>&status=...&workflowId=...&limit=...
        if req.method == "GET" && req.path == "/api/v1/executions/search" {
            let q = req.query.get("q").map(String::as_str).unwrap_or("");
            let status_filter = req.query.get("status").map(String::as_str);
            let wf_filter = req.query.get("workflowId").map(String::as_str);
            let limit = req
                .query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let search_res = match state.storage.lock() {
                Ok(guard) => guard.search_executions_for_tenant(
                    &caller.tenant_id,
                    q,
                    status_filter,
                    wf_filter,
                    limit,
                ),
                Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
            };
            match search_res {
                Ok(hits) => {
                    let body =
                        json!({"data": hits, "query": q, "tenant": caller.tenant_id}).to_string();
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
                        400,
                        "application/json",
                        &BTreeMap::new(),
                        &body,
                    );
                }
            }
            return;
        }

        // 5. REST API: GET /api/v1/executions/:id/stream (SSE), GET/DELETE /api/v1/executions/:id & POST /api/v1/executions/:id/retry
        if let Some(rest) = req.path.strip_prefix("/api/v1/executions/") {
            if req.method == "GET" {
                if let Some(exec_id) = rest.strip_suffix("/stream") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_READ)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let exec_id = exec_id.trim_matches('/');
                    let last_event_id = req
                        .headers
                        .get("last-event-id")
                        .or_else(|| req.query.get("lastEventId"))
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                    handle_execution_sse_stream(
                        &mut stream,
                        state,
                        &req,
                        &caller.tenant_id,
                        exec_id,
                        last_event_id,
                    );
                    return;
                }
            }
            if req.method == "POST" {
                if let Some(exec_id) = rest.strip_suffix("/retry") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let exec_id = exec_id.trim_matches('/');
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
                    match retry_server_execution(
                        state,
                        &caller.tenant_id,
                        exec_id,
                        from_failed_node,
                    ) {
                        Ok(new_rec) => {
                            let val = format_execution_v1(&new_rec, true);
                            let body = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                            let mut hdrs = BTreeMap::new();
                            hdrs.insert("X-Execution-Id".to_string(), new_rec.id.clone());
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
                        Err((status, msg)) => {
                            send_api_error(&mut stream, state, &req, status, &msg);
                        }
                    }
                    return;
                }
            }
            if req.method == "DELETE" && !rest.contains('/') {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_WRITE)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let exec_id = rest.trim_matches('/');
                let del_res = match state.storage.lock() {
                    Ok(guard) => guard.delete_execution_for_tenant(&caller.tenant_id, exec_id),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match del_res {
                    Ok(Some(rec)) => {
                        let mut val = format_execution_v1(&rec, false);
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("deleted".to_string(), Value::Bool(true));
                        }
                        let body = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Ok(None) => send_api_error(
                        &mut stream,
                        state,
                        &req,
                        404,
                        &format!("execution '{exec_id}' not found"),
                    ),
                    Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                }
                return;
            }
            if req.method == "GET" && !rest.contains('/') {
                if let Err((st, msg)) =
                    authorize_scope(caller.role, &caller.scopes, SCOPE_EXECUTION_READ)
                {
                    send_api_error(&mut stream, state, &req, st, &msg);
                    return;
                }
                let exec_id = rest.trim_matches('/');
                let include_data = req
                    .query
                    .get("includeData")
                    .map(|v| v != "false" && v != "0")
                    .unwrap_or(true);
                let row_res = match state.storage.lock() {
                    Ok(guard) => guard.get_execution_for_tenant(&caller.tenant_id, exec_id),
                    Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                };
                match row_res {
                    Ok(Some(rec)) => {
                        let val = format_execution_v1(&rec, include_data);
                        let body = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Ok(None) => send_api_error(
                        &mut stream,
                        state,
                        &req,
                        404,
                        &format!("execution '{exec_id}' not found"),
                    ),
                    Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                }
                return;
            }
        }

        // 5a. REST API: Dead-Letter Queue (`GET /api/v1/dlq`, `GET/DELETE /api/v1/dlq/:id`, `POST /api/v1/dlq/:id/replay`)
        if req.method == "GET" && req.path == "/api/v1/dlq" {
            if let Err((st, msg)) = authorize_scope(caller.role, &caller.scopes, SCOPE_DLQ_READ) {
                send_api_error(&mut stream, state, &req, st, &msg);
                return;
            }
            let limit = match parse_limit_param(&req.query) {
                Ok(l) => l,
                Err(e) => {
                    send_api_error(&mut stream, state, &req, 400, &e.to_string());
                    return;
                }
            };
            let cursor = req.query.get("cursor").map(String::as_str);
            let status_filter = req.query.get("status").map(String::as_str);
            let wf_filter = req.query.get("workflowId").map(String::as_str);
            let rows_res = match state.storage.lock() {
                Ok(guard) => guard.list_dead_letters_for_tenant(
                    &caller.tenant_id,
                    status_filter,
                    wf_filter,
                    1000,
                ),
                Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
            };
            match rows_res {
                Ok(rows) => match paginate_items(rows, limit, cursor) {
                    Ok(page) => {
                        let body =
                            if page.next_cursor.is_none() && limit.is_none() && cursor.is_none() {
                                json!({"data": page.data}).to_string()
                            } else {
                                serde_json::to_string(&page).unwrap_or_else(|_| "{}".into())
                            };
                        send_api_json(&mut stream, state, &req, 200, &body);
                    }
                    Err(e) => send_api_error(&mut stream, state, &req, 400, &e.to_string()),
                },
                Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
            }
            return;
        }

        if req.method == "DELETE" {
            if let Some(dlq_id) = req.path.strip_prefix("/api/v1/dlq/") {
                let dlq_id = dlq_id.trim_matches('/');
                if !dlq_id.is_empty() && !dlq_id.contains('/') {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_DLQ_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
                    let del_res = match state.storage.lock() {
                        Ok(guard) => guard.purge_dead_letters_for_tenant(
                            &caller.tenant_id,
                            None,
                            None,
                            Some(dlq_id),
                        ),
                        Err(_) => Err(EngineError::Storage("storage lock poisoned".into())),
                    };
                    match del_res {
                        Ok(n) if n > 0 => {
                            let body = json!({
                                "id": dlq_id,
                                "purged": n,
                                "deleted": true,
                            })
                            .to_string();
                            send_api_json(&mut stream, state, &req, 200, &body);
                        }
                        Ok(_) => send_api_error(
                            &mut stream,
                            state,
                            &req,
                            404,
                            &format!("dead-letter entry '{dlq_id}' not found"),
                        ),
                        Err(e) => send_api_error(&mut stream, state, &req, 500, &e.to_string()),
                    }
                    return;
                }
            }
        }

        if req.method == "POST" {
            if let Some(rest) = req.path.strip_prefix("/api/v1/dlq/") {
                if let Some(dlq_id) = rest.strip_suffix("/replay") {
                    if let Err((st, msg)) =
                        authorize_scope(caller.role, &caller.scopes, SCOPE_DLQ_WRITE)
                    {
                        send_api_error(&mut stream, state, &req, st, &msg);
                        return;
                    }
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

                    match replay_server_dlq(
                        state,
                        &caller.tenant_id,
                        dlq_id,
                        from_failed_node,
                        vars_override,
                    ) {
                        Ok(outcome) => {
                            let status = if outcome.status == "replayed"
                                || outcome.status == "already_replayed"
                            {
                                200
                            } else {
                                500
                            };
                            let body =
                                serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".into());
                            let mut hdrs = BTreeMap::new();
                            hdrs.insert("X-Execution-Id".to_string(), outcome.execution_id.clone());
                            if outcome.already_replayed {
                                hdrs.insert(
                                    "X-Idempotent-Replayed".to_string(),
                                    "true".to_string(),
                                );
                            }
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
                            send_api_error(&mut stream, state, &req, status, &msg);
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
                    Ok(guard) => guard.get_dead_letter_for_tenant(&caller.tenant_id, dlq_id),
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
                            json!({"error": format!("dead-letter entry '{dlq_id}' not found")})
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

        let body = json!({"error": "API route not found", "path": req.path}).to_string();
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
        let wf_opt = state.workflows.lock().ok().and_then(|g| {
            g.get(&(pending.tenant_id.clone(), pending.workflow_id.clone()))
                .cloned()
        });
        let Some(wf) = wf_opt else {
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
        let tenant_subs = state
            .sub_workflows
            .lock()
            .ok()
            .and_then(|g| g.get(&pending.tenant_id).cloned())
            .unwrap_or_default();
        let credentials = load_server_credentials_for_tenant(state, &pending.tenant_id);
        let opts = ExecutionOptions {
            sub_workflows: tenant_subs.clone(),
            error_workflows: tenant_subs,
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
            &wf,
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
                        .record_execution_for_tenant(
                            &pending.tenant_id,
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
                        .record_execution_for_tenant(
                            &pending.tenant_id,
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

    // 6. Live webhook matching (`/webhook/t/<tenant>/<path>`, `/webhook/<path>`, `/webhook-test/<path>`, or `/<path>`)
    let (explicit_tenant_opt, norm_req_path) =
        if let Some(rest) = req.path.strip_prefix("/webhook/t/") {
            match rest.split_once('/') {
                Some((t, p)) if !t.is_empty() => (Some(t.to_string()), p.trim_matches('/')),
                _ => (None, rest.trim_matches('/')),
            }
        } else {
            let p = req
                .path
                .strip_prefix("/webhook/")
                .or_else(|| req.path.strip_prefix("/webhook-test/"))
                .unwrap_or(&req.path)
                .trim_matches('/');
            (None, p)
        };

    let target_tenant = if !state.tenant_tokens.is_empty() {
        let caller = match authenticate_request(state, &req) {
            Ok(id) => id,
            Err((status, msg)) => {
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
                return;
            }
        };
        if !caller.role.can_execute() {
            let body =
                json!({"error": "Forbidden: executor, editor, or admin role required"}).to_string();
            write_tracked_response(
                &mut stream,
                state,
                &req.method,
                &req.path,
                403,
                "application/json",
                &BTreeMap::new(),
                &body,
            );
            return;
        }
        if let Some(ref url_tid) = explicit_tenant_opt {
            if url_tid != &caller.tenant_id {
                let body = json!({
                    "error": "Forbidden: cross-tenant webhook trigger denied",
                })
                .to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    403,
                    "application/json",
                    &BTreeMap::new(),
                    &body,
                );
                return;
            }
        }
        caller.tenant_id
    } else {
        explicit_tenant_opt.unwrap_or_else(|| DEFAULT_TENANT_ID.to_string())
    };

    let matched = state.webhooks.lock().ok().and_then(|whs| {
        whs.iter()
            .find(|wh| {
                wh.tenant_id == target_tenant
                    && wh.path == norm_req_path
                    && (wh.method == "*" || wh.method == "ANY" || wh.method == req.method)
            })
            .cloned()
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

    let wf_opt = state.workflows.lock().ok().and_then(|g| {
        g.get(&(wh.tenant_id.clone(), wh.workflow_id.clone()))
            .cloned()
    });
    let Some(wf) = wf_opt else {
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
        let rl_key = webhook_rate_limit_key(&wh.tenant_id, &wh.method, &wh.path);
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

    // Enforce per-tenant webhook token-bucket burst rate limit (`429 Too Many Requests` + `Retry-After`)
    match state.metering.check_webhook_rate_limit(&wh.tenant_id) {
        Ok(Some((remaining, cap))) => {
            rate_limit_headers
                .entry("X-RateLimit-Limit".to_string())
                .or_insert_with(|| cap.to_string());
            rate_limit_headers
                .entry("X-RateLimit-Remaining".to_string())
                .or_insert_with(|| remaining.to_string());
        }
        Ok(None) => {}
        Err(rej) => {
            record_tenant_rejection(state, &rej);
            send_quota_rejection(&mut stream, state, &req, &rej);
            return;
        }
    }

    // Load decrypted credentials strictly scoped to this webhook's tenant
    let credentials = load_server_credentials_for_tenant(state, &wh.tenant_id);

    // Enforce webhook authentication (none | basicAuth | headerAuth | hmacAuth / Stripe / Linear / Shopify / Slack v0 / Twilio / Ed25519)
    let wh_node_opt = wf.nodes.iter().find(|n| n.name == wh.node_name);
    if let Some(wh_node) = wh_node_opt {
        let server_now_unix = state
            .now_override_unix
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or_else(|| Utc::now().timestamp());
        if let Err((reason, www_auth)) =
            verify_webhook_auth(wh_node, &req, &credentials, Some(server_now_unix))
        {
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

    // Enforce TTL-bounded SQLite `Idempotency-Key` deduplication before executing workflow side effects
    let idempotency_key_opt = req
        .headers
        .get("idempotency-key")
        .or_else(|| req.headers.get("x-idempotency-key"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut idempotency_ctx: Option<(String, String, String, i64, u64)> = None;
    if let Some(ref idem_key) = idempotency_key_opt {
        if idem_key.len() > 256 {
            let body =
                json!({"error": "Idempotency-Key exceeds maximum length (256 bytes)"}).to_string();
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
        let route_key = webhook_rate_limit_key(&wh.tenant_id, &wh.method, &wh.path);
        let mut hasher = Sha256::new();
        hasher.update(&req.body_bytes);
        let request_hash = hex::encode(hasher.finalize());
        let now_unix = state
            .now_override_unix
            .lock()
            .ok()
            .and_then(|g| *g)
            .or_else(|| {
                wh_node_opt
                    .and_then(|n| n.parameters.get("nowOverrideUnix").and_then(Value::as_i64))
            })
            .unwrap_or_else(|| Utc::now().timestamp());
        let ttl_secs = wh
            .idempotency_ttl_secs
            .unwrap_or(state.webhook_idempotency_ttl_secs)
            .max(1);

        let cached_opt = match state.storage.lock() {
            Ok(guard) => guard
                .get_webhook_idempotency(&wh.tenant_id, &route_key, idem_key, now_unix)
                .ok()
                .flatten(),
            Err(_) => None,
        };
        if let Some(cached) = cached_opt {
            if cached.request_hash != request_hash {
                let mut hdrs = rate_limit_headers.clone();
                hdrs.insert("Idempotency-Key".to_string(), idem_key.clone());
                let body = json!({
                    "error": "Idempotency-Key reused with different request payload",
                    "idempotencyKey": idem_key,
                })
                .to_string();
                write_tracked_response(
                    &mut stream,
                    state,
                    &req.method,
                    &req.path,
                    409,
                    "application/json",
                    &hdrs,
                    &body,
                );
                return;
            }
            let mut hdrs = cached.headers;
            for (k, v) in &rate_limit_headers {
                hdrs.insert(k.clone(), v.clone());
            }
            hdrs.insert("Idempotency-Key".to_string(), idem_key.clone());
            hdrs.insert("X-Idempotent-Replayed".to_string(), "true".to_string());
            hdrs.insert("X-Execution-Id".to_string(), cached.execution_id);
            write_tracked_response_bytes(
                &mut stream,
                state,
                &req.method,
                &req.path,
                cached.status_code,
                &cached.content_type,
                &hdrs,
                &cached.body_bytes,
            );
            return;
        }
        idempotency_ctx = Some((
            route_key,
            idem_key.clone(),
            request_hash,
            now_unix,
            ttl_secs,
        ));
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

    let tenant_subs = state
        .sub_workflows
        .lock()
        .ok()
        .and_then(|g| g.get(&wh.tenant_id).cloned())
        .unwrap_or_default();
    let pre_exec_id = Storage::generate_execution_id();
    let incoming_trace_ctx = TraceContext::from_headers(&req.headers);
    let webhook_span_ctx = incoming_trace_ctx
        .as_ref()
        .map(TraceContext::new_child)
        .unwrap_or_else(|| TraceContext::new_root(true));
    let webhook_span_start_ns = now_unix_nanos();
    let webhook_traceparent_hdr = webhook_span_ctx.to_traceparent();

    let opts = ExecutionOptions {
        sub_workflows: tenant_subs.clone(),
        error_workflows: tenant_subs,
        credentials: credentials.clone(),
        execution_id: Some(pre_exec_id.clone()),
        execution_mode: "webhook".to_string(),
        http_security_policy: state.http_security_policy.clone(),
        live_postgres: state.live_postgres,
        credential_store_path: state.db_path.clone(),
        credential_cipher: current_cipher(state),
        credential_tenant_id: wh.tenant_id.clone(),
        resilience: Some(Arc::clone(&state.resilience)),
        secrets: state.secrets.clone(),
        event_bus: Some(Arc::clone(&state.event_bus)),
        trace_context: Some(webhook_span_ctx.clone()),
        trace_collector: Some(Arc::clone(&state.trace_collector)),
        ..ExecutionOptions::default()
    };

    // Enforce per-tenant concurrency cap & monthly execution quota before dispatching workflow
    let exec_guard = match acquire_tenant_execution_slot(state, &wh.tenant_id) {
        Ok(g) => g,
        Err(rej) => {
            send_quota_rejection(&mut stream, state, &req, &rej);
            return;
        }
    };

    // Deterministic canary traffic split (sticks cleanly by Idempotency-Key / X-Canary-Key / X-Request-Id / payload hash)
    let canary_routing_key =
        extract_canary_routing_key(&req.headers, &req.method, &req.path, &req.body_bytes);
    let canary_routed: Option<(CanaryRoutingDecision, Option<Workflow>)> =
        state
            .canary
            .route(&wh.tenant_id, &wh.workflow_id, &canary_routing_key);
    let canary_decision: Option<CanaryRoutingDecision> =
        canary_routed.as_ref().map(|(d, _)| d.clone());
    let exec_wf: Workflow = canary_routed
        .and_then(|(_, routed_wf)| routed_wf)
        .unwrap_or_else(|| wf.clone());

    let started_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let t0 = Instant::now();
    state.metrics.inc_active_queue();
    let exec_res = execute_workflow_capturing_failure(&exec_wf, vec![webhook_item.clone()], &opts);
    state.metrics.dec_active_queue();
    let duration_us = t0.elapsed().as_micros() as u64;
    let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let canary_outcome: Option<CanaryOutcomeReport> = if let Some(ref decision) = canary_decision {
        let now_u = state
            .now_override_unix
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or_else(|| Utc::now().timestamp());
        let ok_flag = exec_res.is_ok();
        state.metrics.record_canary_request(
            &wh.tenant_id,
            &wh.workflow_id,
            decision.track.as_str(),
            if ok_flag { "success" } else { "error" },
        );
        match state.canary.record_outcome(
            &wh.tenant_id,
            &wh.workflow_id,
            decision.track,
            ok_flag,
            duration_us,
            now_u,
        ) {
            Ok(Some((outcome, bundle))) => {
                if let Ok(guard) = state.storage.lock() {
                    let _ = guard.save_canary_bundle(&bundle);
                    if outcome.auto_rolled_back {
                        let _ = guard.record_canary_audit_for_tenant(
                            &wh.tenant_id,
                            &wh.workflow_id,
                            "canary_auto_rollback",
                            Some(bundle.record.canary_version),
                            bundle.record.stable_version,
                            "canary-controller",
                            outcome
                                .rollback_reason
                                .as_deref()
                                .unwrap_or("auto-rollback"),
                        );
                    }
                }
                if outcome.auto_rolled_back {
                    state
                        .metrics
                        .record_canary_rollback(&wh.tenant_id, &wh.workflow_id, "auto");
                    state
                        .metrics
                        .set_canary_weight_pct(&wh.tenant_id, &wh.workflow_id, 0);
                }
                Some(outcome)
            }
            _ => None,
        }
    } else {
        None
    };

    let (meter_status, meter_steps) = match &exec_res {
        Ok(res) => {
            let st = if res.pending_resume.is_some() {
                "waiting"
            } else {
                "success"
            };
            (st, res.trace.len() as u64)
        }
        Err(snap) => ("error", snap.trace.len() as u64),
    };
    finish_tenant_execution(
        state,
        exec_guard,
        &wh.workflow_id,
        &wh.workflow_name,
        meter_status,
        meter_steps,
        duration_us,
    );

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
                Ok(guard) => {
                    let eid = guard
                        .record_execution_with_id_for_tenant(
                            &pre_exec_id,
                            &wh.tenant_id,
                            &wh.workflow_id,
                            &wh.workflow_name,
                            "webhook",
                            &started_at,
                            &finished_at,
                            duration_us,
                            Ok(&res),
                            &credentials,
                            state.secrets.as_deref(),
                        )
                        .unwrap_or_else(|_| pre_exec_id.clone());
                    if let Some((evs, _)) = state.event_bus.snapshot_events(&wh.tenant_id, &eid, 0)
                    {
                        let _ = guard.record_execution_events_for_tenant(&wh.tenant_id, &evs);
                    }
                    eid
                }
                Err(_) => "unpersisted".to_string(),
            };

            let (resp_status, resp_ct, mut resp_hdrs, resp_bytes) =
                if let Some(wait_tok) = res.pending_resume {
                    let waiting_len = if let Ok(mut map) = state.waiting_executions.lock() {
                        map.insert(
                            wait_tok.token.clone(),
                            PendingWaitRecord {
                                tenant_id: wh.tenant_id.clone(),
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
                    (
                        202u16,
                        "application/json".to_string(),
                        hdrs,
                        body.into_bytes(),
                    )
                } else if let Some(resp_spec) = res.webhook_response {
                    let mut hdrs = rate_limit_headers.clone();
                    for (k, v) in resp_spec.headers {
                        hdrs.insert(k, v);
                    }
                    hdrs.insert("X-Execution-Id".to_string(), exec_id.clone());
                    let bytes = resp_spec
                        .body_bytes
                        .unwrap_or_else(|| resp_spec.body.into_bytes());
                    (resp_spec.status_code, resp_spec.content_type, hdrs, bytes)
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
                    hdrs.insert("X-Execution-Id".to_string(), exec_id.clone());
                    let body = serde_json::to_string(&last_val).unwrap_or_else(|_| "{}".into());
                    (
                        200u16,
                        "application/json".to_string(),
                        hdrs,
                        body.into_bytes(),
                    )
                };

            // Persist strictly redacted incoming webhook envelope for inspection & deterministic replay
            if let Ok(guard) = state.storage.lock() {
                if let Ok(cap_id) = guard.record_captured_webhook_for_tenant(
                    &wh.tenant_id,
                    &wh.workflow_id,
                    &wh.workflow_name,
                    &wh.node_name,
                    &req.method,
                    &req.path,
                    &wh.path,
                    &req.headers,
                    &req.query,
                    webhook_item
                        .get("rawBody")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    webhook_item.get("body").unwrap_or(&Value::Null),
                    content_type_hdr,
                    &wh.authentication,
                    true,
                    Some(&exec_id),
                    resp_status,
                    &credentials,
                    state.secrets.as_deref(),
                ) {
                    resp_hdrs.insert("X-Webhook-Capture-Id".to_string(), cap_id);
                }
            }

            if let Some(ref decision) = canary_decision {
                resp_hdrs.insert(
                    "X-Canary-Track".to_string(),
                    decision.track.as_str().to_string(),
                );
                resp_hdrs.insert(
                    "X-Workflow-Version".to_string(),
                    decision.version.to_string(),
                );
                resp_hdrs.insert("X-Canary-Bucket".to_string(), decision.bucket.to_string());
                if canary_outcome.as_ref().is_some_and(|o| o.auto_rolled_back) {
                    resp_hdrs.insert("X-Canary-Auto-Rolled-Back".to_string(), "true".to_string());
                }
            }
            if let Some((route_key, idem_key, request_hash, now_unix, ttl_secs)) = idempotency_ctx {
                if resp_status < 500 {
                    let mut cached_hdrs = BTreeMap::new();
                    for (k, v) in &resp_hdrs {
                        if !k.eq_ignore_ascii_case("x-ratelimit-limit")
                            && !k.eq_ignore_ascii_case("x-ratelimit-remaining")
                        {
                            cached_hdrs.insert(k.clone(), v.clone());
                        }
                    }
                    let rec = WebhookIdempotencyRecord {
                        tenant_id: wh.tenant_id.clone(),
                        route_key,
                        idempotency_key: idem_key.clone(),
                        request_hash,
                        status_code: resp_status,
                        content_type: resp_ct.clone(),
                        headers: cached_hdrs,
                        body_bytes: resp_bytes.clone(),
                        execution_id: exec_id.clone(),
                        created_at_unix: now_unix,
                        expires_at_unix: now_unix.saturating_add(ttl_secs as i64),
                    };
                    if let Ok(guard) = state.storage.lock() {
                        let _ = guard.save_webhook_idempotency(&rec);
                    }
                }
                resp_hdrs.insert("Idempotency-Key".to_string(), idem_key);
                resp_hdrs.insert("X-Idempotent-Replayed".to_string(), "false".to_string());
            }
            resp_hdrs.insert("traceparent".to_string(), webhook_traceparent_hdr.clone());

            {
                let mut wh_attrs = BTreeMap::new();
                wh_attrs.insert(
                    "http.request.method".to_string(),
                    OtlpAnyValue::String(req.method.clone()),
                );
                wh_attrs.insert(
                    "url.path".to_string(),
                    OtlpAnyValue::String(req.path.clone()),
                );
                wh_attrs.insert(
                    "http.response.status_code".to_string(),
                    OtlpAnyValue::Int(i64::from(resp_status)),
                );
                wh_attrs.insert(
                    "n8n.tenant.id".to_string(),
                    OtlpAnyValue::String(wh.tenant_id.clone()),
                );
                wh_attrs.insert(
                    "n8n.workflow.id".to_string(),
                    OtlpAnyValue::String(wh.workflow_id.clone()),
                );
                wh_attrs.insert(
                    "n8n.execution.id".to_string(),
                    OtlpAnyValue::String(exec_id.clone()),
                );
                if let Some(ref decision) = canary_decision {
                    wh_attrs.insert(
                        "n8n.canary.track".to_string(),
                        OtlpAnyValue::String(decision.track.as_str().to_string()),
                    );
                    wh_attrs.insert(
                        "n8n.workflow.version".to_string(),
                        OtlpAnyValue::Int(decision.version as i64),
                    );
                    wh_attrs.insert(
                        "n8n.canary.bucket".to_string(),
                        OtlpAnyValue::Int(i64::from(decision.bucket)),
                    );
                    if let Some(ref co) = canary_outcome {
                        wh_attrs.insert(
                            "n8n.canary.auto_rolled_back".to_string(),
                            OtlpAnyValue::Bool(co.auto_rolled_back),
                        );
                    }
                }
                state.trace_collector.record_span(
                    OtlpSpan {
                        trace_id: webhook_span_ctx.trace_id.clone(),
                        span_id: webhook_span_ctx.span_id.clone(),
                        parent_span_id: incoming_trace_ctx.as_ref().map(|t| t.span_id.clone()),
                        name: format!("webhook {} {}", req.method, wh.path),
                        kind: OtlpSpanKind::Server,
                        start_time_unix_nano: webhook_span_start_ns,
                        end_time_unix_nano: now_unix_nanos().max(webhook_span_start_ns),
                        attributes: wh_attrs,
                        events: Vec::new(),
                        status_code: if resp_status < 500 {
                            OtlpStatusCode::Ok
                        } else {
                            OtlpStatusCode::Error
                        },
                        status_message: if resp_status < 500 {
                            String::new()
                        } else {
                            format!("HTTP {resp_status}")
                        },
                    },
                    &credentials,
                    state.secrets.as_deref(),
                );
            }

            write_tracked_response_bytes(
                &mut stream,
                state,
                &req.method,
                &req.path,
                resp_status,
                &resp_ct,
                &resp_hdrs,
                &resp_bytes,
            );
        }
        Err(snap) => {
            state
                .metrics
                .record_workflow_execution("error", &snap.trace);
            let err_str = redact_credential_secrets(&snap.error.to_string(), &credentials);
            let (exec_id, dlq_id, cap_id) = match state.storage.lock() {
                Ok(guard) => {
                    let eid = guard
                        .record_execution_with_id_for_tenant(
                            &pre_exec_id,
                            &wh.tenant_id,
                            &wh.workflow_id,
                            &wh.workflow_name,
                            "webhook",
                            &started_at,
                            &finished_at,
                            duration_us,
                            Err(&err_str),
                            &credentials,
                            state.secrets.as_deref(),
                        )
                        .unwrap_or_else(|_| pre_exec_id.clone());
                    if let Some((evs, _)) = state.event_bus.snapshot_events(&wh.tenant_id, &eid, 0)
                    {
                        let _ = guard.record_execution_events_for_tenant(&wh.tenant_id, &evs);
                    }
                    let _ = guard.update_execution_failure_metadata(
                        &eid,
                        snap.failed_node.as_deref(),
                        std::slice::from_ref(&webhook_item),
                        &credentials,
                    );
                    let did = guard
                        .record_dead_letter_for_tenant(
                            &wh.tenant_id,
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
                    let cid = guard
                        .record_captured_webhook_for_tenant(
                            &wh.tenant_id,
                            &wh.workflow_id,
                            &wh.workflow_name,
                            &wh.node_name,
                            &req.method,
                            &req.path,
                            &wh.path,
                            &req.headers,
                            &req.query,
                            webhook_item
                                .get("rawBody")
                                .and_then(Value::as_str)
                                .unwrap_or(""),
                            webhook_item.get("body").unwrap_or(&Value::Null),
                            content_type_hdr,
                            &wh.authentication,
                            true,
                            Some(&eid),
                            500,
                            &credentials,
                            state.secrets.as_deref(),
                        )
                        .ok();
                    (eid, did, cid)
                }
                Err(_) => ("unpersisted".to_string(), None, None),
            };
            let mut hdrs = rate_limit_headers.clone();
            hdrs.insert("X-Execution-Id".to_string(), exec_id.clone());
            hdrs.insert("traceparent".to_string(), webhook_traceparent_hdr.clone());
            if let Some(ref decision) = canary_decision {
                hdrs.insert(
                    "X-Canary-Track".to_string(),
                    decision.track.as_str().to_string(),
                );
                hdrs.insert(
                    "X-Workflow-Version".to_string(),
                    decision.version.to_string(),
                );
                hdrs.insert("X-Canary-Bucket".to_string(), decision.bucket.to_string());
                if canary_outcome.as_ref().is_some_and(|o| o.auto_rolled_back) {
                    hdrs.insert("X-Canary-Auto-Rolled-Back".to_string(), "true".to_string());
                }
            }
            if let Some(ref did) = dlq_id {
                hdrs.insert("X-DLQ-Id".to_string(), did.clone());
            }
            if let Some(ref cid) = cap_id {
                hdrs.insert("X-Webhook-Capture-Id".to_string(), cid.clone());
            }
            {
                let mut wh_attrs = BTreeMap::new();
                wh_attrs.insert(
                    "http.request.method".to_string(),
                    OtlpAnyValue::String(req.method.clone()),
                );
                wh_attrs.insert(
                    "url.path".to_string(),
                    OtlpAnyValue::String(req.path.clone()),
                );
                wh_attrs.insert(
                    "http.response.status_code".to_string(),
                    OtlpAnyValue::Int(500),
                );
                wh_attrs.insert(
                    "n8n.tenant.id".to_string(),
                    OtlpAnyValue::String(wh.tenant_id.clone()),
                );
                wh_attrs.insert(
                    "n8n.workflow.id".to_string(),
                    OtlpAnyValue::String(wh.workflow_id.clone()),
                );
                wh_attrs.insert(
                    "n8n.execution.id".to_string(),
                    OtlpAnyValue::String(exec_id.clone()),
                );
                if let Some(ref decision) = canary_decision {
                    wh_attrs.insert(
                        "n8n.canary.track".to_string(),
                        OtlpAnyValue::String(decision.track.as_str().to_string()),
                    );
                    wh_attrs.insert(
                        "n8n.workflow.version".to_string(),
                        OtlpAnyValue::Int(decision.version as i64),
                    );
                    wh_attrs.insert(
                        "n8n.canary.bucket".to_string(),
                        OtlpAnyValue::Int(i64::from(decision.bucket)),
                    );
                    if let Some(ref co) = canary_outcome {
                        wh_attrs.insert(
                            "n8n.canary.auto_rolled_back".to_string(),
                            OtlpAnyValue::Bool(co.auto_rolled_back),
                        );
                    }
                }
                state.trace_collector.record_span(
                    OtlpSpan {
                        trace_id: webhook_span_ctx.trace_id.clone(),
                        span_id: webhook_span_ctx.span_id.clone(),
                        parent_span_id: incoming_trace_ctx.as_ref().map(|t| t.span_id.clone()),
                        name: format!("webhook {} {}", req.method, wh.path),
                        kind: OtlpSpanKind::Server,
                        start_time_unix_nano: webhook_span_start_ns,
                        end_time_unix_nano: now_unix_nanos().max(webhook_span_start_ns),
                        attributes: wh_attrs,
                        events: Vec::new(),
                        status_code: OtlpStatusCode::Error,
                        status_message: err_str.clone(),
                    },
                    &credentials,
                    state.secrets.as_deref(),
                );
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

fn webhook_rate_limit_key(tenant_id: &str, method: &str, path: &str) -> String {
    format!(
        "{}:{}:{}",
        tenant_id.trim(),
        method.to_ascii_uppercase(),
        path.trim_matches('/')
    )
}

fn extract_webhook_idempotency_ttl(params: &Value) -> Option<u64> {
    params
        .get("idempotencyTtlSeconds")
        .or_else(|| {
            params
                .get("options")
                .and_then(|o| o.get("idempotencyTtlSeconds"))
        })
        .or_else(|| params.get("idempotency").and_then(|i| i.get("ttlSeconds")))
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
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
    tenant_id: &str,
    dlq_id: &str,
    from_failed_node: bool,
    vars_override: BTreeMap<String, Value>,
) -> Result<DlqReplayOutcome, EngineError> {
    let tenant_subs = state
        .sub_workflows
        .lock()
        .ok()
        .and_then(|g| g.get(tenant_id).cloned())
        .unwrap_or_default();
    let credentials = load_server_credentials_for_tenant(state, tenant_id);
    let opts = ExecutionOptions {
        sub_workflows: tenant_subs.clone(),
        error_workflows: tenant_subs,
        credentials,
        vars: vars_override,
        execution_mode: "dlq-replay".to_string(),
        http_security_policy: state.http_security_policy.clone(),
        live_postgres: state.live_postgres,
        resilience: Some(Arc::clone(&state.resilience)),
        ..ExecutionOptions::default()
    };
    let guard = state
        .storage
        .lock()
        .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
    let wf_override = guard
        .get_dead_letter_for_tenant(tenant_id, dlq_id)?
        .and_then(|rec| {
            state
                .workflows
                .lock()
                .ok()
                .and_then(|wfs| wfs.get(&(tenant_id.to_string(), rec.workflow_id)).cloned())
        });
    state.metrics.inc_active_queue();
    let res = guard.replay_dead_letter_for_tenant(
        tenant_id,
        dlq_id,
        wf_override.as_ref(),
        &opts,
        from_failed_node,
    );
    state.metrics.dec_active_queue();
    if let Ok(ref outcome) = res {
        if let Some(ref exec_res) = outcome.result {
            state
                .metrics
                .record_workflow_execution("success", &exec_res.trace);
        } else if !outcome.already_replayed {
            state.metrics.record_workflow_execution("error", &[]);
        }
    }
    res
}

fn handle_execution_sse_stream(
    stream: &mut TcpStream,
    state: &ServerState,
    req: &ParsedHttpRequest,
    tenant_id: &str,
    exec_id: &str,
    last_event_id: u64,
) {
    // 1. Check live in-memory event bus first (supports streaming active in-flight executions)
    if state.event_bus.has_stream(tenant_id, exec_id) {
        state
            .metrics
            .record_http_request(&req.method, &req.path, 200);
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\r\n";
        if stream.write_all(head.as_bytes()).is_err() {
            return;
        }
        let _ = stream.flush();

        let mut cursor = last_event_id;
        let deadline = Instant::now() + Duration::from_secs(15);
        while let Some((events, completed)) =
            state
                .event_bus
                .wait_for_events(tenant_id, exec_id, cursor, Duration::from_millis(250))
        {
            for ev in events {
                if ev.seq > cursor {
                    let frame = format_sse_frame(&ev);
                    if stream.write_all(frame.as_bytes()).is_err() {
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        return;
                    }
                    cursor = ev.seq;
                }
            }
            let _ = stream.flush();
            if completed || Instant::now() >= deadline {
                break;
            }
        }
        let _ = stream.shutdown(std::net::Shutdown::Write);
        return;
    }

    // 2. Fallback to persisted SQLite `execution_events` or synthesize from persisted `executions`
    let events_res: Result<Option<Vec<ExecutionStreamEvent>>, EngineError> = (|| {
        let guard = state
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        let persisted = guard.list_execution_events_for_tenant(tenant_id, exec_id, 0)?;
        if !persisted.is_empty() {
            Ok(Some(
                persisted
                    .into_iter()
                    .filter(|e| e.seq > last_event_id)
                    .collect(),
            ))
        } else if let Some(rec) = guard.get_execution_for_tenant(tenant_id, exec_id)? {
            let synth = synthesize_events_from_execution(&rec, tenant_id);
            Ok(Some(
                synth
                    .into_iter()
                    .filter(|e| e.seq > last_event_id)
                    .collect(),
            ))
        } else {
            Ok(None)
        }
    })();

    match events_res {
        Ok(Some(events)) => {
            state
                .metrics
                .record_http_request(&req.method, &req.path, 200);
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(head.as_bytes());
            for ev in &events {
                let frame = format_sse_frame(ev);
                if stream.write_all(frame.as_bytes()).is_err() {
                    break;
                }
            }
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
        Ok(None) => send_api_error(
            stream,
            state,
            req,
            404,
            &format!("execution '{exec_id}' not found"),
        ),
        Err(e) => send_api_error(stream, state, req, 500, &e.to_string()),
    }
}

fn send_api_json(
    stream: &mut TcpStream,
    state: &ServerState,
    req: &ParsedHttpRequest,
    status: u16,
    body: &str,
) {
    write_tracked_response(
        stream,
        state,
        &req.method,
        &req.path,
        status,
        "application/json",
        &BTreeMap::new(),
        body,
    );
}

fn send_api_error(
    stream: &mut TcpStream,
    state: &ServerState,
    req: &ParsedHttpRequest,
    status: u16,
    message: &str,
) {
    let body = json!({"error": message}).to_string();
    send_api_json(stream, state, req, status, &body);
}

fn retry_server_execution(
    state: &ServerState,
    tenant_id: &str,
    exec_id: &str,
    from_failed_node: bool,
) -> Result<crate::storage::ExecutionLogRecord, (u16, String)> {
    let orig = {
        let guard = state
            .storage
            .lock()
            .map_err(|_| (500, "storage lock poisoned".to_string()))?;
        guard
            .get_execution_for_tenant(tenant_id, exec_id)
            .map_err(|e| (500, e.to_string()))?
            .ok_or_else(|| (404, format!("execution '{exec_id}' not found")))?
    };

    if orig.status == "success" {
        return Err((
            400,
            format!("execution '{exec_id}' already succeeded and cannot be retried"),
        ));
    }

    let wf = state
        .workflows
        .lock()
        .ok()
        .and_then(|g| {
            g.get(&(tenant_id.to_string(), orig.workflow_id.clone()))
                .cloned()
        })
        .or_else(|| {
            state.storage.lock().ok().and_then(|g| {
                g.get_workflow_for_tenant(tenant_id, &orig.workflow_id)
                    .ok()
                    .flatten()
                    .and_then(|rec| parse_workflow(&rec.json).ok())
            })
        })
        .ok_or_else(|| {
            (
                404,
                format!(
                    "workflow '{}' for execution '{exec_id}' not found",
                    orig.workflow_id
                ),
            )
        })?;

    let mut input_items: Vec<Value> = match orig.input_items {
        Value::Array(arr) => arr,
        Value::Null => Vec::new(),
        other => vec![other],
    };
    if input_items.is_empty() {
        input_items.push(json!({}));
    }

    let tenant_subs = state
        .sub_workflows
        .lock()
        .ok()
        .and_then(|g| g.get(tenant_id).cloned())
        .unwrap_or_default();
    let credentials = load_server_credentials_for_tenant(state, tenant_id);

    let new_exec_id = {
        let guard = state
            .storage
            .lock()
            .map_err(|_| (500, "storage lock poisoned".to_string()))?;
        let eid = guard
            .enqueue_execution_for_tenant(
                tenant_id,
                &orig.workflow_id,
                &wf.name,
                "retry",
                &input_items,
                Some(&orig.id),
            )
            .map_err(|e| (500, e.to_string()))?;
        let _ = guard.transition_execution_running(&eid);
        eid
    };

    let opts = ExecutionOptions {
        sub_workflows: tenant_subs.clone(),
        error_workflows: tenant_subs,
        credentials: credentials.clone(),
        execution_id: Some(new_exec_id.clone()),
        execution_mode: "retry".to_string(),
        http_security_policy: state.http_security_policy.clone(),
        live_postgres: state.live_postgres,
        credential_store_path: state.db_path.clone(),
        credential_cipher: current_cipher(state),
        credential_tenant_id: tenant_id.to_string(),
        resilience: Some(Arc::clone(&state.resilience)),
        secrets: state.secrets.clone(),
        event_bus: Some(Arc::clone(&state.event_bus)),
        ..ExecutionOptions::default()
    };

    let exec_guard =
        acquire_tenant_execution_slot(state, tenant_id).map_err(|rej| (429, rej.message()))?;

    let t0 = Instant::now();
    state.metrics.inc_active_queue();
    let exec_res = if from_failed_node {
        if let Some(ref fnode) = orig.failed_node {
            let prior: BTreeMap<String, Vec<Vec<Value>>> =
                serde_json::from_value(orig.node_outputs.clone()).unwrap_or_default();
            execute_workflow_from_node_capturing_failure(&wf, fnode, prior, input_items, &opts)
        } else {
            execute_workflow_capturing_failure(&wf, input_items, &opts)
        }
    } else {
        execute_workflow_capturing_failure(&wf, input_items, &opts)
    };
    state.metrics.dec_active_queue();
    let duration_us = t0.elapsed().as_micros() as u64;

    let (meter_status, meter_steps) = match &exec_res {
        Ok(res) => ("success", res.trace.len() as u64),
        Err(snap) => ("error", snap.trace.len() as u64),
    };
    finish_tenant_execution(
        state,
        exec_guard,
        &orig.workflow_id,
        &orig.workflow_name,
        meter_status,
        meter_steps,
        duration_us,
    );

    let guard = state
        .storage
        .lock()
        .map_err(|_| (500, "storage lock poisoned".to_string()))?;
    match exec_res {
        Ok(res) => {
            state
                .metrics
                .record_workflow_execution("success", &res.trace);
            guard
                .complete_execution_success(&new_exec_id, duration_us, &res, &credentials)
                .map_err(|e| (500, e.to_string()))?;
        }
        Err(snap) => {
            state
                .metrics
                .record_workflow_execution("error", &snap.trace);
            let safe_err = redact_credential_secrets(&snap.error.to_string(), &credentials);
            guard
                .complete_execution_error(
                    &new_exec_id,
                    duration_us,
                    &snap.partial_outputs,
                    &snap.trace,
                    &snap.errors,
                    snap.failed_node.as_deref(),
                    &safe_err,
                    &credentials,
                )
                .map_err(|e| (500, e.to_string()))?;
        }
    }
    guard
        .get_execution_for_tenant(tenant_id, &new_exec_id)
        .map_err(|e| (500, e.to_string()))?
        .ok_or_else(|| (500, "failed reading persisted retry execution".to_string()))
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
/// `hmacAuth` / `hmacSha256` / `stripeSignature` / `linearSignature` / `shopifySignature` /
/// `slackSignature` / `slackV0` / `twilioSignature` / `ed25519Signature`).
/// Returns `Ok(())` on success or `Err((reason, optional_www_authenticate))` for HTTP 401.
fn verify_webhook_auth(
    node: &WorkflowNode,
    req: &ParsedHttpRequest,
    credentials: &BTreeMap<String, CredentialRecord>,
    server_now_unix: Option<i64>,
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
        "linearSignature" | "linear" => {
            let secret = resolve_webhook_secret(node, credentials);
            if secret.is_empty() {
                return Err(("Linear webhook secret is not configured".into(), None));
            }
            let Some(sig) = req.headers.get("linear-signature") else {
                return Err(("missing Linear-Signature header".into(), None));
            };
            let tol_ms = params
                .get("toleranceMs")
                .or_else(|| params.get("options").and_then(|o| o.get("toleranceMs")))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let now_ms = params
                .get("nowOverrideUnixMs")
                .and_then(Value::as_i64)
                .or_else(|| {
                    params
                        .get("nowOverrideUnix")
                        .and_then(Value::as_i64)
                        .map(|s| s.saturating_mul(1000))
                })
                .or_else(|| {
                    (tol_ms > 0).then(|| {
                        server_now_unix
                            .unwrap_or_else(|| Utc::now().timestamp())
                            .saturating_mul(1000)
                    })
                });
            crate::webhooks_verify::verify_linear_webhook_signature(
                secret.as_bytes(),
                &req.body_bytes,
                sig,
                now_ms,
                tol_ms,
            )
            .map(|_| ())
            .map_err(|e| (e.to_string(), None))
        }
        "shopifySignature" | "shopify" => {
            let secret = resolve_webhook_secret(node, credentials);
            if secret.is_empty() {
                return Err(("Shopify webhook secret is not configured".into(), None));
            }
            let Some(sig) = req.headers.get("x-shopify-hmac-sha256") else {
                return Err(("missing X-Shopify-Hmac-Sha256 header".into(), None));
            };
            match crate::webhooks_verify::verify_shopify_webhook_signature(
                secret.as_bytes(),
                &req.body_bytes,
                sig,
            ) {
                Ok(true) => Ok(()),
                Ok(false) => Err(("invalid X-Shopify-Hmac-Sha256 signature".into(), None)),
                Err(e) => Err((e.to_string(), None)),
            }
        }
        "slackSignature" | "slackV0" | "slack" => {
            let secret = resolve_webhook_secret(node, credentials);
            if secret.is_empty() {
                return Err(("Slack signing secret is not configured".into(), None));
            }
            let Some(sig) = req.headers.get("x-slack-signature") else {
                return Err(("missing X-Slack-Signature header".into(), None));
            };
            let Some(ts) = req.headers.get("x-slack-request-timestamp") else {
                return Err(("missing X-Slack-Request-Timestamp header".into(), None));
            };
            let tol_secs = params
                .get("toleranceSeconds")
                .or_else(|| {
                    params
                        .get("options")
                        .and_then(|o| o.get("toleranceSeconds"))
                })
                .and_then(Value::as_u64)
                .unwrap_or(crate::webhooks_verify::DEFAULT_SLACK_TOLERANCE_SECONDS);
            let now_unix = params
                .get("nowOverrideUnix")
                .and_then(Value::as_i64)
                .or(server_now_unix)
                .unwrap_or_else(|| Utc::now().timestamp());
            crate::webhooks_verify::verify_slack_v0_webhook_signature(
                secret.as_bytes(),
                ts,
                &req.body_bytes,
                sig,
                now_unix,
                tol_secs,
            )
            .map(|_| ())
            .map_err(|e| (e.to_string(), None))
        }
        "twilioSignature" | "twilio" => {
            let secret = resolve_webhook_secret(node, credentials);
            if secret.is_empty() {
                return Err(("Twilio auth token is not configured".into(), None));
            }
            let Some(sig) = req.headers.get("x-twilio-signature") else {
                return Err(("missing X-Twilio-Signature header".into(), None));
            };
            let full_url = params
                .get("twilioUrl")
                .or_else(|| params.get("webhookUrl"))
                .or_else(|| params.get("options").and_then(|o| o.get("twilioUrl")))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| {
                    let proto = req
                        .headers
                        .get("x-forwarded-proto")
                        .map(String::as_str)
                        .unwrap_or("http");
                    let host = req
                        .headers
                        .get("host")
                        .map(String::as_str)
                        .unwrap_or("127.0.0.1");
                    format!("{proto}://{host}{}", req.raw_target)
                });
            let form_params = if req.headers.get("content-type").is_some_and(|ct| {
                ct.to_ascii_lowercase()
                    .contains("application/x-www-form-urlencoded")
            }) {
                crate::webhooks_verify::parse_form_urlencoded_params(&req.body_bytes)
            } else {
                BTreeMap::new()
            };
            match crate::webhooks_verify::verify_twilio_webhook_signature(
                secret.as_bytes(),
                &full_url,
                &form_params,
                sig,
            ) {
                Ok(true) => Ok(()),
                Ok(false) => Err((
                    "invalid X-Twilio-Signature HMAC-SHA1 signature".into(),
                    None,
                )),
                Err(e) => Err((e.to_string(), None)),
            }
        }
        "ed25519Signature" | "ed25519" => {
            let pubkey = resolve_webhook_secret(node, credentials);
            if pubkey.is_empty() {
                return Err(("Ed25519 webhook public key is not configured".into(), None));
            }
            let Some(sig) = req.headers.get("x-signature-ed25519") else {
                return Err(("missing X-Signature-Ed25519 header".into(), None));
            };
            let ts = req
                .headers
                .get("x-signature-timestamp")
                .map(String::as_str)
                .unwrap_or("");
            let tol_secs = params
                .get("toleranceSeconds")
                .or_else(|| {
                    params
                        .get("options")
                        .and_then(|o| o.get("toleranceSeconds"))
                })
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let now_unix = params
                .get("nowOverrideUnix")
                .and_then(Value::as_i64)
                .or(server_now_unix);
            match crate::webhooks_verify::verify_ed25519_webhook_signature(
                &pubkey,
                ts,
                &req.body_bytes,
                sig,
                now_unix,
                tol_secs,
            ) {
                Ok(true) => Ok(()),
                Ok(false) => Err(("invalid Ed25519 webhook signature".into(), None)),
                Err(e) => Err((e.to_string(), None)),
            }
        }
        other => Err((
            format!("unsupported webhook authentication mode '{other}'"),
            None,
        )),
    }
}

fn resolve_webhook_secret(
    node: &WorkflowNode,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> String {
    let params = &node.parameters;
    let cred = find_node_credential(
        node,
        credentials,
        &[
            "hmacAuth",
            "webhookHmacAuth",
            "linearApi",
            "shopifyApi",
            "slackApi",
            "twilioApi",
            "httpHeaderAuth",
        ],
    );
    cred.and_then(|c| {
        c.data
            .get("webhookSecret")
            .or_else(|| c.data.get("signingSecret"))
            .or_else(|| c.data.get("authToken"))
            .or_else(|| c.data.get("publicKey"))
            .or_else(|| c.data.get("secret"))
            .or_else(|| c.data.get("value"))
            .and_then(Value::as_str)
    })
    .or_else(|| params.get("webhookSecret").and_then(Value::as_str))
    .or_else(|| params.get("signingSecret").and_then(Value::as_str))
    .or_else(|| params.get("authToken").and_then(Value::as_str))
    .or_else(|| params.get("publicKey").and_then(Value::as_str))
    .or_else(|| params.get("hmacSecret").and_then(Value::as_str))
    .or_else(|| params.get("secret").and_then(Value::as_str))
    .or_else(|| {
        params
            .get("options")
            .and_then(|o| o.get("hmacSecret").or_else(|| o.get("secret")))
            .and_then(Value::as_str)
    })
    .unwrap_or("")
    .to_string()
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

fn record_tenant_rejection(state: &ServerState, rej: &QuotaRejection) {
    let tenant_id = match rej {
        QuotaRejection::WebhookRateLimited { tenant_id, .. }
        | QuotaRejection::ApiRateLimited { tenant_id, .. }
        | QuotaRejection::MonthlyQuotaExceeded { tenant_id, .. }
        | QuotaRejection::ConcurrencyLimitExceeded { tenant_id, .. } => tenant_id.as_str(),
    };
    let period = state.metering.current_period();
    let kind = rej.metric_kind();
    state.metrics.record_tenant_rate_limit(tenant_id, kind);
    if let Ok(guard) = state.storage.lock() {
        let _ = guard.record_tenant_usage_rejection(tenant_id, &period, kind);
    }
}

fn acquire_tenant_execution_slot(
    state: &ServerState,
    tenant_id: &str,
) -> Result<TenantExecutionGuard, QuotaRejection> {
    let period = state.metering.current_period();
    let persisted_used = state.storage.lock().ok().and_then(|g| {
        g.get_tenant_monthly_execution_count(tenant_id, &period)
            .ok()
    });
    match state
        .metering
        .acquire_execution_slot(tenant_id, persisted_used)
    {
        Ok(exec_guard) => {
            state
                .metrics
                .set_tenant_active_executions(tenant_id, exec_guard.active_count());
            if let Some(rem) = exec_guard.monthly_remaining() {
                state.metrics.set_tenant_quota_remaining(tenant_id, rem);
            }
            Ok(exec_guard)
        }
        Err(rej) => {
            record_tenant_rejection(state, &rej);
            Err(rej)
        }
    }
}

fn finish_tenant_execution(
    state: &ServerState,
    exec_guard: TenantExecutionGuard,
    workflow_id: &str,
    workflow_name: &str,
    status: &str,
    node_steps: u64,
    duration_us: u64,
) {
    let tenant_id = exec_guard.tenant_id().to_string();
    let period = exec_guard.period().to_string();
    let rem = exec_guard.monthly_remaining();
    drop(exec_guard);

    state
        .metrics
        .set_tenant_active_executions(&tenant_id, state.metering.active_concurrent(&tenant_id));
    state
        .metrics
        .record_tenant_execution(&tenant_id, workflow_id, status, node_steps);
    if let Some(r) = rem {
        state.metrics.set_tenant_quota_remaining(&tenant_id, r);
    }
    if let Ok(guard) = state.storage.lock() {
        let _ = guard.record_tenant_usage_execution(
            &tenant_id,
            &period,
            workflow_id,
            workflow_name,
            status,
            node_steps,
            duration_us,
        );
    }
}

fn send_quota_rejection(
    stream: &mut TcpStream,
    state: &ServerState,
    req: &ParsedHttpRequest,
    rej: &QuotaRejection,
) {
    let hdrs = rej.http_headers();
    let body = json!({
        "error": "Too Many Requests",
        "reason": rej.message(),
        "kind": rej.metric_kind(),
        "retryAfter": rej.retry_after_secs().max(1),
    })
    .to_string();
    write_tracked_response(
        stream,
        state,
        &req.method,
        &req.path,
        429,
        "application/json",
        &hdrs,
        &body,
    );
}

fn is_valid_period_ym(period: &str) -> bool {
    let bytes = period.as_bytes();
    if bytes.len() != 7 {
        return false;
    }
    if bytes.get(4) != Some(&b'-') {
        return false;
    }
    let year_ok = bytes
        .get(0..4)
        .is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    let month_ok = period
        .get(5..7)
        .and_then(|m| m.parse::<u32>().ok())
        .is_some_and(|m| (1..=12).contains(&m));
    year_ok && month_ok
}
