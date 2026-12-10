#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use n8n_rs_core::{
    compute_workflow_diff, debug_workflow, execute_http_request, execute_workflow_with_options,
    lint_workflow_json, parse_traceparent, parse_workflow, profile_workflow, run_chaos_experiment,
    validate_workflow, CanaryPolicyConfig, CanaryRolloutRecord, ChaosExpectations,
    ChaosExperimentConfig, ChaosFaultKind, ChaosFaultRule, CredentialCipher, CronSchedule,
    DebugOptions, ExecutionOptions, HttpRequestSpec, LintOptions, MisfirePolicy, ScheduleTimezone,
    ServerConfig, Storage, TraceCollector, WebhookServer, DEFAULT_CANARY_MAX_ERROR_RATE_PCT,
    DEFAULT_CANARY_MIN_SAMPLES, DEFAULT_CANARY_WINDOW_SIZE, DEFAULT_CHAOS_SEED, DEFAULT_TENANT_ID,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "n8n-rs",
    version,
    about = "High-throughput Rust workflow execution engine compatible with n8n JSON workflow graphs."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Execute an n8n workflow JSON file
    Execute {
        /// Path to the n8n workflow JSON file
        #[arg(long)]
        file: PathBuf,

        /// Optional path to a JSON file containing input items (array or single object)
        #[arg(long)]
        input: Option<PathBuf>,

        /// Emit deterministic JSON output (execution trace, node outputs, errors, HTTP log)
        #[arg(long)]
        json: bool,

        /// Maximum execution steps (cycle guard)
        #[arg(long, default_value_t = 10_000)]
        max_steps: usize,

        /// Maximum items processed/buffered across execution (fan-out guard)
        #[arg(long, default_value_t = 100_000)]
        max_items: usize,

        /// Optional incoming W3C traceparent (`00-<32hex>-<16hex>-01`) to propagate across nodes & HTTP/GraphQL calls
        #[arg(long)]
        traceparent: Option<String>,

        /// Optional file path to write the OpenTelemetry OTLP/JSON `resourceSpans` trace export
        #[arg(long)]
        otlp_out: Option<PathBuf>,
    },

    /// Validate an n8n workflow JSON file without executing it
    Validate {
        /// Path to the n8n workflow JSON file
        #[arg(long)]
        file: PathBuf,

        /// Emit validation report as JSON
        #[arg(long)]
        json: bool,
    },

    /// Start the live webhook & REST API server with SQLite execution persistence
    Serve {
        /// Directory containing n8n workflow JSON files to load
        #[arg(long)]
        workflows: PathBuf,

        /// Path to SQLite database file (use ":memory:" for ephemeral storage)
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// TCP port to listen on (0 binds an ephemeral port)
        #[arg(long, default_value_t = 5678)]
        port: u16,

        /// Bind host address
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Optional encryption key (defaults to N8N_ENCRYPTION_KEY env var)
        #[arg(long)]
        encryption_key: Option<String>,
    },

    /// Manage AES-256-GCM encrypted credentials in SQLite
    Credentials {
        #[command(subcommand)]
        action: CredentialAction,
    },

    /// Inspect and replay failed executions from the persistent SQLite Dead-Letter Queue (DLQ)
    Dlq {
        #[command(subcommand)]
        action: DlqAction,
    },

    /// Manage immutable workflow revisions, semantic diffs, rollbacks, and audit trails
    Workflow {
        #[command(subcommand)]
        action: WorkflowAction,
    },

    /// Step-through workflow debugger with breakpoints, expression traces, branch decisions, and secret redaction
    Debug {
        /// Path to the n8n workflow JSON file
        workflow: PathBuf,

        /// Optional path to a JSON file containing input items (array or single object)
        #[arg(long)]
        input: Option<PathBuf>,

        /// Breakpoint node name(s) to pause/capture at (repeatable)
        #[arg(long = "break")]
        breakpoints: Vec<String>,

        /// Dump full redacted per-node input/output item snapshots, expression traces, and branch routing
        #[arg(long)]
        dump_state: bool,

        /// Continue executing past breakpoints while still tagging breakpoint hits
        #[arg(long)]
        continue_after_break: bool,

        /// Emit structured JSON debug report
        #[arg(long)]
        json: bool,

        /// Optional SQLite database path for loading encrypted credentials (always redacted in output)
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional encryption key for loading credentials (defaults to N8N_ENCRYPTION_KEY)
        #[arg(long)]
        encryption_key: Option<String>,

        /// Workspace tenant ID when loading credentials from SQLite
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Maximum execution steps (cycle guard)
        #[arg(long, default_value_t = 10_000)]
        max_steps: usize,

        /// Maximum items processed/buffered across execution
        #[arg(long, default_value_t = 100_000)]
        max_items: usize,
    },

    /// Profile per-node p50/p95/max latency, item throughput, and flamegraph summary across N runs
    Profile {
        /// Path to the n8n workflow JSON file
        workflow: PathBuf,

        /// Number of profiling runs to execute
        #[arg(long, default_value_t = 10)]
        runs: usize,

        /// Optional path to a JSON file containing input items (array or single object)
        #[arg(long)]
        input: Option<PathBuf>,

        /// Emit structured JSON profile report (incl. p50/p95/max latency & flamegraph frames)
        #[arg(long)]
        json: bool,

        /// Maximum execution steps (cycle guard)
        #[arg(long, default_value_t = 10_000)]
        max_steps: usize,

        /// Maximum items processed/buffered across execution
        #[arg(long, default_value_t = 100_000)]
        max_items: usize,
    },

    /// Search and inspect persisted workflow executions (SQLite FTS5 full-text search)
    Executions {
        #[command(subcommand)]
        action: ExecutionsAction,
    },

    /// Inspect and deterministically replay captured incoming webhooks (`list|inspect|replay`)
    Webhooks {
        #[command(subcommand)]
        action: WebhooksAction,
    },

    /// Zero-downtime envelope key rotation and secrets administration (`rotate`)
    Secrets {
        #[command(subcommand)]
        action: SecretsAction,
    },

    /// DST-aware 5/6-field cron schedule calculator and misfire policy inspector (`next`)
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },

    /// Static security & reliability workflow linter emitting text, JSON, or OASIS SARIF 2.1.0
    Lint {
        /// Path to the n8n workflow JSON file
        workflow: PathBuf,

        /// Output format: text | json | sarif
        #[arg(long, default_value = "text")]
        format: String,

        /// Explicit outbound hostname(s)/IP(s) allowlisted for SSRF checks (repeatable)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,

        /// Rule ID(s) to suppress (repeatable, e.g. N8N-REL-002)
        #[arg(long = "disable-rule")]
        disable_rules: Vec<String>,

        /// Treat workflow as production even if `active` is false
        #[arg(long)]
        production: bool,

        /// Exit with non-zero status on: error (default) | warning | none
        #[arg(long, default_value = "error")]
        fail_on: String,

        /// Optional output file path (writes to stdout if omitted)
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Deterministic chaos fault-injection tester proving retries, circuit breakers, error workflows, and DLQ capture
    Chaos {
        /// Path to the n8n workflow JSON file
        workflow: PathBuf,

        /// Fault kind to inject: http_500 | http_429 | timeout | corrupt_json (repeatable)
        #[arg(long = "inject", required = true)]
        inject: Vec<String>,

        /// Target node name(s) (or "*" wildcard; repeatable, paired with --inject)
        #[arg(long = "node", required = true)]
        node: Vec<String>,

        /// Optional path to a JSON file containing input items
        #[arg(long)]
        input: Option<PathBuf>,

        /// Number of consecutive runs (useful for tripping Circuit Breakers across runs)
        #[arg(long, default_value_t = 1)]
        runs: usize,

        /// Optional cap on injections per rule (e.g. 2 with maxTries=3 proves retry recovery)
        #[arg(long)]
        max_injections: Option<usize>,

        /// Skip first N calls before injecting faults
        #[arg(long, default_value_t = 0)]
        after_calls: usize,

        /// Retry-After seconds header for http_429 faults
        #[arg(long, default_value_t = 1)]
        retry_after: u64,

        /// Optional error workflow JSON file(s) registered for `settings.errorWorkflow` routing (repeatable)
        #[arg(long = "error-workflow")]
        error_workflows: Vec<PathBuf>,

        /// Optional SQLite database path for capturing unhandled failures into the Dead-Letter Queue
        #[arg(long)]
        dlq_db: Option<PathBuf>,

        /// Capture unhandled fatal failures into an ephemeral SQLite DLQ even if --dlq-db is omitted
        #[arg(long)]
        capture_dlq: bool,

        /// Assert at least one run recovered to success after fault injection (exits non-zero if false)
        #[arg(long)]
        expect_retry_recovery: bool,

        /// Assert circuit breaker opened / short-circuited under failure (exits non-zero if false)
        #[arg(long)]
        expect_circuit_open: bool,

        /// Assert error workflow was triggered and handled the failure (exits non-zero if false)
        #[arg(long)]
        expect_error_workflow: bool,

        /// Assert failure was captured in the persistent SQLite DLQ (exits non-zero if false)
        #[arg(long)]
        expect_dlq: bool,

        /// Optional file path to emit the OpenTelemetry OTLP/JSON `resourceSpans` trace of the chaos run
        #[arg(long)]
        trace_out: Option<PathBuf>,

        /// Emit deterministic JSON chaos experiment report
        #[arg(long)]
        json: bool,

        /// Maximum execution steps (cycle guard)
        #[arg(long, default_value_t = 10_000)]
        max_steps: usize,

        /// Maximum items processed/buffered across execution
        #[arg(long, default_value_t = 100_000)]
        max_items: usize,
    },

    /// Manage canary workflow traffic splits, error-budget telemetry, promotion, and rollback (`status|promote|rollback|set`)
    Canary {
        #[command(subcommand)]
        action: CanaryAction,
    },
}

#[derive(Debug, Subcommand)]
enum CanaryAction {
    /// Inspect canary rollout traffic weight, stable/canary error rates, p95 latency, and auto-rollback status
    Status {
        /// Workflow ID to inspect (omit to list all canary rollouts for the tenant in SQLite mode)
        workflow_id: Option<String>,

        /// Path to SQLite database file (ignored when --url is set)
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Optional live server base URL (e.g. http://127.0.0.1:5678) to query via REST API v1
        #[arg(long)]
        url: Option<String>,

        /// Optional X-N8N-API-KEY for live server requests (falls back to N8N_API_KEY env var)
        #[arg(long)]
        api_key: Option<String>,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },

    /// Configure or update a canary traffic split between stable vN and canary vN+1
    Set {
        /// Workflow ID
        workflow_id: String,

        /// Stable workflow revision number (vN)
        #[arg(long)]
        stable_version: u64,

        /// Canary workflow revision number (vN+1)
        #[arg(long)]
        canary_version: u64,

        /// Canary traffic weight percentage (0..100)
        #[arg(long)]
        weight: u8,

        /// Maximum tolerated canary error rate percentage before auto-rollback
        #[arg(long, default_value_t = DEFAULT_CANARY_MAX_ERROR_RATE_PCT)]
        max_error_rate: f64,

        /// Minimum canary samples required before auto-rollback can trip
        #[arg(long, default_value_t = DEFAULT_CANARY_MIN_SAMPLES)]
        min_samples: u64,

        /// Sliding window size per track
        #[arg(long, default_value_t = DEFAULT_CANARY_WINDOW_SIZE)]
        window_size: usize,

        /// Optional p95 latency ceiling in microseconds for auto-rollback
        #[arg(long)]
        max_p95_latency_us: Option<u64>,

        /// Actor name recorded in the workflow audit log
        #[arg(long, default_value = "cli")]
        actor: String,

        /// Path to SQLite database file (ignored when --url is set)
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Optional live server base URL (e.g. http://127.0.0.1:5678)
        #[arg(long)]
        url: Option<String>,

        /// Optional X-N8N-API-KEY for live server requests (falls back to N8N_API_KEY env var)
        #[arg(long)]
        api_key: Option<String>,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },

    /// Promote the canary revision to become the new 100% stable workflow
    Promote {
        /// Workflow ID
        workflow_id: String,

        /// Actor name recorded in the workflow audit log
        #[arg(long, default_value = "cli")]
        actor: String,

        /// Path to SQLite database file (ignored when --url is set)
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Optional live server base URL (e.g. http://127.0.0.1:5678)
        #[arg(long)]
        url: Option<String>,

        /// Optional X-N8N-API-KEY for live server requests (falls back to N8N_API_KEY env var)
        #[arg(long)]
        api_key: Option<String>,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },

    /// Immediately roll back the canary rollout to 0% canary and keep/restore stable revision
    Rollback {
        /// Workflow ID
        workflow_id: String,

        /// Reason recorded in the canary state and workflow audit log
        #[arg(long, default_value = "manual CLI rollback")]
        reason: String,

        /// Actor name recorded in the workflow audit log
        #[arg(long, default_value = "cli")]
        actor: String,

        /// Path to SQLite database file (ignored when --url is set)
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Optional live server base URL (e.g. http://127.0.0.1:5678)
        #[arg(long)]
        url: Option<String>,

        /// Optional X-N8N-API-KEY for live server requests (falls back to N8N_API_KEY env var)
        #[arg(long)]
        api_key: Option<String>,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum WebhooksAction {
    /// List captured incoming webhook envelopes (strictly secret-redacted)
    List {
        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Optional workflow ID filter
        #[arg(long)]
        workflow_id: Option<String>,

        /// Maximum records to return
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// Inspect a single captured webhook envelope (headers, query, redacted auth, raw body)
    Inspect {
        /// Captured webhook ID
        id: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// Deterministically replay a historical captured webhook against the latest (or overridden) workflow
    Replay {
        /// Captured webhook ID to replay
        #[arg(long)]
        id: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Preview replay outcome without persisting execution or mutating replay counters
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,

        /// Execute replay live and persist the new execution + updated replay counter
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,

        /// Optional workflow JSON file overriding the workflow stored in SQLite
        #[arg(long)]
        workflow: Option<PathBuf>,

        /// Optional encryption key for loading credentials (defaults to N8N_ENCRYPTION_KEY)
        #[arg(long)]
        encryption_key: Option<String>,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SecretsAction {
    /// Atomically re-encrypt all SQLite credentials inside a single transaction with crash-safe rollback
    Rotate {
        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Environment variable name holding the previous master encryption key
        #[arg(long)]
        old_key_env: String,

        /// Environment variable name holding the new master encryption key
        #[arg(long)]
        new_key_env: String,

        /// Emit structured secret-free JSON rotation report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ScheduleAction {
    /// Compute next N DST-aware occurrences (and optional misfire recovery plan) for a 5/6-field cron expression
    Next {
        /// 5-field (`min hour dom month dow`), 6-field (`sec min hour dom month dow`), or macro (`@hourly`, `@daily`, `@weekly`, `@monthly`)
        cron: String,

        /// Number of upcoming occurrences to compute
        #[arg(long, default_value_t = 5)]
        count: usize,

        /// Timezone (`UTC`, fixed offset `+02:00`/`-05:00`, or IANA zone like `America/New_York`, `Europe/Paris`)
        #[arg(long = "tz", alias = "timezone", default_value = "UTC")]
        timezone: String,

        /// Optional reference RFC3339 timestamp (defaults to current UTC time)
        #[arg(long)]
        from: Option<String>,

        /// Optional misfire recovery policy (`skip`, `run-once`, `catch-up`) evaluated when `--last-run` is set
        #[arg(long, default_value = "skip")]
        misfire_policy: String,

        /// Optional previous run RFC3339 timestamp to evaluate missed occurrences up to `--from`
        #[arg(long)]
        last_run: Option<String>,

        /// Maximum missed occurrences to replay when `--misfire-policy catch-up` is active
        #[arg(long)]
        max_catch_up: Option<usize>,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ExecutionsAction {
    /// Full-text search over secret-redacted execution metadata backed by SQLite FTS5
    Search {
        /// FTS5 search query string (terms, phrases, prefixes, boolean operators)
        query: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Optional execution status filter (success | error | waiting | canceled)
        #[arg(long)]
        status: Option<String>,

        /// Optional workflow ID filter
        #[arg(long)]
        workflow_id: Option<String>,

        /// Maximum search hits to return
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// List recent persisted executions
    List {
        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Optional workflow ID filter
        #[arg(long)]
        workflow_id: Option<String>,

        /// Maximum records to return
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum WorkflowAction {
    /// Save a workflow JSON file as a new immutable revision in SQLite WAL
    Save {
        /// Path to the n8n workflow JSON file
        #[arg(long)]
        file: PathBuf,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Revision author identity
        #[arg(long, default_value = "cli")]
        author: String,

        /// Commit/change message
        #[arg(long, default_value = "")]
        message: String,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// List immutable revision history for a workflow
    History {
        /// Workflow ID
        workflow_id: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Maximum revisions to display
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// Compute a semantic node/edge/parameter diff (flagging breaking trigger/webhook/credential changes)
    Diff {
        /// Workflow ID
        workflow_id: String,

        /// Source revision version number
        #[arg(long)]
        from: u64,

        /// Target revision version number (mutually exclusive with --to-file)
        #[arg(long)]
        to: Option<u64>,

        /// Optional candidate workflow JSON file to diff against --from
        #[arg(long)]
        to_file: Option<PathBuf>,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// Roll back a workflow to an earlier immutable revision with full audit trail
    Rollback {
        /// Workflow ID
        workflow_id: String,

        /// Target historical revision version number to restore
        #[arg(long)]
        to: u64,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Actor performing the rollback
        #[arg(long, default_value = "cli")]
        author: String,

        /// Audit reason for rollback
        #[arg(long, default_value = "")]
        reason: String,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// Show immutable save/deploy/rollback audit trail for a workflow
    Audit {
        /// Workflow ID
        workflow_id: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Workspace tenant ID
        #[arg(long, default_value = DEFAULT_TENANT_ID)]
        tenant: String,

        /// Maximum audit entries to return
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DlqAction {
    /// List Dead-Letter Queue entries (strictly secret-redacted)
    List {
        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Tenant ID (defaults to 'default')
        #[arg(long, default_value = "default")]
        tenant: String,

        /// Filter by status (pending | replayed | replay_failed)
        #[arg(long)]
        status: Option<String>,

        /// Filter by workflow ID
        #[arg(long)]
        workflow_id: Option<String>,

        /// Maximum records to return
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// Inspect a single Dead-Letter Queue entry by ID (alias: show)
    #[command(visible_alias = "show")]
    Inspect {
        /// Dead-Letter Queue entry ID (e.g. dlq-...)
        id: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Tenant ID (defaults to 'default')
        #[arg(long, default_value = "default")]
        tenant: String,
    },

    /// Idempotently replay a failed workflow execution from the Dead-Letter Queue
    Replay {
        /// Dead-Letter Queue entry ID to replay (e.g. dlq-...)
        id: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Tenant ID (defaults to 'default')
        #[arg(long, default_value = "default")]
        tenant: String,

        /// Optional encryption key for loading stored credentials (defaults to N8N_ENCRYPTION_KEY)
        #[arg(long)]
        encryption_key: Option<String>,

        /// Resume strictly from the failed node using persisted partial outputs
        #[arg(long)]
        from_failed_node: bool,

        /// Enable live PostgreSQL wire protocol during replay
        #[arg(long)]
        live_postgres: bool,

        /// Emit full JSON replay outcome
        #[arg(long)]
        json: bool,
    },

    /// Purge Dead-Letter Queue entries by ID, status, workflow ID, or all
    Purge {
        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Tenant ID (defaults to 'default')
        #[arg(long, default_value = "default")]
        tenant: String,

        /// Purge a specific DLQ entry ID
        #[arg(long)]
        id: Option<String>,

        /// Purge entries matching status (e.g. replayed | pending | replay_failed)
        #[arg(long)]
        status: Option<String>,

        /// Purge entries matching a specific workflow ID
        #[arg(long)]
        workflow_id: Option<String>,

        /// Confirm purging all entries when no filter is supplied
        #[arg(long)]
        all: bool,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CredentialAction {
    /// Encrypt and store a credential in SQLite using N8N_ENCRYPTION_KEY
    Set {
        /// Path to SQLite database file
        #[arg(long)]
        db: PathBuf,

        /// Unique credential ID
        #[arg(long)]
        id: String,

        /// Human-readable credential name
        #[arg(long)]
        name: String,

        /// Credential type (httpBearerAuth | httpBasicAuth | httpHeaderAuth)
        #[arg(long = "type")]
        cred_type: String,

        /// JSON credential payload (e.g. '{"token":"secret"}')
        #[arg(long)]
        data: String,

        /// Optional encryption key (defaults to N8N_ENCRYPTION_KEY env var)
        #[arg(long)]
        encryption_key: Option<String>,
    },

    /// List stored credential metadata (never prints secret payloads)
    List {
        /// Path to SQLite database file
        #[arg(long)]
        db: PathBuf,
    },

    /// Atomically re-encrypt all stored SQLite credentials from an old key to a new key
    RotateKey {
        /// Path to SQLite database file
        #[arg(long)]
        db: PathBuf,

        /// Previous encryption key (defaults to N8N_OLD_ENCRYPTION_KEY env var)
        #[arg(long)]
        old_key: Option<String>,

        /// New encryption key (defaults to N8N_ENCRYPTION_KEY env var)
        #[arg(long)]
        new_key: Option<String>,
    },
}

fn load_input_items(path: Option<&PathBuf>) -> Result<Vec<Value>, String> {
    let Some(p) = path else {
        return Ok(vec![Value::Object(Map::new())]);
    };
    let raw = fs::read_to_string(p)
        .map_err(|e| format!("failed to read input file '{}': {e}", p.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse input JSON '{}': {e}", p.display()))?;
    match val {
        Value::Array(items) => Ok(items),
        other => Ok(vec![other]),
    }
}

fn run_execute(
    file: &PathBuf,
    input: Option<&PathBuf>,
    as_json: bool,
    max_steps: usize,
    max_items: usize,
    traceparent: Option<&str>,
    otlp_out: Option<&PathBuf>,
) -> Result<(), String> {
    let raw = fs::read_to_string(file)
        .map_err(|e| format!("failed to read workflow '{}': {e}", file.display()))?;
    let wf = parse_workflow(&raw)
        .map_err(|e| format!("failed to parse workflow '{}': {e}", file.display()))?;
    let items = load_input_items(input)?;
    let trace_ctx = match traceparent {
        Some(tp) => Some(parse_traceparent(tp).map_err(|e| e.to_string())?),
        None => None,
    };
    let collector = if otlp_out.is_some() || trace_ctx.is_some() {
        Some(Arc::new(TraceCollector::new("n8n-rs-cli")))
    } else {
        None
    };
    let opts = ExecutionOptions {
        max_steps,
        max_items,
        trace_context: trace_ctx,
        trace_collector: collector.clone(),
        ..ExecutionOptions::default()
    };

    let result = execute_workflow_with_options(&wf, items, &opts)
        .map_err(|e| format!("workflow execution failed: {e}"))?;

    if let (Some(path), Some(tc)) = (otlp_out, collector) {
        let otlp_json = tc.export_otlp_json();
        let pretty = serde_json::to_string_pretty(&otlp_json)
            .map_err(|e| format!("failed serializing OTLP/JSON trace: {e}"))?;
        fs::write(path, format!("{pretty}\n"))
            .map_err(|e| format!("failed writing OTLP/JSON trace '{}': {e}", path.display()))?;
    }

    if as_json {
        let out = serde_json::to_string_pretty(&result)
            .map_err(|e| format!("failed to serialize result: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "Workflow '{}' executed {} step(s) in {} us",
            if wf.name.is_empty() {
                "(unnamed)"
            } else {
                wf.name.as_str()
            },
            result.trace.len(),
            result.total_duration_us
        );
        for step in &result.trace {
            let mut flags = Vec::new();
            if step.disabled {
                flags.push("disabled");
            }
            if step.pinned {
                flags.push("pinned");
            }
            if step.error.is_some() {
                flags.push("error");
            }
            let suffix = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", flags.join(", "))
            };
            println!(
                "  - {} ({}) [run {}]: in={} out={:?} ({} us){}",
                step.node_name,
                step.node_type,
                step.run_index,
                step.input_count,
                step.output_counts,
                step.duration_us,
                suffix
            );
        }
        if !result.http_requests.is_empty() {
            println!("HTTP requests recorded: {}", result.http_requests.len());
        }
        if !result.errors.is_empty() {
            println!("Captured non-fatal errors: {}", result.errors.len());
        }
    }
    Ok(())
}

fn run_validate(file: &PathBuf, as_json: bool) -> Result<bool, String> {
    let raw = fs::read_to_string(file)
        .map_err(|e| format!("failed to read workflow '{}': {e}", file.display()))?;
    let wf = parse_workflow(&raw)
        .map_err(|e| format!("failed to parse workflow '{}': {e}", file.display()))?;
    let report = validate_workflow(&wf);

    if as_json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize validation report: {e}"))?;
        println!("{out}");
    } else {
        let status = if report.valid { "VALID" } else { "INVALID" };
        println!(
            "{status}: '{}' (nodes={}, triggers={}, connections={}, disabled={}, pinned={})",
            if report.workflow_name.is_empty() {
                "(unnamed)"
            } else {
                report.workflow_name.as_str()
            },
            report.node_count,
            report.trigger_count,
            report.connection_count,
            report.disabled_count,
            report.pinned_node_count
        );
        for w in &report.warnings {
            println!("  warning: {w}");
        }
        for e in &report.errors {
            eprintln!("  error: {e}");
        }
    }
    Ok(report.valid)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.info {
        println!(
            "n8n-rs v{} targeting compatibility with n8n-io/n8n (TypeScript/Node.js)",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }

    match cli.command {
        Some(Command::Execute {
            file,
            input,
            json,
            max_steps,
            max_items,
            traceparent,
            otlp_out,
        }) => match run_execute(
            &file,
            input.as_ref(),
            json,
            max_steps,
            max_items,
            traceparent.as_deref(),
            otlp_out.as_ref(),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Validate { file, json }) => match run_validate(&file, json) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Serve {
            workflows,
            db,
            port,
            host,
            encryption_key,
        }) => {
            let cfg = ServerConfig {
                host,
                port,
                workflows_dir: Some(workflows),
                inline_workflows: Vec::new(),
                db_path: Some(db),
                encryption_key,
                ..ServerConfig::default()
            };
            match WebhookServer::run_blocking(cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Credentials { action }) => match run_credentials(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Dlq { action }) => match run_dlq(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Workflow { action }) => match run_workflow_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Debug {
            workflow,
            input,
            breakpoints,
            dump_state,
            continue_after_break,
            json,
            db,
            encryption_key,
            tenant,
            max_steps,
            max_items,
        }) => match run_debug(
            &workflow,
            input.as_ref(),
            &breakpoints,
            dump_state,
            continue_after_break,
            json,
            db.as_ref(),
            encryption_key,
            &tenant,
            max_steps,
            max_items,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Profile {
            workflow,
            runs,
            input,
            json,
            max_steps,
            max_items,
        }) => match run_profile(&workflow, runs, input.as_ref(), json, max_steps, max_items) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Executions { action }) => match run_executions_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Webhooks { action }) => match run_webhooks_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Secrets { action }) => match run_secrets_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Schedule { action }) => match run_schedule_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Lint {
            workflow,
            format,
            allow_hosts,
            disable_rules,
            production,
            fail_on,
            output,
        }) => match run_lint_cmd(
            workflow,
            &format,
            allow_hosts,
            disable_rules,
            production,
            &fail_on,
            output,
        ) {
            Ok(passed) => {
                if passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Chaos {
            workflow,
            inject,
            node,
            input,
            runs,
            max_injections,
            after_calls,
            retry_after,
            error_workflows,
            dlq_db,
            capture_dlq,
            expect_retry_recovery,
            expect_circuit_open,
            expect_error_workflow,
            expect_dlq,
            trace_out,
            json,
            max_steps,
            max_items,
        }) => match run_chaos_cmd(
            workflow,
            inject,
            node,
            input,
            runs,
            max_injections,
            after_calls,
            retry_after,
            error_workflows,
            dlq_db,
            capture_dlq,
            expect_retry_recovery,
            expect_circuit_open,
            expect_error_workflow,
            expect_dlq,
            trace_out,
            json,
            max_steps,
            max_items,
        ) {
            Ok(passed) => {
                if passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Canary { action }) => match run_canary_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        None => {
            println!(
                "n8n-rs v{} — run `n8n-rs execute`, `n8n-rs canary`, `n8n-rs chaos`, `n8n-rs lint`, `n8n-rs debug`, `n8n-rs profile`, `n8n-rs executions`, `n8n-rs webhooks`, `n8n-rs secrets`, `n8n-rs schedule`, `n8n-rs validate`, `n8n-rs serve`, `n8n-rs credentials`, `n8n-rs dlq`, or `n8n-rs workflow`.",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
    }
}

fn run_credentials(action: CredentialAction) -> Result<(), String> {
    match action {
        CredentialAction::Set {
            db,
            id,
            name,
            cred_type,
            data,
            encryption_key,
        } => {
            let cipher = match encryption_key {
                Some(k) => CredentialCipher::from_passphrase(&k),
                None => CredentialCipher::from_env(),
            }
            .map_err(|e| e.to_string())?;
            let payload: Value = serde_json::from_str(&data)
                .map_err(|e| format!("invalid credential JSON payload: {e}"))?;
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            storage
                .save_credential(&cipher, &id, &name, &cred_type, &payload)
                .map_err(|e| e.to_string())?;
            println!("Stored encrypted credential '{name}' (id={id}, type={cred_type})");
            Ok(())
        }
        CredentialAction::List { db } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let list = storage
                .list_credential_summaries()
                .map_err(|e| e.to_string())?;
            let out = serde_json::to_string_pretty(&list)
                .map_err(|e| format!("failed serializing credential list: {e}"))?;
            println!("{out}");
            Ok(())
        }
        CredentialAction::RotateKey {
            db,
            old_key,
            new_key,
        } => {
            let old_cipher = match old_key {
                Some(k) => CredentialCipher::from_passphrase(&k),
                None => {
                    let env_old = std::env::var("N8N_OLD_ENCRYPTION_KEY").map_err(|_| {
                        "missing --old-key and environment variable N8N_OLD_ENCRYPTION_KEY is not set"
                            .to_string()
                    })?;
                    CredentialCipher::from_passphrase(&env_old)
                }
            }
            .map_err(|e| e.to_string())?;
            let new_cipher = match new_key {
                Some(k) => CredentialCipher::from_passphrase(&k),
                None => CredentialCipher::from_env(),
            }
            .map_err(|e| e.to_string())?;
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let rotated = storage
                .rotate_credential_key(&old_cipher, &new_cipher)
                .map_err(|e| e.to_string())?;
            println!("Rotated encryption key for {rotated} credential(s)");
            Ok(())
        }
    }
}

fn run_dlq(action: DlqAction) -> Result<(), String> {
    match action {
        DlqAction::List {
            db,
            tenant,
            status,
            workflow_id,
            limit,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let entries = storage
                .list_dead_letters_for_tenant(
                    &tenant,
                    status.as_deref(),
                    workflow_id.as_deref(),
                    limit,
                )
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&entries)
                    .map_err(|e| format!("failed serializing DLQ list: {e}"))?;
                println!("{out}");
            } else if entries.is_empty() {
                println!("No Dead-Letter Queue entries found.");
            } else {
                for rec in &entries {
                    println!(
                        "{}  status={}  workflow={} ({})  failed_node={}  replays={}  error={}",
                        rec.id,
                        rec.status,
                        rec.workflow_id,
                        rec.workflow_name,
                        rec.failed_node.as_deref().unwrap_or("-"),
                        rec.replay_count,
                        rec.error_message
                    );
                }
            }
            Ok(())
        }
        DlqAction::Inspect { id, db, tenant } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let rec = storage
                .get_dead_letter_for_tenant(&tenant, &id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("dead-letter entry '{id}' not found"))?;
            let out = serde_json::to_string_pretty(&rec)
                .map_err(|e| format!("failed serializing DLQ entry: {e}"))?;
            println!("{out}");
            Ok(())
        }
        DlqAction::Replay {
            id,
            db,
            tenant,
            encryption_key,
            from_failed_node,
            live_postgres,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let cipher_opt =
                match encryption_key.or_else(|| std::env::var("N8N_ENCRYPTION_KEY").ok()) {
                    Some(k) if !k.is_empty() => {
                        Some(CredentialCipher::from_passphrase(&k).map_err(|e| e.to_string())?)
                    }
                    _ => None,
                };
            let credentials = match cipher_opt {
                Some(ref c) => storage
                    .load_all_credentials_for_tenant(&tenant, c)
                    .map_err(|e| e.to_string())?,
                None => std::collections::BTreeMap::new(),
            };
            let opts = ExecutionOptions {
                credentials,
                live_postgres,
                ..ExecutionOptions::default()
            };
            let outcome = storage
                .replay_dead_letter_for_tenant(&tenant, &id, None, &opts, from_failed_node)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&outcome)
                    .map_err(|e| format!("failed serializing replay outcome: {e}"))?;
                println!("{out}");
            } else if outcome.already_replayed {
                println!(
                    "DLQ '{}' already replayed (idempotent no-op) execution_id={} replay_count={}",
                    outcome.dlq_id, outcome.execution_id, outcome.replay_count
                );
            } else {
                println!(
                    "DLQ '{}' replay status={} execution_id={} replay_count={}",
                    outcome.dlq_id, outcome.status, outcome.execution_id, outcome.replay_count
                );
                if let Some(ref err) = outcome.error_message {
                    eprintln!("replay error: {err}");
                }
            }
            if outcome.status == "replayed" || outcome.status == "already_replayed" {
                Ok(())
            } else {
                Err(outcome
                    .error_message
                    .unwrap_or_else(|| format!("DLQ replay '{id}' failed")))
            }
        }
        DlqAction::Purge {
            db,
            tenant,
            id,
            status,
            workflow_id,
            all,
            json,
        } => {
            if id.is_none() && status.is_none() && workflow_id.is_none() && !all {
                return Err(
                    "dlq purge requires --id, --status, --workflow-id, or --all".to_string()
                );
            }
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let purged = storage
                .purge_dead_letters_for_tenant(
                    &tenant,
                    status.as_deref(),
                    workflow_id.as_deref(),
                    id.as_deref(),
                )
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&serde_json::json!({
                    "tenant": tenant,
                    "purged": purged,
                }))
                .map_err(|e| format!("failed serializing purge result: {e}"))?;
                println!("{out}");
            } else {
                println!("Purged {purged} Dead-Letter Queue entry(ies) from tenant '{tenant}'.");
            }
            Ok(())
        }
    }
}

fn run_workflow_cmd(action: WorkflowAction) -> Result<(), String> {
    match action {
        WorkflowAction::Save {
            file,
            db,
            tenant,
            author,
            message,
            json,
        } => {
            let raw = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read workflow '{}': {e}", file.display()))?;
            let wf = parse_workflow(&raw)
                .map_err(|e| format!("failed to parse workflow '{}': {e}", file.display()))?;
            let report = validate_workflow(&wf);
            if !report.valid {
                return Err(format!(
                    "workflow validation failed: {}",
                    report.errors.join("; ")
                ));
            }
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let rev = storage
                .save_workflow_revision_for_tenant(&tenant, &wf, &author, &message)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&rev)
                    .map_err(|e| format!("failed serializing revision: {e}"))?;
                println!("{out}");
            } else {
                println!(
                    "Saved workflow '{}' (tenant={}) revision v{} sha256={}",
                    rev.workflow_id,
                    rev.tenant_id,
                    rev.version,
                    &rev.sha256[..rev.sha256.len().min(12)]
                );
            }
            Ok(())
        }
        WorkflowAction::History {
            workflow_id,
            db,
            tenant,
            limit,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let revs = storage
                .list_workflow_revisions_for_tenant(&tenant, &workflow_id, limit)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&revs)
                    .map_err(|e| format!("failed serializing history: {e}"))?;
                println!("{out}");
            } else if revs.is_empty() {
                println!("No revisions found for workflow '{workflow_id}' (tenant={tenant}).");
            } else {
                for r in &revs {
                    let rb_tag = if let Some(from_v) = r.rollback_from_version {
                        format!(" [rollback->v{from_v}]")
                    } else {
                        String::new()
                    };
                    println!(
                        "v{}  {}  author={}  sha256={}  msg='{}'{}",
                        r.version,
                        r.created_at,
                        r.author,
                        &r.sha256[..r.sha256.len().min(12)],
                        r.message,
                        rb_tag
                    );
                }
            }
            Ok(())
        }
        WorkflowAction::Diff {
            workflow_id,
            from,
            to,
            to_file,
            db,
            tenant,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let diff = match (to, to_file) {
                (Some(to_ver), None) => storage
                    .diff_workflow_revisions_for_tenant(&tenant, &workflow_id, from, to_ver)
                    .map_err(|e| e.to_string())?,
                (None, Some(path)) => {
                    let rev_a = storage
                        .get_workflow_revision_for_tenant(&tenant, &workflow_id, from)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| {
                            format!("workflow '{workflow_id}' revision v{from} not found")
                        })?;
                    let wf_a = parse_workflow(&rev_a.json).map_err(|e| e.to_string())?;
                    let raw_b = fs::read_to_string(&path).map_err(|e| {
                        format!(
                            "failed reading candidate workflow '{}': {e}",
                            path.display()
                        )
                    })?;
                    let wf_b = parse_workflow(&raw_b).map_err(|e| e.to_string())?;
                    let mut d = compute_workflow_diff(&wf_a, &wf_b);
                    d.from_version = Some(from);
                    d
                }
                _ => {
                    return Err("specify exactly one of --to <version> or --to-file <path>".into());
                }
            };
            if json {
                let out = serde_json::to_string_pretty(&diff)
                    .map_err(|e| format!("failed serializing diff: {e}"))?;
                println!("{out}");
            } else {
                println!(
                    "Diff for '{}' (v{} -> {}): {}",
                    workflow_id,
                    from,
                    diff.to_version
                        .map(|v| format!("v{v}"))
                        .unwrap_or_else(|| "file".to_string()),
                    diff.summary
                );
                for n in &diff.nodes_added {
                    println!("  + node '{}' ({})", n.name, n.node_type);
                }
                for n in &diff.nodes_removed {
                    println!("  - node '{}' ({})", n.name, n.node_type);
                }
                for n in &diff.nodes_modified {
                    println!(
                        "  ~ node '{}' (params={}, creds={})",
                        n.node_name,
                        n.parameter_changes.len(),
                        n.credential_changes.len()
                    );
                }
                for bc in &diff.breaking_changes {
                    println!(
                        "  ! BREAKING [{:?}] {}: {}",
                        bc.kind, bc.node_name, bc.description
                    );
                }
            }
            Ok(())
        }
        WorkflowAction::Rollback {
            workflow_id,
            to,
            db,
            tenant,
            author,
            reason,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let outcome = storage
                .rollback_workflow_for_tenant(&tenant, &workflow_id, to, &author, &reason)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&outcome)
                    .map_err(|e| format!("failed serializing rollback outcome: {e}"))?;
                println!("{out}");
            } else {
                println!(
                    "Rolled back '{}' (tenant={}) from v{} to v{} -> new immutable revision v{} (reason='{}')",
                    outcome.workflow_id,
                    outcome.tenant_id,
                    outcome.previous_version,
                    outcome.target_version,
                    outcome.new_version,
                    outcome.reason
                );
            }
            Ok(())
        }
        WorkflowAction::Audit {
            workflow_id,
            db,
            tenant,
            limit,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let records = storage
                .list_workflow_audit_for_tenant(&tenant, &workflow_id, limit)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&records)
                    .map_err(|e| format!("failed serializing audit trail: {e}"))?;
                println!("{out}");
            } else if records.is_empty() {
                println!("No audit entries for workflow '{workflow_id}' (tenant={tenant}).");
            } else {
                for a in &records {
                    println!(
                        "#{} {} action={} v{}->v{} actor={} breaking={} reason='{}'",
                        a.id,
                        a.created_at,
                        a.action,
                        a.from_version.unwrap_or(0),
                        a.to_version,
                        a.actor,
                        a.breaking_changes.len(),
                        a.reason
                    );
                }
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_debug(
    workflow: &PathBuf,
    input: Option<&PathBuf>,
    breakpoints: &[String],
    dump_state: bool,
    continue_after_break: bool,
    as_json: bool,
    db: Option<&PathBuf>,
    encryption_key: Option<String>,
    tenant: &str,
    max_steps: usize,
    max_items: usize,
) -> Result<(), String> {
    let raw = fs::read_to_string(workflow)
        .map_err(|e| format!("failed to read workflow '{}': {e}", workflow.display()))?;
    let wf = parse_workflow(&raw)
        .map_err(|e| format!("failed to parse workflow '{}': {e}", workflow.display()))?;
    let items = load_input_items(input)?;

    let (credentials, cred_cipher, cred_db_path) = if let Some(db_path) = db {
        let storage = Storage::open(db_path).map_err(|e| e.to_string())?;
        let cipher_opt = match encryption_key.or_else(|| std::env::var("N8N_ENCRYPTION_KEY").ok()) {
            Some(k) if !k.is_empty() => {
                Some(CredentialCipher::from_passphrase(&k).map_err(|e| e.to_string())?)
            }
            _ => None,
        };
        let creds = match cipher_opt {
            Some(ref c) => storage
                .load_all_credentials_for_tenant(tenant, c)
                .map_err(|e| e.to_string())?,
            None => BTreeMap::new(),
        };
        (
            creds,
            cipher_opt,
            Some(db_path.to_string_lossy().into_owned()),
        )
    } else {
        (BTreeMap::new(), None, None)
    };

    let opts = ExecutionOptions {
        max_steps,
        max_items,
        credentials,
        credential_store_path: cred_db_path,
        credential_cipher: cred_cipher,
        credential_tenant_id: tenant.to_string(),
        ..ExecutionOptions::default()
    };

    let dbg_opts = DebugOptions {
        breakpoints: breakpoints.iter().cloned().collect::<BTreeSet<_>>(),
        stop_on_breakpoint: !continue_after_break,
        dump_state: dump_state || !breakpoints.is_empty(),
        trace_expressions: true,
    };

    let report = debug_workflow(&wf, items, &opts, &dbg_opts)
        .map_err(|e| format!("workflow debug failed: {e}"))?;

    if as_json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed serializing debug report: {e}"))?;
        println!("{out}");
    } else {
        let wf_label = if report.workflow_name.is_empty() {
            "(unnamed)"
        } else {
            report.workflow_name.as_str()
        };
        println!(
            "Debug '{}' — steps={} completed={} stopped_at={} ({} us)",
            wf_label,
            report.steps.len(),
            report.completed,
            report.stopped_at_breakpoint.as_deref().unwrap_or("-"),
            report.total_duration_us
        );
        for step in &report.steps {
            let bp_tag = if step.breakpoint_hit {
                " [BREAKPOINT]"
            } else {
                ""
            };
            println!(
                "  [step {}] {} ({}) run={} in={} out={:?} ({} us){}",
                step.step_index,
                step.node_name,
                step.node_type,
                step.run_index,
                step.input_count,
                step.output_counts,
                step.duration_us,
                bp_tag
            );
            for dec in &step.branch_decisions {
                println!(
                    "    branch {} ({}): {} item(s) -> {:?}",
                    dec.output_branch, dec.branch_label, dec.item_count, dec.targets
                );
            }
            for expr in &step.expression_traces {
                println!(
                    "    expr [item {}] {}: {} => {}",
                    expr.item_index, expr.param_path, expr.expression, expr.result
                );
            }
            if dump_state || step.breakpoint_hit {
                if !step.inputs.is_empty() {
                    println!(
                        "    inputs: {}",
                        serde_json::to_string(&step.inputs).unwrap_or_default()
                    );
                }
                if !step.outputs.is_empty() {
                    println!(
                        "    outputs: {}",
                        serde_json::to_string(&step.outputs).unwrap_or_default()
                    );
                }
            }
        }
    }
    Ok(())
}

fn run_profile(
    workflow: &PathBuf,
    runs: usize,
    input: Option<&PathBuf>,
    as_json: bool,
    max_steps: usize,
    max_items: usize,
) -> Result<(), String> {
    let raw = fs::read_to_string(workflow)
        .map_err(|e| format!("failed to read workflow '{}': {e}", workflow.display()))?;
    let wf = parse_workflow(&raw)
        .map_err(|e| format!("failed to parse workflow '{}': {e}", workflow.display()))?;
    let items = load_input_items(input)?;
    let opts = ExecutionOptions {
        max_steps,
        max_items,
        ..ExecutionOptions::default()
    };

    let report = profile_workflow(&wf, &items, &opts, runs)
        .map_err(|e| format!("workflow profile failed: {e}"))?;

    if as_json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed serializing profile report: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "Profile '{}' — runs={} items/run={} total_us={} run_p50={}us run_p95={}us run_max={}us ({:.0} items/sec)",
            if report.workflow_name.is_empty() {
                "(unnamed)"
            } else {
                report.workflow_name.as_str()
            },
            report.runs,
            report.input_items_per_run,
            report.total_duration_us,
            report.run_p50_us,
            report.run_p95_us,
            report.run_max_us,
            report.workflow_items_per_sec
        );
        println!("Per-node latency & flamegraph:");
        for (node, frame) in report.nodes.iter().zip(report.flamegraph.iter()) {
            println!(
                "  {:<24} runs={:<4} p50={:>6}us p95={:>6}us max={:>6}us {:>5.1}% |{}",
                node.node_name,
                node.executions,
                node.p50_us,
                node.p95_us,
                node.max_us,
                node.pct_of_total_time,
                frame.bar
            );
        }
    }
    Ok(())
}

fn run_executions_cmd(action: ExecutionsAction) -> Result<(), String> {
    match action {
        ExecutionsAction::Search {
            query,
            db,
            tenant,
            status,
            workflow_id,
            limit,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let hits = storage
                .search_executions_for_tenant(
                    &tenant,
                    &query,
                    status.as_deref(),
                    workflow_id.as_deref(),
                    limit,
                )
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&hits)
                    .map_err(|e| format!("failed serializing search hits: {e}"))?;
                println!("{out}");
            } else if hits.is_empty() {
                println!("No executions matched query '{query}' (tenant={tenant}).");
            } else {
                for h in &hits {
                    println!(
                        "{}  status={}  workflow={} ({})  failed_node={}  rank={:.3}  snippet={}",
                        h.execution_id,
                        h.status,
                        h.workflow_id,
                        h.workflow_name,
                        h.failed_node.as_deref().unwrap_or("-"),
                        h.rank,
                        h.snippet
                    );
                }
            }
            Ok(())
        }
        ExecutionsAction::List {
            db,
            tenant,
            workflow_id,
            limit,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let rows = storage
                .list_executions_for_tenant(&tenant, workflow_id.as_deref(), limit)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&rows)
                    .map_err(|e| format!("failed serializing executions: {e}"))?;
                println!("{out}");
            } else if rows.is_empty() {
                println!("No executions found (tenant={tenant}).");
            } else {
                for r in &rows {
                    println!(
                        "{}  status={}  workflow={} ({})  trigger={}  duration={}us",
                        r.id,
                        r.status,
                        r.workflow_id,
                        r.workflow_name,
                        r.trigger_type,
                        r.duration_us
                    );
                }
            }
            Ok(())
        }
    }
}

fn run_webhooks_cmd(action: WebhooksAction) -> Result<(), String> {
    match action {
        WebhooksAction::List {
            db,
            tenant,
            workflow_id,
            limit,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let rows = storage
                .list_captured_webhooks_for_tenant(&tenant, workflow_id.as_deref(), limit)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&rows)
                    .map_err(|e| format!("failed serializing captured webhooks: {e}"))?;
                println!("{out}");
            } else if rows.is_empty() {
                println!("No captured webhooks found (tenant={tenant}).");
            } else {
                for r in &rows {
                    println!(
                        "{}  {} {}  status={}  workflow={}  replays={}  captured={}",
                        r.id,
                        r.method,
                        r.path,
                        r.status_code,
                        r.workflow_id,
                        r.replay_count,
                        r.captured_at
                    );
                }
            }
            Ok(())
        }
        WebhooksAction::Inspect {
            id,
            db,
            tenant,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let Some(rec) = storage
                .get_captured_webhook_for_tenant(&tenant, &id)
                .map_err(|e| e.to_string())?
            else {
                return Err(format!(
                    "captured webhook '{id}' not found in tenant '{tenant}'"
                ));
            };
            if json {
                let out = serde_json::to_string_pretty(&rec)
                    .map_err(|e| format!("failed serializing captured webhook: {e}"))?;
                println!("{out}");
            } else {
                println!("Captured Webhook: {} (tenant={})", rec.id, rec.tenant_id);
                println!("  Request:  {} {}", rec.method, rec.path);
                println!(
                    "  Workflow: {} ({}) [node={}]",
                    rec.workflow_id, rec.workflow_name, rec.node_name
                );
                println!(
                    "  Status:   {} | Auth: {} (verified={}) | Replays: {}",
                    rec.status_code, rec.auth_mode, rec.auth_verified, rec.replay_count
                );
                println!(
                    "  Headers:  {}",
                    serde_json::to_string(&rec.headers).unwrap_or_default()
                );
                println!(
                    "  Query:    {}",
                    serde_json::to_string(&rec.query).unwrap_or_default()
                );
                println!(
                    "  Body:     {}",
                    serde_json::to_string(&rec.body).unwrap_or_default()
                );
            }
            Ok(())
        }
        WebhooksAction::Replay {
            id,
            db,
            tenant,
            dry_run,
            apply,
            workflow,
            encryption_key,
            json,
        } => {
            // Safe-by-default: require explicit `--apply` to persist side effects; otherwise dry-run
            let is_dry_run = dry_run || !apply;
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let wf_override = match workflow {
                Some(ref p) => {
                    let raw = fs::read_to_string(p)
                        .map_err(|e| format!("failed reading workflow '{}': {e}", p.display()))?;
                    Some(parse_workflow(&raw).map_err(|e| e.to_string())?)
                }
                None => None,
            };
            let cipher_opt =
                match encryption_key.or_else(|| std::env::var("N8N_ENCRYPTION_KEY").ok()) {
                    Some(k) if !k.is_empty() => {
                        Some(CredentialCipher::from_passphrase(&k).map_err(|e| e.to_string())?)
                    }
                    _ => None,
                };
            let credentials = match cipher_opt {
                Some(ref c) => storage
                    .load_all_credentials_for_tenant(&tenant, c)
                    .map_err(|e| e.to_string())?,
                None => BTreeMap::new(),
            };
            let opts = ExecutionOptions {
                credentials,
                credential_store_path: Some(db.to_string_lossy().into_owned()),
                credential_cipher: cipher_opt,
                credential_tenant_id: tenant.clone(),
                ..ExecutionOptions::default()
            };
            let outcome = storage
                .replay_captured_webhook_for_tenant(
                    &tenant,
                    &id,
                    wf_override.as_ref(),
                    &opts,
                    is_dry_run,
                )
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&outcome)
                    .map_err(|e| format!("failed serializing webhook replay outcome: {e}"))?;
                println!("{out}");
            } else {
                println!(
                    "Webhook replay {} [mode={}] status={} execution_id={} replay_count={}",
                    outcome.capture_id,
                    if outcome.dry_run { "dry-run" } else { "apply" },
                    outcome.status,
                    outcome.execution_id.as_deref().unwrap_or("-"),
                    outcome.replay_count
                );
                if let Some(ref err) = outcome.error_message {
                    println!("  error: {err}");
                }
            }
            Ok(())
        }
    }
}

fn run_secrets_cmd(action: SecretsAction) -> Result<(), String> {
    match action {
        SecretsAction::Rotate {
            db,
            old_key_env,
            new_key_env,
            json,
        } => {
            let old_key = std::env::var(&old_key_env).map_err(|_| {
                format!("environment variable '{old_key_env}' for old encryption key is not set")
            })?;
            let new_key = std::env::var(&new_key_env).map_err(|_| {
                format!("environment variable '{new_key_env}' for new encryption key is not set")
            })?;
            let old_cipher = CredentialCipher::from_passphrase(&old_key)
                .map_err(|e| format!("invalid old encryption key from '{old_key_env}': {e}"))?;
            let new_cipher = CredentialCipher::from_passphrase(&new_key)
                .map_err(|e| format!("invalid new encryption key from '{new_key_env}': {e}"))?;
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let report = storage
                .rotate_credentials_atomic(&old_cipher, &new_cipher)
                .map_err(|e| format!("atomic key rotation failed (rolled back): {e}"))?;
            if json {
                let out = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("failed serializing rotation report: {e}"))?;
                println!("{out}");
            } else {
                println!(
                    "Rotated {} credential(s) atomically across {} tenant(s) [{} -> {}] verified={}",
                    report.rotated_count,
                    report.tenants_rotated.len(),
                    report.old_key_fingerprint,
                    report.new_key_fingerprint,
                    report.verified
                );
            }
            Ok(())
        }
    }
}

fn run_schedule_cmd(action: ScheduleAction) -> Result<(), String> {
    match action {
        ScheduleAction::Next {
            cron,
            count,
            timezone,
            from,
            misfire_policy,
            last_run,
            max_catch_up,
            json,
        } => {
            let sched = CronSchedule::parse(&cron).map_err(|e| e.to_string())?;
            let tz = ScheduleTimezone::parse(&timezone).map_err(|e| e.to_string())?;
            let from_dt: DateTime<Utc> = match from.as_deref() {
                Some(s) => DateTime::parse_from_rfc3339(s)
                    .map(|dt| dt.with_timezone(&Utc))
                    .map_err(|e| format!("invalid --from timestamp '{s}': {e}"))?,
                None => Utc::now(),
            };
            let occurrences = sched
                .next_n(from_dt, count, &tz)
                .map_err(|e| e.to_string())?;
            let misfire = if let Some(ref lr_str) = last_run {
                let lr_dt = DateTime::parse_from_rfc3339(lr_str)
                    .map(|dt| dt.with_timezone(&Utc))
                    .map_err(|e| format!("invalid --last-run timestamp '{lr_str}': {e}"))?;
                let pol = MisfirePolicy::parse(&misfire_policy, max_catch_up)
                    .map_err(|e| e.to_string())?;
                Some(
                    sched
                        .evaluate_misfire_window(&tz, lr_dt, from_dt, pol)
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };

            if json {
                let payload = serde_json::json!({
                    "cron": sched.expression(),
                    "has_seconds": sched.has_seconds_field(),
                    "timezone": tz.name(),
                    "from": from_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    "occurrences": occurrences,
                    "misfire": misfire,
                });
                let out = serde_json::to_string_pretty(&payload)
                    .map_err(|e| format!("failed serializing schedule output: {e}"))?;
                println!("{out}");
            } else {
                println!(
                    "Schedule '{}' (tz={}, from={}):",
                    sched.expression(),
                    tz.name(),
                    from_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                );
                for (idx, occ) in occurrences.iter().enumerate() {
                    let dst_tag = if occ.dst_adjusted {
                        " [DST-ADJUSTED]"
                    } else if occ.is_dst {
                        " [DST]"
                    } else {
                        ""
                    };
                    println!(
                        "  {:>2}. {} (utc={}){}",
                        idx + 1,
                        occ.local_rfc3339,
                        occ.utc_rfc3339,
                        dst_tag
                    );
                }
                if let Some(ref m) = misfire {
                    println!(
                        "Misfire [policy={}]: missed={} to_fire={} skipped={}",
                        m.policy,
                        m.missed_total,
                        m.to_fire.len(),
                        m.skipped_count
                    );
                }
            }
            Ok(())
        }
    }
}

fn run_lint_cmd(
    workflow: PathBuf,
    format: &str,
    allow_hosts: Vec<String>,
    disable_rules: Vec<String>,
    production: bool,
    fail_on: &str,
    output: Option<PathBuf>,
) -> Result<bool, String> {
    let raw = fs::read_to_string(&workflow)
        .map_err(|e| format!("failed reading workflow '{}': {e}", workflow.display()))?;
    let opts = LintOptions {
        allowed_hosts: allow_hosts.into_iter().collect(),
        disabled_rules: disable_rules.into_iter().collect(),
        treat_as_production: production,
    };
    let report = lint_workflow_json(&raw, &opts).map_err(|e| e.to_string())?;
    let artifact_uri = workflow.to_string_lossy().replace('\\', "/");

    let rendered = match format.trim().to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed serializing lint report JSON: {e}"))?,
        "sarif" => {
            let sarif = report.to_sarif_json(&artifact_uri);
            serde_json::to_string_pretty(&sarif)
                .map_err(|e| format!("failed serializing SARIF 2.1.0 JSON: {e}"))?
        }
        "text" => {
            let mut lines = Vec::new();
            lines.push(format!(
                "Lint '{}' ({} nodes): {} error(s), {} warning(s), {} note(s)",
                report.workflow_name,
                report.node_count,
                report.error_count,
                report.warning_count,
                report.note_count
            ));
            for f in &report.findings {
                lines.push(format!(
                    "  [{}] {} (line {}, node='{}', path={}): {}",
                    f.severity.as_sarif_level().to_uppercase(),
                    f.rule_id,
                    f.line,
                    f.node_name,
                    f.json_path,
                    f.message
                ));
                lines.push(format!("    remediation: {}", f.remediation));
            }
            lines.join("\n")
        }
        other => {
            return Err(format!(
                "unsupported --format '{other}' (expected text | json | sarif)"
            ));
        }
    };

    if let Some(out_path) = output {
        fs::write(&out_path, format!("{rendered}\n"))
            .map_err(|e| format!("failed writing lint report '{}': {e}", out_path.display()))?;
    } else {
        println!("{rendered}");
    }

    let passed = match fail_on.trim().to_ascii_lowercase().as_str() {
        "none" => true,
        "warning" => report.error_count == 0 && report.warning_count == 0,
        "error" => report.error_count == 0,
        other => {
            return Err(format!(
                "unsupported --fail-on '{other}' (expected error | warning | none)"
            ));
        }
    };
    Ok(passed)
}

#[allow(clippy::too_many_arguments)]
fn run_chaos_cmd(
    workflow: PathBuf,
    inject: Vec<String>,
    node: Vec<String>,
    input: Option<PathBuf>,
    runs: usize,
    max_injections: Option<usize>,
    after_calls: usize,
    retry_after: u64,
    error_workflow_paths: Vec<PathBuf>,
    dlq_db: Option<PathBuf>,
    capture_dlq: bool,
    expect_retry_recovery: bool,
    expect_circuit_open: bool,
    expect_error_workflow: bool,
    expect_dlq: bool,
    trace_out: Option<PathBuf>,
    as_json: bool,
    max_steps: usize,
    max_items: usize,
) -> Result<bool, String> {
    let raw = fs::read_to_string(&workflow)
        .map_err(|e| format!("failed reading workflow '{}': {e}", workflow.display()))?;
    let wf = parse_workflow(&raw)
        .map_err(|e| format!("failed parsing workflow '{}': {e}", workflow.display()))?;
    let items = load_input_items(input.as_ref())?;

    let rule_count = inject.len().max(node.len());
    let mut rules = Vec::with_capacity(rule_count);
    for idx in 0..rule_count {
        let fault_raw = inject
            .get(idx)
            .or_else(|| inject.last())
            .map(String::as_str)
            .unwrap_or("http_500");
        let node_name = node
            .get(idx)
            .or_else(|| node.last())
            .cloned()
            .unwrap_or_else(|| "*".to_string());
        let fault = ChaosFaultKind::parse(fault_raw).map_err(|e| e.to_string())?;
        rules.push(ChaosFaultRule {
            node_name,
            fault,
            after_calls,
            max_injections,
            retry_after_secs: retry_after.max(1),
            rate_percent: 100,
            seed: DEFAULT_CHAOS_SEED,
        });
    }

    let mut error_workflows = BTreeMap::new();
    for ew_path in error_workflow_paths {
        let ew_raw = fs::read_to_string(&ew_path)
            .map_err(|e| format!("failed reading error workflow '{}': {e}", ew_path.display()))?;
        let ew = parse_workflow(&ew_raw)
            .map_err(|e| format!("failed parsing error workflow '{}': {e}", ew_path.display()))?;
        if let Some(ref id) = ew.id {
            if !id.is_empty() {
                error_workflows.insert(id.clone(), ew.clone());
            }
        }
        if !ew.name.is_empty() {
            error_workflows.insert(ew.name.clone(), ew);
        }
    }

    let cfg = ChaosExperimentConfig {
        rules,
        runs: runs.max(1),
        error_workflows,
        sub_workflows: BTreeMap::new(),
        dlq_db_path: dlq_db,
        capture_dlq: capture_dlq || expect_dlq,
        tenant_id: DEFAULT_TENANT_ID.to_string(),
        collect_otlp_traces: trace_out.is_some(),
        resilience: None,
        base_options: ExecutionOptions {
            max_steps,
            max_items,
            ..ExecutionOptions::default()
        },
        expectations: ChaosExpectations {
            expect_retry_recovery,
            expect_circuit_open,
            expect_error_workflow,
            expect_dlq_capture: expect_dlq,
            min_injections: Some(1),
        },
    };

    let report = run_chaos_experiment(&wf, items, &cfg).map_err(|e| e.to_string())?;

    if let (Some(ref path), Some(ref otlp)) = (trace_out, &report.otlp_trace) {
        let pretty = serde_json::to_string_pretty(otlp)
            .map_err(|e| format!("failed serializing OTLP trace: {e}"))?;
        fs::write(path, format!("{pretty}\n"))
            .map_err(|e| format!("failed writing OTLP trace '{}': {e}", path.display()))?;
    }

    if as_json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed serializing chaos report JSON: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "Chaos '{}' ({} run(s), {} injection(s)): ok={}, retry_recovered={}, error_wf={}, circuit_open={}, dlq={}, failed={}",
            report.workflow_name,
            report.total_runs,
            report.total_injections,
            report.succeeded_runs,
            report.recovered_via_retry_runs,
            report.error_workflow_handled_runs,
            report.circuit_short_circuited_runs,
            report.dlq_captured_runs,
            report.unhandled_failed_runs,
        );
        for check in &report.verdict.checks {
            println!(
                "  [{}] {}: {}",
                if check.passed { "PASS" } else { "FAIL" },
                check.name,
                check.detail
            );
        }
    }

    Ok(report.verdict.passed)
}

fn canary_http_headers(api_key: Option<&str>) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_string(), "application/json".to_string());
    let key = api_key
        .map(str::to_string)
        .or_else(|| std::env::var("N8N_API_KEY").ok())
        .filter(|s| !s.trim().is_empty());
    if let Some(k) = key {
        headers.insert("X-N8N-API-KEY".to_string(), k);
    }
    headers
}

fn print_canary_record(rec: &CanaryRolloutRecord, as_json: bool) -> Result<(), String> {
    if as_json {
        let out = serde_json::to_string_pretty(rec)
            .map_err(|e| format!("failed serializing canary JSON: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "Canary '{}' [tenant={}] state={} weight={}% stable=v{} canary=v{}",
            rec.workflow_id,
            rec.tenant_id,
            rec.state.as_str(),
            rec.weight_pct,
            rec.stable_version,
            rec.canary_version
        );
        println!(
            "  stable : reqs={} errs={} window_err={:.2}% p50={}us p95={}us max={}us",
            rec.stable_stats.total_requests,
            rec.stable_stats.total_errors,
            rec.stable_stats.error_rate_pct,
            rec.stable_stats.p50_latency_us,
            rec.stable_stats.p95_latency_us,
            rec.stable_stats.max_latency_us
        );
        println!(
            "  canary : reqs={} errs={} window_err={:.2}% p50={}us p95={}us max={}us (budget: max_err={:.2}%, min_samples={})",
            rec.canary_stats.total_requests,
            rec.canary_stats.total_errors,
            rec.canary_stats.error_rate_pct,
            rec.canary_stats.p50_latency_us,
            rec.canary_stats.p95_latency_us,
            rec.canary_stats.max_latency_us,
            rec.max_error_rate_pct,
            rec.min_samples
        );
        if let Some(ref reason) = rec.rollback_reason {
            println!("  rollback_reason: {reason}");
        }
    }
    Ok(())
}

fn run_canary_cmd(action: CanaryAction) -> Result<(), String> {
    match action {
        CanaryAction::Status {
            workflow_id,
            db,
            tenant,
            url,
            api_key,
            json,
        } => {
            if let Some(base_url) = url {
                let wfid = workflow_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        "workflow_id is required when querying live server via --url".to_string()
                    })?;
                let endpoint = format!(
                    "{}/api/v1/workflows/{}/canary",
                    base_url.trim_end_matches('/'),
                    wfid
                );
                let resp = execute_http_request(&HttpRequestSpec {
                    method: "GET".to_string(),
                    url: endpoint,
                    headers: canary_http_headers(api_key.as_deref()),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: None,
                    timeout_ms: 10_000,
                })
                .map_err(|e| format!("HTTP canary status failed: {e}"))?;
                if resp.status >= 400 {
                    return Err(format!(
                        "server returned HTTP {}: {}",
                        resp.status, resp.body_text
                    ));
                }
                let rec: CanaryRolloutRecord = serde_json::from_value(resp.body_json)
                    .map_err(|e| format!("invalid canary status response: {e}"))?;
                return print_canary_record(&rec, json);
            }

            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            if let Some(wfid) = workflow_id {
                let bundle = storage
                    .get_canary_bundle_for_tenant(&tenant, &wfid)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| {
                        format!("no canary rollout configured for workflow '{wfid}' in tenant '{tenant}'")
                    })?;
                print_canary_record(&bundle.record, json)
            } else {
                let list = storage
                    .list_canary_rollouts_for_tenant(&tenant)
                    .map_err(|e| e.to_string())?;
                if json {
                    let out = serde_json::to_string_pretty(&list)
                        .map_err(|e| format!("failed serializing canary list: {e}"))?;
                    println!("{out}");
                } else if list.is_empty() {
                    println!("No canary rollouts found for tenant '{tenant}'.");
                } else {
                    for rec in &list {
                        print_canary_record(rec, false)?;
                    }
                }
                Ok(())
            }
        }
        CanaryAction::Set {
            workflow_id,
            stable_version,
            canary_version,
            weight,
            max_error_rate,
            min_samples,
            window_size,
            max_p95_latency_us,
            actor,
            db,
            tenant,
            url,
            api_key,
            json,
        } => {
            let policy = CanaryPolicyConfig {
                stable_version,
                canary_version,
                weight_pct: weight,
                max_error_rate_pct: max_error_rate,
                min_samples,
                window_size,
                max_p95_latency_us,
                auto_rollback: true,
            }
            .validate()
            .map_err(|e| e.to_string())?;

            if let Some(base_url) = url {
                let endpoint = format!(
                    "{}/api/v1/workflows/{}/canary",
                    base_url.trim_end_matches('/'),
                    workflow_id
                );
                let body_val = serde_json::to_value(&policy)
                    .map_err(|e| format!("failed encoding canary policy: {e}"))?;
                let resp = execute_http_request(&HttpRequestSpec {
                    method: "POST".to_string(),
                    url: endpoint,
                    headers: canary_http_headers(api_key.as_deref()),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(body_val),
                    timeout_ms: 10_000,
                })
                .map_err(|e| format!("HTTP canary set failed: {e}"))?;
                if resp.status >= 400 {
                    return Err(format!(
                        "server returned HTTP {}: {}",
                        resp.status, resp.body_text
                    ));
                }
                let rec: CanaryRolloutRecord = serde_json::from_value(resp.body_json)
                    .map_err(|e| format!("invalid canary response: {e}"))?;
                return print_canary_record(&rec, json);
            }

            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let bundle = storage
                .configure_canary_for_tenant(&tenant, &workflow_id, &policy, &actor)
                .map_err(|e| e.to_string())?;
            print_canary_record(&bundle.record, json)
        }
        CanaryAction::Promote {
            workflow_id,
            actor,
            db,
            tenant,
            url,
            api_key,
            json,
        } => {
            if let Some(base_url) = url {
                let endpoint = format!(
                    "{}/api/v1/workflows/{}/canary/promote",
                    base_url.trim_end_matches('/'),
                    workflow_id
                );
                let resp = execute_http_request(&HttpRequestSpec {
                    method: "POST".to_string(),
                    url: endpoint,
                    headers: canary_http_headers(api_key.as_deref()),
                    query: BTreeMap::new(),
                    body: Some("{}".to_string()),
                    body_json: None,
                    timeout_ms: 10_000,
                })
                .map_err(|e| format!("HTTP canary promote failed: {e}"))?;
                if resp.status >= 400 {
                    return Err(format!(
                        "server returned HTTP {}: {}",
                        resp.status, resp.body_text
                    ));
                }
                let rec: CanaryRolloutRecord = serde_json::from_value(resp.body_json)
                    .map_err(|e| format!("invalid canary promote response: {e}"))?;
                return print_canary_record(&rec, json);
            }

            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let (bundle, _) = storage
                .promote_canary_for_tenant(&tenant, &workflow_id, &actor)
                .map_err(|e| e.to_string())?;
            print_canary_record(&bundle.record, json)
        }
        CanaryAction::Rollback {
            workflow_id,
            reason,
            actor,
            db,
            tenant,
            url,
            api_key,
            json,
        } => {
            if let Some(base_url) = url {
                let endpoint = format!(
                    "{}/api/v1/workflows/{}/canary/rollback",
                    base_url.trim_end_matches('/'),
                    workflow_id
                );
                let resp = execute_http_request(&HttpRequestSpec {
                    method: "POST".to_string(),
                    url: endpoint,
                    headers: canary_http_headers(api_key.as_deref()),
                    query: BTreeMap::new(),
                    body: None,
                    body_json: Some(serde_json::json!({ "reason": reason })),
                    timeout_ms: 10_000,
                })
                .map_err(|e| format!("HTTP canary rollback failed: {e}"))?;
                if resp.status >= 400 {
                    return Err(format!(
                        "server returned HTTP {}: {}",
                        resp.status, resp.body_text
                    ));
                }
                let rec: CanaryRolloutRecord = serde_json::from_value(resp.body_json)
                    .map_err(|e| format!("invalid canary rollback response: {e}"))?;
                return print_canary_record(&rec, json);
            }

            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let (bundle, _) = storage
                .rollback_canary_for_tenant(&tenant, &workflow_id, &actor, &reason, false)
                .map_err(|e| e.to_string())?;
            print_canary_record(&bundle.record, json)
        }
    }
}
