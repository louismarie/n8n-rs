use crate::engine::{execute_workflow_capturing_failure, ExecutionOptions};
use crate::error::EngineError;
use crate::postgres_wire::redact_postgres_url;
use crate::storage::{
    redact_credential_secrets, redact_secrets_in_value, CredentialRecord, DEFAULT_TENANT_ID,
};
use crate::telemetry::{
    now_unix_nanos, parse_traceparent, OtlpAnyValue, OtlpSpan, OtlpSpanKind, OtlpStatusCode,
    TraceCollector, TraceContext,
};
use crate::workflow::{parse_workflow, Workflow};
use postgres::{Client, NoTls, Row};
use rand::RngCore;
use rusqlite::{params, Connection, ErrorCode, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default optimistic lease duration in milliseconds (30 seconds).
pub const DEFAULT_CLUSTER_LEASE_TTL_MS: u64 = 30_000;
/// Default periodic lease heartbeat renewal interval in milliseconds (10 seconds).
pub const DEFAULT_CLUSTER_HEARTBEAT_MS: u64 = 10_000;
/// Default maximum CAS retry rounds when competing workers race on the same row.
pub const DEFAULT_CLUSTER_MAX_CAS_RETRIES: usize = 64;
/// Default cluster job table name.
pub const DEFAULT_CLUSTER_TABLE: &str = "cluster_jobs";

/// Canonical SQL query templates used across both SQLite and PostgreSQL 16 backends.
///
/// Exposed for static lock-free verification: ZERO `SELECT ... FOR UPDATE`, `FOR SHARE`,
/// `SKIP LOCKED`, `pg_advisory_lock`, `LOCK TABLE`, or `BEGIN EXCLUSIVE` clauses are permitted.
pub const CLUSTER_SQL_TEMPLATES: &[&str] = &[
    // 1. Atomic conditional claim (primary single-statement lock-free UPDATE ... RETURNING)
    "UPDATE {table} SET status = 'leased', worker_id = $1, lease_token = $2, \
     lease_version = lease_version + 1, lease_expires_at = $3, attempt = attempt + 1, \
     takeover_count = CASE WHEN status = 'leased' THEN takeover_count + 1 ELSE takeover_count END, \
     updated_at_ms = $4 \
     WHERE job_id = (SELECT job_id FROM {table} WHERE ((status = 'queued' AND available_at_ms <= $4) \
     OR (status = 'leased' AND lease_expires_at < $4)) AND attempt < max_attempts \
     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT 1) \
     AND ((status = 'queued' AND available_at_ms <= $4) OR (status = 'leased' AND lease_expires_at < $4)) \
     AND attempt < max_attempts RETURNING ...",
    // 2. Contention fallback candidate scan (read-only SELECT without any locking clause)
    "SELECT job_id, lease_version FROM {table} WHERE ((status = 'queued' AND available_at_ms <= $1) \
     OR (status = 'leased' AND lease_expires_at < $1)) AND attempt < max_attempts \
     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT 16",
    // 3. Optimistic CAS conditional claim on specific (job_id, lease_version)
    "UPDATE {table} SET status = 'leased', worker_id = $1, lease_token = $2, \
     lease_version = lease_version + 1, lease_expires_at = $3, attempt = attempt + 1, \
     takeover_count = CASE WHEN status = 'leased' THEN takeover_count + 1 ELSE takeover_count END, \
     updated_at_ms = $4 \
     WHERE job_id = $5 AND lease_version = $6 \
     AND ((status = 'queued' AND available_at_ms <= $4) OR (status = 'leased' AND lease_expires_at < $4)) \
     AND attempt < max_attempts RETURNING ...",
    // 4. Conditional heartbeat lease renewal fenced by (worker_id, lease_token, lease_version)
    "UPDATE {table} SET lease_expires_at = $1, updated_at_ms = $2 \
     WHERE job_id = $3 AND status = 'leased' AND worker_id = $4 AND lease_token = $5 \
     AND lease_version = $6 AND lease_expires_at >= $2 RETURNING lease_expires_at",
    // 5. Idempotent exactly-once completion fenced by (worker_id, lease_token, lease_version, lease_expires_at)
    "UPDATE {table} SET status = 'completed', lease_expires_at = 0, updated_at_ms = $1, \
     completed_at_ms = $1, execution_id = $2, result_json = $3, last_error = NULL \
     WHERE job_id = $4 AND status = 'leased' AND worker_id = $5 AND lease_token = $6 \
     AND lease_version = $7 AND lease_expires_at >= $1 RETURNING job_id",
    // 6. Conditional failure requeue or dead-letter transition
    "UPDATE {table} SET status = CASE WHEN attempt >= max_attempts THEN 'dead_letter' ELSE 'queued' END, \
     worker_id = CASE WHEN attempt >= max_attempts THEN worker_id ELSE NULL END, \
     lease_token = CASE WHEN attempt >= max_attempts THEN lease_token ELSE NULL END, \
     lease_expires_at = 0, \
     available_at_ms = CASE WHEN attempt >= max_attempts THEN available_at_ms ELSE $1 END, \
     updated_at_ms = $2, last_error = $3 \
     WHERE job_id = $4 AND status = 'leased' AND worker_id = $5 AND lease_token = $6 \
     AND lease_version = $7 RETURNING status, attempt, max_attempts",
    // 7. Lock-free exhausted-lease reaper
    "UPDATE {table} SET status = 'dead_letter', lease_expires_at = 0, updated_at_ms = $1, \
     last_error = COALESCE(last_error, 'worker lease expired after max_attempts') \
     WHERE status = 'leased' AND lease_expires_at < $1 AND attempt >= max_attempts RETURNING job_id",
];

/// Verifies that every cluster SQL template is strictly lock-free (zero `FOR UPDATE`, `FOR SHARE`,
/// `SKIP LOCKED`, `ADVISORY`, `LOCK TABLE`, `BEGIN EXCLUSIVE`, or `BEGIN IMMEDIATE`).
pub fn verify_lock_free_sql_invariants() -> Result<(), EngineError> {
    const FORBIDDEN: &[&str] = &[
        "FOR UPDATE",
        "FOR SHARE",
        "SKIP LOCKED",
        "ADVISORY",
        "LOCK TABLE",
        "BEGIN EXCLUSIVE",
        "BEGIN IMMEDIATE",
    ];
    for (idx, sql) in CLUSTER_SQL_TEMPLATES.iter().enumerate() {
        let upper = sql.to_ascii_uppercase();
        for tok in FORBIDDEN {
            if upper.contains(tok) {
                return Err(EngineError::InvalidWorkflow(format!(
                    "cluster SQL template #{idx} violated lock-free invariant (found '{tok}')"
                )));
            }
        }
    }
    Ok(())
}

/// Validates a SQL table identifier to prevent SQL injection when custom table names are used.
fn validate_table_name(table: &str) -> Result<String, EngineError> {
    let trimmed = table.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(EngineError::InvalidInput(
            "cluster table name must be 1..=63 characters".into(),
        ));
    }
    let mut chars = trimmed.chars();
    let first = chars.next().unwrap_or(' ');
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(EngineError::InvalidInput(format!(
            "invalid cluster table name '{trimmed}': must start with ASCII letter or '_'"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(EngineError::InvalidInput(format!(
            "invalid cluster table name '{trimmed}': only ASCII letters, digits, and '_' allowed"
        )));
    }
    Ok(trimmed.to_string())
}

/// Generates a CSPRNG random lowercase hex ID with prefix.
fn generate_cluster_id(prefix: &str) -> String {
    let mut buf = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    format!("{prefix}-{}", hex::encode(buf))
}

/// Returns current Unix timestamp in milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(1_700_000_000_000)
}

fn hash_worker_id(worker_id: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in worker_id.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h as usize
}

/// Input payload for enqueueing a job into a distributed cluster queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnqueueClusterJob {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub workflow_json: String,
    #[serde(default = "default_trigger_type")]
    pub trigger_type: String,
    #[serde(default)]
    pub input_items: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: i32,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedupe_key: Option<String>,
}

fn default_tenant() -> String {
    DEFAULT_TENANT_ID.to_string()
}

fn default_trigger_type() -> String {
    "cluster".to_string()
}

fn default_max_attempts() -> i32 {
    3
}

impl EnqueueClusterJob {
    /// Builds an enqueue request directly from a parsed [`Workflow`].
    pub fn from_workflow(
        wf: &Workflow,
        input_items: Vec<Value>,
        max_attempts: i32,
    ) -> Result<Self, EngineError> {
        let wf_id = wf
            .id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| wf.name.clone());
        let wf_json = serde_json::to_string(wf)?;
        Ok(Self {
            job_id: None,
            tenant_id: DEFAULT_TENANT_ID.to_string(),
            workflow_id: wf_id,
            workflow_name: wf.name.clone(),
            workflow_json: wf_json,
            trigger_type: "cluster".to_string(),
            input_items,
            traceparent: None,
            max_attempts: max_attempts.max(1),
            priority: 0,
            available_at_ms: None,
            dedupe_key: None,
        })
    }
}

/// Persisted cluster queue job row returned across SQLite and PostgreSQL 16 backends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClusterJobRecord {
    pub job_id: String,
    pub tenant_id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub workflow_json: String,
    pub trigger_type: String,
    pub input_items: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    pub lease_version: i64,
    pub lease_expires_at_ms: i64,
    pub attempt: i32,
    pub max_attempts: i32,
    pub takeover_count: i32,
    pub priority: i32,
    pub available_at_ms: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedupe_key: Option<String>,
}

/// Outcome of renewing an active worker lease heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum HeartbeatOutcome {
    Renewed { lease_expires_at_ms: i64 },
    LostLease,
}

/// Outcome of completing a leased cluster job with optimistic fencing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CompleteOutcome {
    Completed,
    AlreadyCompletedIdempotent,
    StaleLease {
        current_status: String,
        current_worker_id: Option<String>,
        current_lease_version: i64,
    },
    NotFound,
}

/// Outcome of failing a leased cluster job.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FailOutcome {
    RequeuedForRetry {
        attempt: i32,
        max_attempts: i32,
        available_at_ms: i64,
    },
    DeadLettered {
        attempt: i32,
        max_attempts: i32,
    },
    StaleLease,
}

/// Aggregate cluster queue depth & lease health statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterQueueStats {
    pub queued: u64,
    pub leased_active: u64,
    pub leased_expired: u64,
    pub completed: u64,
    pub dead_letter: u64,
    pub canceled: u64,
    pub total_takeovers: u64,
    pub total_cas_conflicts: u64,
}

/// Backend-agnostic interface for the lock-free optimistic-lease distributed cluster queue.
///
/// Implemented identically over both SQLite (WAL) and PostgreSQL 16 wire protocol using
/// strictly lock-free conditional atomic writes (`UPDATE ... RETURNING ...`).
pub trait ClusterQueueStore: Send + Sync {
    /// Initializes the `cluster_jobs` schema and indexes idempotently.
    fn init_schema(&self) -> Result<(), EngineError>;

    /// Enqueues a new job (or returns the existing row when `dedupe_key` already exists for the tenant).
    fn enqueue(&self, req: EnqueueClusterJob, now_ms: i64)
        -> Result<ClusterJobRecord, EngineError>;

    /// Atomically claims the next eligible queued job OR expired-lease job using strictly
    /// lock-free conditional atomic writes (`UPDATE ... WHERE status = 'queued' OR lease_expires_at < now RETURNING ...`).
    fn claim_next(
        &self,
        worker_id: &str,
        now_ms: i64,
        lease_ttl_ms: u64,
    ) -> Result<Option<ClusterJobRecord>, EngineError>;

    /// Extends an active worker's lease deadline fenced by `(worker_id, lease_token, lease_version)`.
    fn renew_lease(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        lease_ttl_ms: u64,
    ) -> Result<HeartbeatOutcome, EngineError>;

    /// Marks a job `completed` idempotently, fenced strictly by `(worker_id, lease_token, lease_version)`.
    /// Stale zombie workers receive [`CompleteOutcome::StaleLease`] without overwriting the row.
    #[allow(clippy::too_many_arguments)]
    fn complete_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        execution_id: &str,
        result_json: &Value,
    ) -> Result<CompleteOutcome, EngineError>;

    /// Records a job failure: requeues if `attempt < max_attempts`, else transitions to `dead_letter`.
    #[allow(clippy::too_many_arguments)]
    fn fail_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        error_message: &str,
        retry_backoff_ms: u64,
    ) -> Result<FailOutcome, EngineError>;

    /// Transitions expired leases that already exhausted `max_attempts` into `dead_letter`.
    fn reap_exhausted_leases(&self, now_ms: i64) -> Result<Vec<String>, EngineError>;

    /// Atomically cancels a job if it is still `queued`.
    fn cancel_job(&self, job_id: &str, now_ms: i64) -> Result<bool, EngineError>;

    /// Fetches a single job by ID.
    fn get_job(&self, job_id: &str) -> Result<Option<ClusterJobRecord>, EngineError>;

    /// Lists jobs filtered optionally by tenant and status in deterministic order.
    fn list_jobs(
        &self,
        tenant_id: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ClusterJobRecord>, EngineError>;

    /// Returns aggregate queue depth, expired leases, takeovers, and CAS contention counters.
    fn stats(&self, now_ms: i64) -> Result<ClusterQueueStats, EngineError>;
}

fn parse_input_items_json(raw: &str) -> Vec<Value> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Array(arr)) => arr,
        Ok(Value::Null) | Err(_) => Vec::new(),
        Ok(other) => vec![other],
    }
}

fn parse_optional_json(raw: Option<String>) -> Option<Value> {
    raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
}

// ============================================================================
// SQLite Lock-Free Optimistic-Lease Cluster Store
// ============================================================================

/// Multi-worker SQLite WAL implementation of [`ClusterQueueStore`].
///
/// Multiple independent `SqliteClusterStore::open(same_path)` handles can run across
/// concurrent threads/processes and coordinate via lock-free conditional `UPDATE ... RETURNING`.
pub struct SqliteClusterStore {
    conn: Mutex<Connection>,
    table: String,
    max_cas_retries: usize,
    cas_conflicts: AtomicU64,
}

impl SqliteClusterStore {
    /// Opens (or creates) a shared WAL-mode SQLite database at `path` for multi-worker execution.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EngineError> {
        Self::open_with_table(path, DEFAULT_CLUSTER_TABLE)
    }

    /// Opens a shared WAL-mode SQLite database with a validated custom table name.
    pub fn open_with_table(path: impl AsRef<Path>, table: &str) -> Result<Self, EngineError> {
        let valid_table = validate_table_name(table)?;
        let conn = Connection::open(path)
            .map_err(|e| EngineError::Storage(format!("failed opening sqlite cluster db: {e}")))?;
        configure_sqlite_cluster_conn(&conn)?;
        let store = Self {
            conn: Mutex::new(conn),
            table: valid_table,
            max_cas_retries: DEFAULT_CLUSTER_MAX_CAS_RETRIES,
            cas_conflicts: AtomicU64::new(0),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Opens an in-memory SQLite cluster queue store for unit tests and deterministic verification.
    pub fn open_in_memory() -> Result<Self, EngineError> {
        let conn = Connection::open_in_memory().map_err(|e| {
            EngineError::Storage(format!("failed opening in-memory sqlite cluster db: {e}"))
        })?;
        configure_sqlite_cluster_conn(&conn)?;
        let store = Self {
            conn: Mutex::new(conn),
            table: DEFAULT_CLUSTER_TABLE.to_string(),
            max_cas_retries: DEFAULT_CLUSTER_MAX_CAS_RETRIES,
            cas_conflicts: AtomicU64::new(0),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn is_sqlite_transient_busy(err: &rusqlite::Error) -> bool {
        matches!(
            err,
            rusqlite::Error::SqliteFailure(inner, _)
                if matches!(inner.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
        )
    }

    fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ClusterJobRecord> {
        let input_raw: String = row.get(6)?;
        let result_raw: Option<String> = row.get(22)?;
        Ok(ClusterJobRecord {
            job_id: row.get(0)?,
            tenant_id: row.get(1)?,
            workflow_id: row.get(2)?,
            workflow_name: row.get(3)?,
            workflow_json: row.get(4)?,
            trigger_type: row.get(5)?,
            input_items: parse_input_items_json(&input_raw),
            traceparent: row.get(7)?,
            status: row.get(8)?,
            worker_id: row.get(9)?,
            lease_token: row.get(10)?,
            lease_version: row.get(11)?,
            lease_expires_at_ms: row.get(12)?,
            attempt: row.get(13)?,
            max_attempts: row.get(14)?,
            takeover_count: row.get(15)?,
            priority: row.get(16)?,
            available_at_ms: row.get(17)?,
            created_at_ms: row.get(18)?,
            updated_at_ms: row.get(19)?,
            completed_at_ms: row.get(20)?,
            execution_id: row.get(21)?,
            result_json: parse_optional_json(result_raw),
            last_error: row.get(23)?,
            dedupe_key: row.get(24)?,
        })
    }
}

fn configure_sqlite_cluster_conn(conn: &Connection) -> Result<(), EngineError> {
    conn.busy_timeout(Duration::from_millis(5_000))
        .map_err(|e| EngineError::Storage(format!("sqlite busy_timeout failed: {e}")))?;
    let _ = conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;",
    );
    Ok(())
}

const CLUSTER_SELECT_COLS: &str = "job_id, tenant_id, workflow_id, workflow_name, workflow_json, \
    trigger_type, input_items_json, traceparent, status, worker_id, lease_token, lease_version, \
    lease_expires_at, attempt, max_attempts, takeover_count, priority, available_at_ms, \
    created_at_ms, updated_at_ms, completed_at_ms, execution_id, result_json, last_error, dedupe_key";

impl ClusterQueueStore for SqliteClusterStore {
    fn init_schema(&self) -> Result<(), EngineError> {
        let t = &self.table;
        let ddl = format!(
            "CREATE TABLE IF NOT EXISTS {t} (
                job_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                workflow_id TEXT NOT NULL,
                workflow_name TEXT NOT NULL,
                workflow_json TEXT NOT NULL,
                trigger_type TEXT NOT NULL DEFAULT 'cluster',
                input_items_json TEXT NOT NULL DEFAULT '[]',
                traceparent TEXT,
                status TEXT NOT NULL,
                worker_id TEXT,
                lease_token TEXT,
                lease_version INTEGER NOT NULL DEFAULT 0,
                lease_expires_at INTEGER NOT NULL DEFAULT 0,
                attempt INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                takeover_count INTEGER NOT NULL DEFAULT 0,
                priority INTEGER NOT NULL DEFAULT 0,
                available_at_ms INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                completed_at_ms INTEGER,
                execution_id TEXT,
                result_json TEXT,
                last_error TEXT,
                dedupe_key TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_{t}_claim
                ON {t} (status, available_at_ms, lease_expires_at, priority DESC, created_at_ms ASC);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_{t}_tenant_dedupe
                ON {t} (tenant_id, dedupe_key) WHERE dedupe_key IS NOT NULL;"
        );
        for attempt in 0..16 {
            let guard = self
                .conn
                .lock()
                .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
            match guard.execute_batch(&ddl) {
                Ok(()) => return Ok(()),
                Err(e) if Self::is_sqlite_transient_busy(&e) && attempt < 15 => {
                    drop(guard);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(EngineError::Storage(format!(
                        "sqlite cluster init_schema failed: {e}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn enqueue(
        &self,
        req: EnqueueClusterJob,
        now_ms: i64,
    ) -> Result<ClusterJobRecord, EngineError> {
        let job_id = req
            .job_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| generate_cluster_id("cjob"));
        let tenant_id = if req.tenant_id.trim().is_empty() {
            DEFAULT_TENANT_ID.to_string()
        } else {
            req.tenant_id.trim().to_string()
        };
        let input_json = serde_json::to_string(&req.input_items)?;
        let available_at = req.available_at_ms.unwrap_or(now_ms);
        let max_attempts = req.max_attempts.max(1);
        let dedupe_key = req.dedupe_key.filter(|s| !s.trim().is_empty());
        let t = &self.table;

        let insert_sql = format!(
            "INSERT INTO {t} (
                job_id, tenant_id, workflow_id, workflow_name, workflow_json, trigger_type,
                input_items_json, traceparent, status, worker_id, lease_token, lease_version,
                lease_expires_at, attempt, max_attempts, takeover_count, priority, available_at_ms,
                created_at_ms, updated_at_ms, completed_at_ms, execution_id, result_json,
                last_error, dedupe_key
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, 'queued', NULL, NULL, 0,
                0, 0, ?9, 0, ?10, ?11,
                ?12, ?12, NULL, NULL, NULL,
                NULL, ?13
            )
            ON CONFLICT(tenant_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
            RETURNING {CLUSTER_SELECT_COLS}"
        );

        for attempt in 0..16 {
            let guard = self
                .conn
                .lock()
                .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
            let res = guard
                .query_row(
                    &insert_sql,
                    params![
                        job_id,
                        tenant_id,
                        req.workflow_id,
                        req.workflow_name,
                        req.workflow_json,
                        req.trigger_type,
                        input_json,
                        req.traceparent,
                        max_attempts,
                        req.priority,
                        available_at,
                        now_ms,
                        dedupe_key,
                    ],
                    Self::row_to_record,
                )
                .optional();

            match res {
                Ok(Some(rec)) => return Ok(rec),
                Ok(None) => {
                    if let Some(ref dk) = dedupe_key {
                        let select_sql = format!(
                            "SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE tenant_id = ?1 AND dedupe_key = ?2 LIMIT 1"
                        );
                        if let Some(existing) = guard
                            .query_row(&select_sql, params![tenant_id, dk], Self::row_to_record)
                            .optional()
                            .map_err(|e| {
                                EngineError::Storage(format!(
                                    "sqlite cluster dedupe lookup failed: {e}"
                                ))
                            })?
                        {
                            return Ok(existing);
                        }
                    }
                    return Err(EngineError::Storage(
                        "sqlite cluster enqueue returned no row".into(),
                    ));
                }
                Err(e) if Self::is_sqlite_transient_busy(&e) && attempt < 15 => {
                    drop(guard);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(EngineError::Storage(format!(
                        "sqlite cluster enqueue failed: {e}"
                    )));
                }
            }
        }
        Err(EngineError::Storage(
            "sqlite cluster enqueue exhausted retries due to busy database".into(),
        ))
    }

    fn claim_next(
        &self,
        worker_id: &str,
        now_ms: i64,
        lease_ttl_ms: u64,
    ) -> Result<Option<ClusterJobRecord>, EngineError> {
        let lease_expires_at = now_ms.saturating_add(lease_ttl_ms.min(i64::MAX as u64) as i64);
        let t = &self.table;
        let worker_hash = hash_worker_id(worker_id);

        let primary_sql = format!(
            "UPDATE {t}
             SET status = 'leased',
                 worker_id = ?1,
                 lease_token = ?2,
                 lease_version = lease_version + 1,
                 lease_expires_at = ?3,
                 attempt = attempt + 1,
                 takeover_count = CASE WHEN status = 'leased' THEN takeover_count + 1 ELSE takeover_count END,
                 updated_at_ms = ?4
             WHERE job_id = (
                 SELECT job_id FROM {t}
                 WHERE (
                     (status = 'queued' AND available_at_ms <= ?4)
                     OR (status = 'leased' AND lease_expires_at < ?4)
                 )
                 AND attempt < max_attempts
                 ORDER BY priority DESC, created_at_ms ASC, job_id ASC
                 LIMIT 1
             )
             AND (
                 (status = 'queued' AND available_at_ms <= ?4)
                 OR (status = 'leased' AND lease_expires_at < ?4)
             )
             AND attempt < max_attempts
             RETURNING {CLUSTER_SELECT_COLS}"
        );

        let scan_sql = format!(
            "SELECT job_id, lease_version FROM {t}
             WHERE (
                 (status = 'queued' AND available_at_ms <= ?1)
                 OR (status = 'leased' AND lease_expires_at < ?1)
             )
             AND attempt < max_attempts
             ORDER BY priority DESC, created_at_ms ASC, job_id ASC
             LIMIT 16"
        );

        let cas_sql = format!(
            "UPDATE {t}
             SET status = 'leased',
                 worker_id = ?1,
                 lease_token = ?2,
                 lease_version = lease_version + 1,
                 lease_expires_at = ?3,
                 attempt = attempt + 1,
                 takeover_count = CASE WHEN status = 'leased' THEN takeover_count + 1 ELSE takeover_count END,
                 updated_at_ms = ?4
             WHERE job_id = ?5
               AND lease_version = ?6
               AND (
                   (status = 'queued' AND available_at_ms <= ?4)
                   OR (status = 'leased' AND lease_expires_at < ?4)
               )
               AND attempt < max_attempts
             RETURNING {CLUSTER_SELECT_COLS}"
        );

        for round in 0..self.max_cas_retries {
            let lease_token = generate_cluster_id("lease");
            let guard = self
                .conn
                .lock()
                .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;

            if round == 0 {
                match guard
                    .query_row(
                        &primary_sql,
                        params![worker_id, lease_token, lease_expires_at, now_ms],
                        Self::row_to_record,
                    )
                    .optional()
                {
                    Ok(Some(rec)) => return Ok(Some(rec)),
                    Ok(None) => {}
                    Err(e) if Self::is_sqlite_transient_busy(&e) => {
                        self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                        drop(guard);
                        thread::sleep(Duration::from_millis(
                            ((worker_hash + round) % 5 + 1) as u64,
                        ));
                        continue;
                    }
                    Err(e) => {
                        return Err(EngineError::Storage(format!(
                            "sqlite cluster claim failed: {e}"
                        )));
                    }
                }
            }

            // Optimistic CAS candidate scan (pure read-only SELECT, zero locks)
            let scan_res: Result<Vec<(String, i64)>, rusqlite::Error> = (|| {
                let mut stmt = guard.prepare(&scan_sql)?;
                let rows = stmt.query_map(params![now_ms], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?;
                rows.collect()
            })();
            let candidates = match scan_res {
                Ok(v) => v,
                Err(e) if Self::is_sqlite_transient_busy(&e) => {
                    self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                    drop(guard);
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(e) => {
                    return Err(EngineError::Storage(format!(
                        "sqlite cluster scan failed: {e}"
                    )));
                }
            };

            if candidates.is_empty() {
                return Ok(None);
            }

            let start_idx = (worker_hash.wrapping_add(round)) % candidates.len();
            for offset in 0..candidates.len() {
                let Some((cand_id, cand_ver)) =
                    candidates.get((start_idx + offset) % candidates.len())
                else {
                    continue;
                };
                let cas_token = generate_cluster_id("lease");
                match guard
                    .query_row(
                        &cas_sql,
                        params![
                            worker_id,
                            cas_token,
                            lease_expires_at,
                            now_ms,
                            cand_id,
                            cand_ver
                        ],
                        Self::row_to_record,
                    )
                    .optional()
                {
                    Ok(Some(rec)) => return Ok(Some(rec)),
                    Ok(None) => {
                        self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) if Self::is_sqlite_transient_busy(&e) => {
                        self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    Err(e) => {
                        return Err(EngineError::Storage(format!(
                            "sqlite cluster CAS claim failed: {e}"
                        )));
                    }
                }
            }
            drop(guard);
            thread::sleep(Duration::from_millis(
                ((worker_hash + round) % 4 + 1) as u64,
            ));
        }

        Ok(None)
    }

    fn renew_lease(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        lease_ttl_ms: u64,
    ) -> Result<HeartbeatOutcome, EngineError> {
        let new_expires = now_ms.saturating_add(lease_ttl_ms.min(i64::MAX as u64) as i64);
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET lease_expires_at = ?1,
                 updated_at_ms = ?2
             WHERE job_id = ?3
               AND status = 'leased'
               AND worker_id = ?4
               AND lease_token = ?5
               AND lease_version = ?6
               AND lease_expires_at >= ?2
             RETURNING lease_expires_at"
        );
        for attempt in 0..16 {
            let guard = self
                .conn
                .lock()
                .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
            match guard
                .query_row(
                    &sql,
                    params![
                        new_expires,
                        now_ms,
                        job_id,
                        worker_id,
                        lease_token,
                        lease_version
                    ],
                    |r| r.get::<_, i64>(0),
                )
                .optional()
            {
                Ok(Some(exp)) => {
                    return Ok(HeartbeatOutcome::Renewed {
                        lease_expires_at_ms: exp,
                    })
                }
                Ok(None) => return Ok(HeartbeatOutcome::LostLease),
                Err(e) if Self::is_sqlite_transient_busy(&e) && attempt < 15 => {
                    drop(guard);
                    thread::sleep(Duration::from_millis(3));
                }
                Err(e) => {
                    return Err(EngineError::Storage(format!(
                        "sqlite cluster renew_lease failed: {e}"
                    )));
                }
            }
        }
        Ok(HeartbeatOutcome::LostLease)
    }

    fn complete_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        execution_id: &str,
        result_json: &Value,
    ) -> Result<CompleteOutcome, EngineError> {
        let result_str = serde_json::to_string(result_json)?;
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET status = 'completed',
                 lease_expires_at = 0,
                 updated_at_ms = ?1,
                 completed_at_ms = ?1,
                 execution_id = ?2,
                 result_json = ?3,
                 last_error = NULL
             WHERE job_id = ?4
               AND status = 'leased'
               AND worker_id = ?5
               AND lease_token = ?6
               AND lease_version = ?7
               AND lease_expires_at >= ?1
             RETURNING job_id"
        );

        for attempt in 0..16 {
            let guard = self
                .conn
                .lock()
                .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
            match guard
                .query_row(
                    &sql,
                    params![
                        now_ms,
                        execution_id,
                        result_str,
                        job_id,
                        worker_id,
                        lease_token,
                        lease_version
                    ],
                    |r| r.get::<_, String>(0),
                )
                .optional()
            {
                Ok(Some(_)) => return Ok(CompleteOutcome::Completed),
                Ok(None) => {
                    let check_sql = format!(
                        "SELECT status, worker_id, lease_token, lease_version FROM {t} WHERE job_id = ?1"
                    );
                    let row = guard
                        .query_row(&check_sql, params![job_id], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, Option<String>>(1)?,
                                r.get::<_, Option<String>>(2)?,
                                r.get::<_, i64>(3)?,
                            ))
                        })
                        .optional()
                        .map_err(|e| {
                            EngineError::Storage(format!(
                                "sqlite cluster complete_job inspect failed: {e}"
                            ))
                        })?;
                    return Ok(match row {
                        None => CompleteOutcome::NotFound,
                        Some((st, wid, tok, ver))
                            if st == "completed"
                                && wid.as_deref() == Some(worker_id)
                                && tok.as_deref() == Some(lease_token)
                                && ver == lease_version =>
                        {
                            CompleteOutcome::AlreadyCompletedIdempotent
                        }
                        Some((st, wid, _, ver)) => CompleteOutcome::StaleLease {
                            current_status: st,
                            current_worker_id: wid,
                            current_lease_version: ver,
                        },
                    });
                }
                Err(e) if Self::is_sqlite_transient_busy(&e) && attempt < 15 => {
                    drop(guard);
                    thread::sleep(Duration::from_millis(3));
                }
                Err(e) => {
                    return Err(EngineError::Storage(format!(
                        "sqlite cluster complete_job failed: {e}"
                    )));
                }
            }
        }
        Err(EngineError::Storage(
            "sqlite cluster complete_job exhausted retries".into(),
        ))
    }

    fn fail_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        error_message: &str,
        retry_backoff_ms: u64,
    ) -> Result<FailOutcome, EngineError> {
        let next_avail = now_ms.saturating_add(retry_backoff_ms.min(i64::MAX as u64) as i64);
        let safe_err = redact_postgres_url(error_message);
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET status = CASE WHEN attempt >= max_attempts THEN 'dead_letter' ELSE 'queued' END,
                 worker_id = CASE WHEN attempt >= max_attempts THEN worker_id ELSE NULL END,
                 lease_token = CASE WHEN attempt >= max_attempts THEN lease_token ELSE NULL END,
                 lease_expires_at = 0,
                 available_at_ms = CASE WHEN attempt >= max_attempts THEN available_at_ms ELSE ?1 END,
                 updated_at_ms = ?2,
                 last_error = ?3
             WHERE job_id = ?4
               AND status = 'leased'
               AND worker_id = ?5
               AND lease_token = ?6
               AND lease_version = ?7
             RETURNING status, attempt, max_attempts"
        );
        for attempt_idx in 0..16 {
            let guard = self
                .conn
                .lock()
                .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
            match guard
                .query_row(
                    &sql,
                    params![
                        next_avail,
                        now_ms,
                        safe_err,
                        job_id,
                        worker_id,
                        lease_token,
                        lease_version
                    ],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i32>(1)?,
                            r.get::<_, i32>(2)?,
                        ))
                    },
                )
                .optional()
            {
                Ok(Some((st, att, max_att))) => {
                    return Ok(if st == "dead_letter" {
                        FailOutcome::DeadLettered {
                            attempt: att,
                            max_attempts: max_att,
                        }
                    } else {
                        FailOutcome::RequeuedForRetry {
                            attempt: att,
                            max_attempts: max_att,
                            available_at_ms: next_avail,
                        }
                    });
                }
                Ok(None) => return Ok(FailOutcome::StaleLease),
                Err(e) if Self::is_sqlite_transient_busy(&e) && attempt_idx < 15 => {
                    drop(guard);
                    thread::sleep(Duration::from_millis(3));
                }
                Err(e) => {
                    return Err(EngineError::Storage(format!(
                        "sqlite cluster fail_job failed: {e}"
                    )));
                }
            }
        }
        Ok(FailOutcome::StaleLease)
    }

    fn reap_exhausted_leases(&self, now_ms: i64) -> Result<Vec<String>, EngineError> {
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET status = 'dead_letter',
                 lease_expires_at = 0,
                 updated_at_ms = ?1,
                 last_error = COALESCE(last_error, 'worker lease expired after max_attempts')
             WHERE status = 'leased'
               AND lease_expires_at < ?1
               AND attempt >= max_attempts
             RETURNING job_id"
        );
        let guard = self
            .conn
            .lock()
            .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
        let mut stmt = guard.prepare(&sql).map_err(|e| {
            EngineError::Storage(format!("sqlite cluster reap prepare failed: {e}"))
        })?;
        let ids: Vec<String> = stmt
            .query_map(params![now_ms], |r| r.get::<_, String>(0))
            .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
            .map_err(|e| EngineError::Storage(format!("sqlite cluster reap failed: {e}")))?;
        Ok(ids)
    }

    fn cancel_job(&self, job_id: &str, now_ms: i64) -> Result<bool, EngineError> {
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET status = 'canceled', updated_at_ms = ?1
             WHERE job_id = ?2 AND status = 'queued'"
        );
        let guard = self
            .conn
            .lock()
            .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
        let changed = guard
            .execute(&sql, params![now_ms, job_id])
            .map_err(|e| EngineError::Storage(format!("sqlite cluster cancel_job failed: {e}")))?;
        Ok(changed > 0)
    }

    fn get_job(&self, job_id: &str) -> Result<Option<ClusterJobRecord>, EngineError> {
        let t = &self.table;
        let sql = format!("SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE job_id = ?1");
        let guard = self
            .conn
            .lock()
            .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
        guard
            .query_row(&sql, params![job_id], Self::row_to_record)
            .optional()
            .map_err(|e| EngineError::Storage(format!("sqlite cluster get_job failed: {e}")))
    }

    fn list_jobs(
        &self,
        tenant_id: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ClusterJobRecord>, EngineError> {
        let t = &self.table;
        let lim = limit.clamp(1, 10_000) as i64;
        let guard = self
            .conn
            .lock()
            .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
        let mut out = Vec::new();
        match (tenant_id, status) {
            (Some(tid), Some(st)) => {
                let sql = format!(
                    "SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE tenant_id = ?1 AND status = ?2 \
                     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT ?3"
                );
                let mut stmt = guard.prepare(&sql).map_err(|e| {
                    EngineError::Storage(format!("sqlite cluster list prepare failed: {e}"))
                })?;
                let rows = stmt
                    .query_map(params![tid, st, lim], Self::row_to_record)
                    .map_err(|e| {
                        EngineError::Storage(format!("sqlite cluster list failed: {e}"))
                    })?;
                for r in rows {
                    out.push(r.map_err(|e| {
                        EngineError::Storage(format!("sqlite cluster list row failed: {e}"))
                    })?);
                }
            }
            (Some(tid), None) => {
                let sql = format!(
                    "SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE tenant_id = ?1 \
                     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT ?2"
                );
                let mut stmt = guard.prepare(&sql).map_err(|e| {
                    EngineError::Storage(format!("sqlite cluster list prepare failed: {e}"))
                })?;
                let rows = stmt
                    .query_map(params![tid, lim], Self::row_to_record)
                    .map_err(|e| {
                        EngineError::Storage(format!("sqlite cluster list failed: {e}"))
                    })?;
                for r in rows {
                    out.push(r.map_err(|e| {
                        EngineError::Storage(format!("sqlite cluster list row failed: {e}"))
                    })?);
                }
            }
            (None, Some(st)) => {
                let sql = format!(
                    "SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE status = ?1 \
                     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT ?2"
                );
                let mut stmt = guard.prepare(&sql).map_err(|e| {
                    EngineError::Storage(format!("sqlite cluster list prepare failed: {e}"))
                })?;
                let rows = stmt
                    .query_map(params![st, lim], Self::row_to_record)
                    .map_err(|e| {
                        EngineError::Storage(format!("sqlite cluster list failed: {e}"))
                    })?;
                for r in rows {
                    out.push(r.map_err(|e| {
                        EngineError::Storage(format!("sqlite cluster list row failed: {e}"))
                    })?);
                }
            }
            (None, None) => {
                let sql = format!(
                    "SELECT {CLUSTER_SELECT_COLS} FROM {t} \
                     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT ?1"
                );
                let mut stmt = guard.prepare(&sql).map_err(|e| {
                    EngineError::Storage(format!("sqlite cluster list prepare failed: {e}"))
                })?;
                let rows = stmt
                    .query_map(params![lim], Self::row_to_record)
                    .map_err(|e| {
                        EngineError::Storage(format!("sqlite cluster list failed: {e}"))
                    })?;
                for r in rows {
                    out.push(r.map_err(|e| {
                        EngineError::Storage(format!("sqlite cluster list row failed: {e}"))
                    })?);
                }
            }
        }
        Ok(out)
    }

    fn stats(&self, now_ms: i64) -> Result<ClusterQueueStats, EngineError> {
        let t = &self.table;
        let sql = format!(
            "SELECT
                SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END),
                SUM(CASE WHEN status = 'leased' AND lease_expires_at >= ?1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN status = 'leased' AND lease_expires_at < ?1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END),
                SUM(CASE WHEN status = 'dead_letter' THEN 1 ELSE 0 END),
                SUM(CASE WHEN status = 'canceled' THEN 1 ELSE 0 END),
                COALESCE(SUM(takeover_count), 0)
             FROM {t}"
        );
        let guard = self
            .conn
            .lock()
            .map_err(|_| EngineError::Storage("sqlite cluster lock poisoned".into()))?;
        let (q, la, le, c, dl, can, tk) = guard
            .query_row(&sql, params![now_ms], |r| {
                Ok((
                    r.get::<_, Option<i64>>(0)?.unwrap_or(0).max(0) as u64,
                    r.get::<_, Option<i64>>(1)?.unwrap_or(0).max(0) as u64,
                    r.get::<_, Option<i64>>(2)?.unwrap_or(0).max(0) as u64,
                    r.get::<_, Option<i64>>(3)?.unwrap_or(0).max(0) as u64,
                    r.get::<_, Option<i64>>(4)?.unwrap_or(0).max(0) as u64,
                    r.get::<_, Option<i64>>(5)?.unwrap_or(0).max(0) as u64,
                    r.get::<_, Option<i64>>(6)?.unwrap_or(0).max(0) as u64,
                ))
            })
            .map_err(|e| EngineError::Storage(format!("sqlite cluster stats failed: {e}")))?;
        Ok(ClusterQueueStats {
            queued: q,
            leased_active: la,
            leased_expired: le,
            completed: c,
            dead_letter: dl,
            canceled: can,
            total_takeovers: tk,
            total_cas_conflicts: self.cas_conflicts.load(Ordering::Relaxed),
        })
    }
}

// ============================================================================
// PostgreSQL 16 Lock-Free Optimistic-Lease Cluster Store
// ============================================================================

/// Multi-worker PostgreSQL 16 wire-protocol implementation of [`ClusterQueueStore`].
///
/// Uses strictly **lock-free conditional atomic writes** (`UPDATE ... WHERE ... RETURNING ...`)
/// with ZERO `SELECT ... FOR UPDATE`, ZERO `FOR SHARE`, and ZERO advisory locks.
/// Each worker instance opens its own independent TCP connection so competing worker threads
/// exercise real PostgreSQL MVCC EvalPlanQual optimistic concurrency control!
pub struct PostgresClusterStore {
    client: Mutex<Client>,
    table: String,
    max_cas_retries: usize,
    cas_conflicts: AtomicU64,
}

impl PostgresClusterStore {
    /// Connects a new PostgreSQL wire-protocol client to `pg_url` targeting `cluster_jobs`.
    pub fn connect(pg_url: &str) -> Result<Self, EngineError> {
        Self::connect_with_table(pg_url, DEFAULT_CLUSTER_TABLE)
    }

    /// Connects a new PostgreSQL wire-protocol client to `pg_url` targeting a validated custom table.
    pub fn connect_with_table(pg_url: &str, table: &str) -> Result<Self, EngineError> {
        let valid_table = validate_table_name(table)?;
        let client = Client::connect(pg_url, NoTls).map_err(|e| {
            EngineError::Storage(format!(
                "postgres cluster connect to '{}' failed: {}",
                redact_postgres_url(pg_url),
                redact_postgres_url(&e.to_string())
            ))
        })?;
        Ok(Self {
            client: Mutex::new(client),
            table: valid_table,
            max_cas_retries: DEFAULT_CLUSTER_MAX_CAS_RETRIES,
            cas_conflicts: AtomicU64::new(0),
        })
    }

    fn row_to_record(row: &Row) -> Result<ClusterJobRecord, EngineError> {
        let get_err = |e: postgres::Error| {
            EngineError::Storage(format!(
                "postgres cluster row decode failed: {}",
                redact_postgres_url(&e.to_string())
            ))
        };
        let input_raw: String = row.try_get(6).map_err(get_err)?;
        let result_raw: Option<String> = row.try_get(22).map_err(get_err)?;
        Ok(ClusterJobRecord {
            job_id: row.try_get(0).map_err(get_err)?,
            tenant_id: row.try_get(1).map_err(get_err)?,
            workflow_id: row.try_get(2).map_err(get_err)?,
            workflow_name: row.try_get(3).map_err(get_err)?,
            workflow_json: row.try_get(4).map_err(get_err)?,
            trigger_type: row.try_get(5).map_err(get_err)?,
            input_items: parse_input_items_json(&input_raw),
            traceparent: row.try_get(7).map_err(get_err)?,
            status: row.try_get(8).map_err(get_err)?,
            worker_id: row.try_get(9).map_err(get_err)?,
            lease_token: row.try_get(10).map_err(get_err)?,
            lease_version: row.try_get(11).map_err(get_err)?,
            lease_expires_at_ms: row.try_get(12).map_err(get_err)?,
            attempt: row.try_get(13).map_err(get_err)?,
            max_attempts: row.try_get(14).map_err(get_err)?,
            takeover_count: row.try_get(15).map_err(get_err)?,
            priority: row.try_get(16).map_err(get_err)?,
            available_at_ms: row.try_get(17).map_err(get_err)?,
            created_at_ms: row.try_get(18).map_err(get_err)?,
            updated_at_ms: row.try_get(19).map_err(get_err)?,
            completed_at_ms: row.try_get(20).map_err(get_err)?,
            execution_id: row.try_get(21).map_err(get_err)?,
            result_json: parse_optional_json(result_raw),
            last_error: row.try_get(23).map_err(get_err)?,
            dedupe_key: row.try_get(24).map_err(get_err)?,
        })
    }
}

impl ClusterQueueStore for PostgresClusterStore {
    fn init_schema(&self) -> Result<(), EngineError> {
        let t = &self.table;
        let ddl = format!(
            "CREATE TABLE IF NOT EXISTS {t} (
                job_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                workflow_id TEXT NOT NULL,
                workflow_name TEXT NOT NULL,
                workflow_json TEXT NOT NULL,
                trigger_type TEXT NOT NULL DEFAULT 'cluster',
                input_items_json TEXT NOT NULL DEFAULT '[]',
                traceparent TEXT,
                status TEXT NOT NULL,
                worker_id TEXT,
                lease_token TEXT,
                lease_version BIGINT NOT NULL DEFAULT 0,
                lease_expires_at BIGINT NOT NULL DEFAULT 0,
                attempt INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                takeover_count INTEGER NOT NULL DEFAULT 0,
                priority INTEGER NOT NULL DEFAULT 0,
                available_at_ms BIGINT NOT NULL DEFAULT 0,
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL,
                completed_at_ms BIGINT,
                execution_id TEXT,
                result_json TEXT,
                last_error TEXT,
                dedupe_key TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_{t}_claim
                ON {t} (status, available_at_ms, lease_expires_at, priority DESC, created_at_ms ASC);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_{t}_tenant_dedupe
                ON {t} (tenant_id, dedupe_key) WHERE dedupe_key IS NOT NULL;"
        );
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        guard.batch_execute(&ddl).map_err(|e| {
            EngineError::Storage(format!(
                "postgres cluster init_schema failed: {}",
                redact_postgres_url(&e.to_string())
            ))
        })?;
        Ok(())
    }

    fn enqueue(
        &self,
        req: EnqueueClusterJob,
        now_ms: i64,
    ) -> Result<ClusterJobRecord, EngineError> {
        let job_id = req
            .job_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| generate_cluster_id("cjob"));
        let tenant_id = if req.tenant_id.trim().is_empty() {
            DEFAULT_TENANT_ID.to_string()
        } else {
            req.tenant_id.trim().to_string()
        };
        let input_json = serde_json::to_string(&req.input_items)?;
        let available_at = req.available_at_ms.unwrap_or(now_ms);
        let max_attempts = req.max_attempts.max(1);
        let dedupe_key = req.dedupe_key.filter(|s| !s.trim().is_empty());
        let t = &self.table;

        let insert_sql = format!(
            "INSERT INTO {t} (
                job_id, tenant_id, workflow_id, workflow_name, workflow_json, trigger_type,
                input_items_json, traceparent, status, worker_id, lease_token, lease_version,
                lease_expires_at, attempt, max_attempts, takeover_count, priority, available_at_ms,
                created_at_ms, updated_at_ms, completed_at_ms, execution_id, result_json,
                last_error, dedupe_key
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, 'queued', NULL, NULL, 0,
                0, 0, $9, 0, $10, $11,
                $12, $12, NULL, NULL, NULL,
                NULL, $13
            )
            ON CONFLICT (tenant_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
            RETURNING {CLUSTER_SELECT_COLS}"
        );

        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let row_opt = guard
            .query_opt(
                &insert_sql,
                &[
                    &job_id,
                    &tenant_id,
                    &req.workflow_id,
                    &req.workflow_name,
                    &req.workflow_json,
                    &req.trigger_type,
                    &input_json,
                    &req.traceparent,
                    &max_attempts,
                    &req.priority,
                    &available_at,
                    &now_ms,
                    &dedupe_key,
                ],
            )
            .map_err(|e| {
                EngineError::Storage(format!(
                    "postgres cluster enqueue failed: {}",
                    redact_postgres_url(&e.to_string())
                ))
            })?;

        if let Some(row) = row_opt {
            return Self::row_to_record(&row);
        }
        if let Some(ref dk) = dedupe_key {
            let select_sql = format!(
                "SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE tenant_id = $1 AND dedupe_key = $2 LIMIT 1"
            );
            if let Some(existing) =
                guard
                    .query_opt(&select_sql, &[&tenant_id, dk])
                    .map_err(|e| {
                        EngineError::Storage(format!(
                            "postgres cluster dedupe lookup failed: {}",
                            redact_postgres_url(&e.to_string())
                        ))
                    })?
            {
                return Self::row_to_record(&existing);
            }
        }
        Err(EngineError::Storage(
            "postgres cluster enqueue returned no row".into(),
        ))
    }

    fn claim_next(
        &self,
        worker_id: &str,
        now_ms: i64,
        lease_ttl_ms: u64,
    ) -> Result<Option<ClusterJobRecord>, EngineError> {
        let lease_expires_at = now_ms.saturating_add(lease_ttl_ms.min(i64::MAX as u64) as i64);
        let t = &self.table;
        let worker_hash = hash_worker_id(worker_id);

        // Strictly lock-free conditional atomic UPDATE ... RETURNING (ZERO FOR UPDATE / advisory locks!)
        let primary_sql = format!(
            "UPDATE {t}
             SET status = 'leased',
                 worker_id = $1,
                 lease_token = $2,
                 lease_version = lease_version + 1,
                 lease_expires_at = $3,
                 attempt = attempt + 1,
                 takeover_count = CASE WHEN status = 'leased' THEN takeover_count + 1 ELSE takeover_count END,
                 updated_at_ms = $4
             WHERE job_id = (
                 SELECT job_id FROM {t}
                 WHERE (
                     (status = 'queued' AND available_at_ms <= $4)
                     OR (status = 'leased' AND lease_expires_at < $4)
                 )
                 AND attempt < max_attempts
                 ORDER BY priority DESC, created_at_ms ASC, job_id ASC
                 LIMIT 1
             )
             AND (
                 (status = 'queued' AND available_at_ms <= $4)
                 OR (status = 'leased' AND lease_expires_at < $4)
             )
             AND attempt < max_attempts
             RETURNING {CLUSTER_SELECT_COLS}"
        );

        let scan_sql = format!(
            "SELECT job_id, lease_version FROM {t}
             WHERE (
                 (status = 'queued' AND available_at_ms <= $1)
                 OR (status = 'leased' AND lease_expires_at < $1)
             )
             AND attempt < max_attempts
             ORDER BY priority DESC, created_at_ms ASC, job_id ASC
             LIMIT 16"
        );

        let cas_sql = format!(
            "UPDATE {t}
             SET status = 'leased',
                 worker_id = $1,
                 lease_token = $2,
                 lease_version = lease_version + 1,
                 lease_expires_at = $3,
                 attempt = attempt + 1,
                 takeover_count = CASE WHEN status = 'leased' THEN takeover_count + 1 ELSE takeover_count END,
                 updated_at_ms = $4
             WHERE job_id = $5
               AND lease_version = $6
               AND (
                   (status = 'queued' AND available_at_ms <= $4)
                   OR (status = 'leased' AND lease_expires_at < $4)
               )
               AND attempt < max_attempts
             RETURNING {CLUSTER_SELECT_COLS}"
        );

        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;

        for round in 0..self.max_cas_retries {
            if round == 0 {
                let lease_token = generate_cluster_id("lease");
                let row_opt = guard
                    .query_opt(
                        &primary_sql,
                        &[&worker_id, &lease_token, &lease_expires_at, &now_ms],
                    )
                    .map_err(|e| {
                        EngineError::Storage(format!(
                            "postgres cluster primary claim failed: {}",
                            redact_postgres_url(&e.to_string())
                        ))
                    })?;
                if let Some(row) = row_opt {
                    return Ok(Some(Self::row_to_record(&row)?));
                }
            }

            let rows = guard.query(&scan_sql, &[&now_ms]).map_err(|e| {
                EngineError::Storage(format!(
                    "postgres cluster candidate scan failed: {}",
                    redact_postgres_url(&e.to_string())
                ))
            })?;
            if rows.is_empty() {
                return Ok(None);
            }

            let mut candidates: Vec<(String, i64)> = Vec::with_capacity(rows.len());
            for r in rows {
                let jid: String = r.try_get(0).map_err(|e| {
                    EngineError::Storage(format!(
                        "postgres cluster scan decode failed: {}",
                        redact_postgres_url(&e.to_string())
                    ))
                })?;
                let ver: i64 = r.try_get(1).map_err(|e| {
                    EngineError::Storage(format!(
                        "postgres cluster scan decode failed: {}",
                        redact_postgres_url(&e.to_string())
                    ))
                })?;
                candidates.push((jid, ver));
            }

            let start_idx = (worker_hash.wrapping_add(round)) % candidates.len();
            for offset in 0..candidates.len() {
                let Some((cand_id, cand_ver)) =
                    candidates.get((start_idx + offset) % candidates.len())
                else {
                    continue;
                };
                let cas_token = generate_cluster_id("lease");
                let row_opt = guard
                    .query_opt(
                        &cas_sql,
                        &[
                            &worker_id,
                            &cas_token,
                            &lease_expires_at,
                            &now_ms,
                            cand_id,
                            cand_ver,
                        ],
                    )
                    .map_err(|e| {
                        EngineError::Storage(format!(
                            "postgres cluster CAS claim failed: {}",
                            redact_postgres_url(&e.to_string())
                        ))
                    })?;
                if let Some(row) = row_opt {
                    return Ok(Some(Self::row_to_record(&row)?));
                }
                self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
            }
        }

        Ok(None)
    }

    fn renew_lease(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        lease_ttl_ms: u64,
    ) -> Result<HeartbeatOutcome, EngineError> {
        let new_expires = now_ms.saturating_add(lease_ttl_ms.min(i64::MAX as u64) as i64);
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET lease_expires_at = $1,
                 updated_at_ms = $2
             WHERE job_id = $3
               AND status = 'leased'
               AND worker_id = $4
               AND lease_token = $5
               AND lease_version = $6
               AND lease_expires_at >= $2
             RETURNING lease_expires_at"
        );
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let row_opt = guard
            .query_opt(
                &sql,
                &[
                    &new_expires,
                    &now_ms,
                    &job_id,
                    &worker_id,
                    &lease_token,
                    &lease_version,
                ],
            )
            .map_err(|e| {
                EngineError::Storage(format!(
                    "postgres cluster renew_lease failed: {}",
                    redact_postgres_url(&e.to_string())
                ))
            })?;
        match row_opt {
            Some(r) => {
                let exp: i64 = r.try_get(0).map_err(|e| {
                    EngineError::Storage(format!("postgres renew_lease decode failed: {e}"))
                })?;
                Ok(HeartbeatOutcome::Renewed {
                    lease_expires_at_ms: exp,
                })
            }
            None => Ok(HeartbeatOutcome::LostLease),
        }
    }

    fn complete_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        execution_id: &str,
        result_json: &Value,
    ) -> Result<CompleteOutcome, EngineError> {
        let result_str = serde_json::to_string(result_json)?;
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET status = 'completed',
                 lease_expires_at = 0,
                 updated_at_ms = $1,
                 completed_at_ms = $1,
                 execution_id = $2,
                 result_json = $3,
                 last_error = NULL
             WHERE job_id = $4
               AND status = 'leased'
               AND worker_id = $5
               AND lease_token = $6
               AND lease_version = $7
               AND lease_expires_at >= $1
             RETURNING job_id"
        );
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let row_opt = guard
            .query_opt(
                &sql,
                &[
                    &now_ms,
                    &execution_id,
                    &result_str,
                    &job_id,
                    &worker_id,
                    &lease_token,
                    &lease_version,
                ],
            )
            .map_err(|e| {
                EngineError::Storage(format!(
                    "postgres cluster complete_job failed: {}",
                    redact_postgres_url(&e.to_string())
                ))
            })?;
        if row_opt.is_some() {
            return Ok(CompleteOutcome::Completed);
        }

        let check_sql = format!(
            "SELECT status, worker_id, lease_token, lease_version FROM {t} WHERE job_id = $1"
        );
        let cur = guard.query_opt(&check_sql, &[&job_id]).map_err(|e| {
            EngineError::Storage(format!(
                "postgres cluster complete_job inspect failed: {}",
                redact_postgres_url(&e.to_string())
            ))
        })?;
        let Some(r) = cur else {
            return Ok(CompleteOutcome::NotFound);
        };
        let st: String = r.try_get(0).unwrap_or_default();
        let wid: Option<String> = r.try_get(1).unwrap_or(None);
        let tok: Option<String> = r.try_get(2).unwrap_or(None);
        let ver: i64 = r.try_get(3).unwrap_or(0);
        if st == "completed"
            && wid.as_deref() == Some(worker_id)
            && tok.as_deref() == Some(lease_token)
            && ver == lease_version
        {
            Ok(CompleteOutcome::AlreadyCompletedIdempotent)
        } else {
            Ok(CompleteOutcome::StaleLease {
                current_status: st,
                current_worker_id: wid,
                current_lease_version: ver,
            })
        }
    }

    fn fail_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_token: &str,
        lease_version: i64,
        now_ms: i64,
        error_message: &str,
        retry_backoff_ms: u64,
    ) -> Result<FailOutcome, EngineError> {
        let next_avail = now_ms.saturating_add(retry_backoff_ms.min(i64::MAX as u64) as i64);
        let safe_err = redact_postgres_url(error_message);
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET status = CASE WHEN attempt >= max_attempts THEN 'dead_letter' ELSE 'queued' END,
                 worker_id = CASE WHEN attempt >= max_attempts THEN worker_id ELSE NULL END,
                 lease_token = CASE WHEN attempt >= max_attempts THEN lease_token ELSE NULL END,
                 lease_expires_at = 0,
                 available_at_ms = CASE WHEN attempt >= max_attempts THEN available_at_ms ELSE $1 END,
                 updated_at_ms = $2,
                 last_error = $3
             WHERE job_id = $4
               AND status = 'leased'
               AND worker_id = $5
               AND lease_token = $6
               AND lease_version = $7
             RETURNING status, attempt, max_attempts"
        );
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let row_opt = guard
            .query_opt(
                &sql,
                &[
                    &next_avail,
                    &now_ms,
                    &safe_err,
                    &job_id,
                    &worker_id,
                    &lease_token,
                    &lease_version,
                ],
            )
            .map_err(|e| {
                EngineError::Storage(format!(
                    "postgres cluster fail_job failed: {}",
                    redact_postgres_url(&e.to_string())
                ))
            })?;
        match row_opt {
            Some(r) => {
                let st: String = r.try_get(0).unwrap_or_default();
                let att: i32 = r.try_get(1).unwrap_or(0);
                let max_att: i32 = r.try_get(2).unwrap_or(0);
                if st == "dead_letter" {
                    Ok(FailOutcome::DeadLettered {
                        attempt: att,
                        max_attempts: max_att,
                    })
                } else {
                    Ok(FailOutcome::RequeuedForRetry {
                        attempt: att,
                        max_attempts: max_att,
                        available_at_ms: next_avail,
                    })
                }
            }
            None => Ok(FailOutcome::StaleLease),
        }
    }

    fn reap_exhausted_leases(&self, now_ms: i64) -> Result<Vec<String>, EngineError> {
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET status = 'dead_letter',
                 lease_expires_at = 0,
                 updated_at_ms = $1,
                 last_error = COALESCE(last_error, 'worker lease expired after max_attempts')
             WHERE status = 'leased'
               AND lease_expires_at < $1
               AND attempt >= max_attempts
             RETURNING job_id"
        );
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let rows = guard.query(&sql, &[&now_ms]).map_err(|e| {
            EngineError::Storage(format!(
                "postgres cluster reap_exhausted_leases failed: {}",
                redact_postgres_url(&e.to_string())
            ))
        })?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            if let Ok(id) = r.try_get::<_, String>(0) {
                out.push(id);
            }
        }
        Ok(out)
    }

    fn cancel_job(&self, job_id: &str, now_ms: i64) -> Result<bool, EngineError> {
        let t = &self.table;
        let sql = format!(
            "UPDATE {t}
             SET status = 'canceled', updated_at_ms = $1
             WHERE job_id = $2 AND status = 'queued'"
        );
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let changed = guard.execute(&sql, &[&now_ms, &job_id]).map_err(|e| {
            EngineError::Storage(format!(
                "postgres cluster cancel_job failed: {}",
                redact_postgres_url(&e.to_string())
            ))
        })?;
        Ok(changed > 0)
    }

    fn get_job(&self, job_id: &str) -> Result<Option<ClusterJobRecord>, EngineError> {
        let t = &self.table;
        let sql = format!("SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE job_id = $1");
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let row_opt = guard.query_opt(&sql, &[&job_id]).map_err(|e| {
            EngineError::Storage(format!(
                "postgres cluster get_job failed: {}",
                redact_postgres_url(&e.to_string())
            ))
        })?;
        match row_opt {
            Some(r) => Ok(Some(Self::row_to_record(&r)?)),
            None => Ok(None),
        }
    }

    fn list_jobs(
        &self,
        tenant_id: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ClusterJobRecord>, EngineError> {
        let t = &self.table;
        let lim = limit.clamp(1, 10_000) as i64;
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let rows = match (tenant_id, status) {
            (Some(tid), Some(st)) => {
                let sql = format!(
                    "SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE tenant_id = $1 AND status = $2 \
                     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT $3"
                );
                guard.query(&sql, &[&tid, &st, &lim])
            }
            (Some(tid), None) => {
                let sql = format!(
                    "SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE tenant_id = $1 \
                     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT $2"
                );
                guard.query(&sql, &[&tid, &lim])
            }
            (None, Some(st)) => {
                let sql = format!(
                    "SELECT {CLUSTER_SELECT_COLS} FROM {t} WHERE status = $1 \
                     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT $2"
                );
                guard.query(&sql, &[&st, &lim])
            }
            (None, None) => {
                let sql = format!(
                    "SELECT {CLUSTER_SELECT_COLS} FROM {t} \
                     ORDER BY priority DESC, created_at_ms ASC, job_id ASC LIMIT $1"
                );
                guard.query(&sql, &[&lim])
            }
        }
        .map_err(|e| {
            EngineError::Storage(format!(
                "postgres cluster list_jobs failed: {}",
                redact_postgres_url(&e.to_string())
            ))
        })?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Self::row_to_record(&r)?);
        }
        Ok(out)
    }

    fn stats(&self, now_ms: i64) -> Result<ClusterQueueStats, EngineError> {
        let t = &self.table;
        let sql = format!(
            "SELECT
                COALESCE(SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN status = 'leased' AND lease_expires_at >= $1 THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN status = 'leased' AND lease_expires_at < $1 THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN status = 'dead_letter' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN status = 'canceled' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(takeover_count), 0)::BIGINT
             FROM {t}"
        );
        let mut guard = self
            .client
            .lock()
            .map_err(|_| EngineError::Storage("postgres cluster lock poisoned".into()))?;
        let r = guard.query_one(&sql, &[&now_ms]).map_err(|e| {
            EngineError::Storage(format!(
                "postgres cluster stats failed: {}",
                redact_postgres_url(&e.to_string())
            ))
        })?;
        Ok(ClusterQueueStats {
            queued: r.try_get::<_, i64>(0).unwrap_or(0).max(0) as u64,
            leased_active: r.try_get::<_, i64>(1).unwrap_or(0).max(0) as u64,
            leased_expired: r.try_get::<_, i64>(2).unwrap_or(0).max(0) as u64,
            completed: r.try_get::<_, i64>(3).unwrap_or(0).max(0) as u64,
            dead_letter: r.try_get::<_, i64>(4).unwrap_or(0).max(0) as u64,
            canceled: r.try_get::<_, i64>(5).unwrap_or(0).max(0) as u64,
            total_takeovers: r.try_get::<_, i64>(6).unwrap_or(0).max(0) as u64,
            total_cas_conflicts: self.cas_conflicts.load(Ordering::Relaxed),
        })
    }
}

// ============================================================================
// Multi-Worker Lease-Heartbeat Runtime
// ============================================================================

/// Configuration for a single distributed [`ClusterWorkerRunner`] instance.
#[derive(Debug, Clone)]
pub struct ClusterWorkerConfig {
    pub worker_id: String,
    pub lease_ttl_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub poll_interval_ms: u64,
    pub retry_backoff_ms: u64,
    pub disable_heartbeat: bool,
    pub base_options: ExecutionOptions,
    pub trace_collector: Option<Arc<TraceCollector>>,
}

impl Default for ClusterWorkerConfig {
    fn default() -> Self {
        Self {
            worker_id: generate_cluster_id("worker"),
            lease_ttl_ms: DEFAULT_CLUSTER_LEASE_TTL_MS,
            heartbeat_interval_ms: DEFAULT_CLUSTER_HEARTBEAT_MS,
            poll_interval_ms: 20,
            retry_backoff_ms: 0,
            disable_heartbeat: false,
            base_options: ExecutionOptions::default(),
            trace_collector: None,
        }
    }
}

/// Metrics returned by a cluster worker after executing jobs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterWorkerReport {
    pub worker_id: String,
    pub jobs_claimed: u64,
    pub jobs_completed: u64,
    pub jobs_requeued: u64,
    pub jobs_dead_lettered: u64,
    pub takeovers_claimed: u64,
    pub heartbeats_renewed: u64,
    pub heartbeats_lost: u64,
    pub stale_completions_rejected: u64,
    pub idempotent_completions: u64,
    pub completed_job_ids: Vec<String>,
}

/// Single-job outcome returned by [`ClusterWorkerRunner::process_one_job`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WorkerJobOutcome {
    Idle,
    Completed {
        job_id: String,
        execution_id: String,
        was_takeover: bool,
        heartbeats_renewed: u64,
    },
    Requeued {
        job_id: String,
        attempt: i32,
        max_attempts: i32,
    },
    DeadLettered {
        job_id: String,
        attempt: i32,
        max_attempts: i32,
    },
    LostLease {
        job_id: String,
    },
}

/// Executes a single claimed job with optional background lease-heartbeat renewal thread
/// and strict fencing-token completion.
pub struct ClusterWorkerRunner {
    store: Arc<dyn ClusterQueueStore>,
    config: ClusterWorkerConfig,
}

impl ClusterWorkerRunner {
    pub fn new(store: Arc<dyn ClusterQueueStore>, config: ClusterWorkerConfig) -> Self {
        Self { store, config }
    }

    /// Claims and executes at most one job, renewing its lease periodically on a background thread
    /// while executing, and completing it atomically with `(worker_id, lease_token, lease_version)`.
    pub fn process_one_job(&self) -> Result<WorkerJobOutcome, EngineError> {
        self.process_one_job_with_hook(|_| {})
    }

    /// Variant accepting a pre-execution hook (e.g., to inject artificial work delay during
    /// heartbeat renewal or dead-worker takeover tests).
    pub fn process_one_job_with_hook<F>(
        &self,
        on_before_exec: F,
    ) -> Result<WorkerJobOutcome, EngineError>
    where
        F: FnOnce(&ClusterJobRecord),
    {
        let claim_now = now_unix_ms();
        let Some(job) =
            self.store
                .claim_next(&self.config.worker_id, claim_now, self.config.lease_ttl_ms)?
        else {
            return Ok(WorkerJobOutcome::Idle);
        };

        let lease_token = job.lease_token.clone().unwrap_or_default();
        let lease_version = job.lease_version;
        let was_takeover = job.takeover_count > 0;

        let stop_hb = Arc::new(AtomicBool::new(false));
        let lost_lease = Arc::new(AtomicBool::new(false));
        let hb_renewed = Arc::new(AtomicU64::new(0));

        let hb_handle = if !self.config.disable_heartbeat && self.config.heartbeat_interval_ms > 0 {
            let store_c = Arc::clone(&self.store);
            let jid = job.job_id.clone();
            let wid = self.config.worker_id.clone();
            let tok = lease_token.clone();
            let ttl = self.config.lease_ttl_ms;
            let interval = Duration::from_millis(self.config.heartbeat_interval_ms.max(5));
            let stop_c = Arc::clone(&stop_hb);
            let lost_c = Arc::clone(&lost_lease);
            let renewed_c = Arc::clone(&hb_renewed);
            Some(thread::spawn(move || {
                while !stop_c.load(Ordering::SeqCst) {
                    let slice = Duration::from_millis(5);
                    let mut slept = Duration::ZERO;
                    while slept < interval && !stop_c.load(Ordering::SeqCst) {
                        let step = (interval - slept).min(slice);
                        thread::sleep(step);
                        slept += step;
                    }
                    if stop_c.load(Ordering::SeqCst) {
                        break;
                    }
                    match store_c.renew_lease(&jid, &wid, &tok, lease_version, now_unix_ms(), ttl) {
                        Ok(HeartbeatOutcome::Renewed { .. }) => {
                            renewed_c.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(HeartbeatOutcome::LostLease) | Err(_) => {
                            lost_c.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }))
        } else {
            None
        };

        on_before_exec(&job);

        let span_start_ns = now_unix_nanos();
        let incoming_trace = job
            .traceparent
            .as_deref()
            .and_then(|tp| parse_traceparent(tp).ok());
        let consumer_ctx = incoming_trace
            .as_ref()
            .map(TraceContext::new_child)
            .unwrap_or_else(|| TraceContext::new_root(true));

        let exec_id = generate_cluster_id("cexec");
        let mut opts = self.config.base_options.clone();
        opts.execution_id = Some(exec_id.clone());
        opts.execution_mode = "cluster".to_string();
        opts.credential_tenant_id = job.tenant_id.clone();
        if let Some(ref tc) = self.config.trace_collector {
            opts.trace_collector = Some(Arc::clone(tc));
            opts.trace_context = Some(consumer_ctx.clone());
        } else if incoming_trace.is_some() {
            opts.trace_context = Some(consumer_ctx.clone());
        }

        let exec_outcome = parse_workflow(&job.workflow_json).and_then(|wf| {
            execute_workflow_capturing_failure(&wf, job.input_items.clone(), &opts)
                .map_err(|snap| snap.error)
        });

        stop_hb.store(true, Ordering::SeqCst);
        if let Some(h) = hb_handle {
            let _ = h.join();
        }
        let renewed_count = hb_renewed.load(Ordering::Relaxed);

        if let Some(ref tc) = self.config.trace_collector {
            let mut attrs = BTreeMap::new();
            attrs.insert(
                "n8n.cluster.job_id".to_string(),
                OtlpAnyValue::String(job.job_id.clone()),
            );
            attrs.insert(
                "n8n.cluster.worker_id".to_string(),
                OtlpAnyValue::String(self.config.worker_id.clone()),
            );
            attrs.insert(
                "n8n.cluster.attempt".to_string(),
                OtlpAnyValue::Int(i64::from(job.attempt)),
            );
            attrs.insert(
                "n8n.cluster.takeover".to_string(),
                OtlpAnyValue::Bool(was_takeover),
            );
            let (status_code, status_message) = match &exec_outcome {
                Ok(_) => (OtlpStatusCode::Ok, String::new()),
                Err(e) => (OtlpStatusCode::Error, e.to_string()),
            };
            tc.record_span(
                OtlpSpan {
                    trace_id: consumer_ctx.trace_id.clone(),
                    span_id: consumer_ctx.span_id.clone(),
                    parent_span_id: incoming_trace.as_ref().map(|t| t.span_id.clone()),
                    name: format!("cluster.worker {}", job.workflow_name),
                    kind: OtlpSpanKind::Consumer,
                    start_time_unix_nano: span_start_ns,
                    end_time_unix_nano: now_unix_nanos().max(span_start_ns),
                    attributes: attrs,
                    events: Vec::new(),
                    status_code,
                    status_message,
                },
                &opts.credentials,
                opts.secrets.as_deref(),
            );
        }

        if lost_lease.load(Ordering::SeqCst) {
            return Ok(WorkerJobOutcome::LostLease { job_id: job.job_id });
        }

        match exec_outcome {
            Ok(res) => {
                let raw_summary = json!({
                    "executionId": exec_id,
                    "workerId": self.config.worker_id,
                    "attempt": job.attempt,
                    "takeoverCount": job.takeover_count,
                    "nodeOutputs": res.node_outputs,
                    "traceCount": res.trace.len(),
                    "errorCount": res.errors.len(),
                });
                let safe_summary = redact_secrets_in_value(&raw_summary, &opts.credentials);
                match self.store.complete_job(
                    &job.job_id,
                    &self.config.worker_id,
                    &lease_token,
                    lease_version,
                    now_unix_ms(),
                    &exec_id,
                    &safe_summary,
                )? {
                    CompleteOutcome::Completed | CompleteOutcome::AlreadyCompletedIdempotent => {
                        Ok(WorkerJobOutcome::Completed {
                            job_id: job.job_id,
                            execution_id: exec_id,
                            was_takeover,
                            heartbeats_renewed: renewed_count,
                        })
                    }
                    CompleteOutcome::StaleLease { .. } | CompleteOutcome::NotFound => {
                        Ok(WorkerJobOutcome::LostLease { job_id: job.job_id })
                    }
                }
            }
            Err(err) => {
                let safe_err = redact_credential_secrets(&err.to_string(), &opts.credentials);
                match self.store.fail_job(
                    &job.job_id,
                    &self.config.worker_id,
                    &lease_token,
                    lease_version,
                    now_unix_ms(),
                    &safe_err,
                    self.config.retry_backoff_ms,
                )? {
                    FailOutcome::RequeuedForRetry {
                        attempt,
                        max_attempts,
                        ..
                    } => Ok(WorkerJobOutcome::Requeued {
                        job_id: job.job_id,
                        attempt,
                        max_attempts,
                    }),
                    FailOutcome::DeadLettered {
                        attempt,
                        max_attempts,
                    } => Ok(WorkerJobOutcome::DeadLettered {
                        job_id: job.job_id,
                        attempt,
                        max_attempts,
                    }),
                    FailOutcome::StaleLease => {
                        Ok(WorkerJobOutcome::LostLease { job_id: job.job_id })
                    }
                }
            }
        }
    }

    /// Runs this worker continuously until the queue has no eligible jobs left and `idle_polls`
    /// consecutive empty polls elapse (or `max_duration` expires).
    pub fn drain_until_idle(
        &self,
        idle_polls_to_stop: usize,
        max_duration: Duration,
    ) -> Result<ClusterWorkerReport, EngineError> {
        let mut report = ClusterWorkerReport {
            worker_id: self.config.worker_id.clone(),
            ..ClusterWorkerReport::default()
        };
        let deadline = Instant::now() + max_duration;
        let mut consecutive_idle = 0usize;

        while Instant::now() < deadline {
            match self.process_one_job()? {
                WorkerJobOutcome::Idle => {
                    consecutive_idle += 1;
                    if consecutive_idle >= idle_polls_to_stop.max(1) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(self.config.poll_interval_ms.max(2)));
                }
                WorkerJobOutcome::Completed {
                    job_id,
                    was_takeover,
                    heartbeats_renewed,
                    ..
                } => {
                    consecutive_idle = 0;
                    report.jobs_claimed += 1;
                    report.jobs_completed += 1;
                    if was_takeover {
                        report.takeovers_claimed += 1;
                    }
                    report.heartbeats_renewed += heartbeats_renewed;
                    report.completed_job_ids.push(job_id);
                }
                WorkerJobOutcome::Requeued { .. } => {
                    consecutive_idle = 0;
                    report.jobs_claimed += 1;
                    report.jobs_requeued += 1;
                }
                WorkerJobOutcome::DeadLettered { .. } => {
                    consecutive_idle = 0;
                    report.jobs_claimed += 1;
                    report.jobs_dead_lettered += 1;
                }
                WorkerJobOutcome::LostLease { .. } => {
                    consecutive_idle = 0;
                    report.jobs_claimed += 1;
                    report.heartbeats_lost += 1;
                    report.stale_completions_rejected += 1;
                }
            }
        }
        Ok(report)
    }
}

/// Runs `worker_stores.len()` competing cluster workers concurrently across independent threads
/// until all jobs are drained, returning per-worker reports.
pub fn run_competing_cluster_workers(
    worker_stores: Vec<(String, Arc<dyn ClusterQueueStore>)>,
    lease_ttl_ms: u64,
    heartbeat_interval_ms: u64,
    base_options: ExecutionOptions,
    trace_collector: Option<Arc<TraceCollector>>,
    max_duration: Duration,
) -> Result<Vec<ClusterWorkerReport>, EngineError> {
    let mut handles = Vec::with_capacity(worker_stores.len());
    for (wid, store) in worker_stores {
        let cfg = ClusterWorkerConfig {
            worker_id: wid,
            lease_ttl_ms,
            heartbeat_interval_ms,
            poll_interval_ms: 10,
            retry_backoff_ms: 0,
            disable_heartbeat: false,
            base_options: base_options.clone(),
            trace_collector: trace_collector.clone(),
        };
        let handle = thread::spawn(move || {
            let runner = ClusterWorkerRunner::new(store, cfg);
            runner.drain_until_idle(3, max_duration)
        });
        handles.push(handle);
    }

    let mut reports = Vec::with_capacity(handles.len());
    for h in handles {
        let rep = h
            .join()
            .map_err(|_| EngineError::Server("cluster worker thread panicked".into()))??;
        reports.push(rep);
    }
    Ok(reports)
}

/// Ensures no job ID appears in more than one worker's `completed_job_ids` (zero double-execution invariant).
pub fn verify_zero_double_execution(
    reports: &[ClusterWorkerReport],
    expected_total_jobs: usize,
) -> Result<BTreeMap<String, String>, EngineError> {
    let mut owner_by_job: BTreeMap<String, String> = BTreeMap::new();
    for rep in reports {
        for jid in &rep.completed_job_ids {
            if let Some(prev_worker) = owner_by_job.insert(jid.clone(), rep.worker_id.clone()) {
                return Err(EngineError::Server(format!(
                    "DOUBLE EXECUTION DETECTED for job '{jid}': completed by both '{prev_worker}' and '{}'",
                    rep.worker_id
                )));
            }
        }
    }
    if owner_by_job.len() != expected_total_jobs {
        return Err(EngineError::Server(format!(
            "completed job count mismatch: expected {expected_total_jobs}, got {}",
            owner_by_job.len()
        )));
    }
    Ok(owner_by_job)
}

/// Helper to construct a cluster queue job with redacted credentials check.
pub fn redact_cluster_error(err: &str, credentials: &BTreeMap<String, CredentialRecord>) -> String {
    let pg_clean = redact_postgres_url(err);
    redact_credential_secrets(&pg_clean, credentials)
}
