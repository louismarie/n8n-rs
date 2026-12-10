use crate::canary::{
    CanaryPolicyConfig, CanaryRolloutRecord, CanaryState, CanaryTrackWindowStats,
    PersistedCanaryBundle,
};
use crate::engine::{
    execute_workflow_capturing_failure, execute_workflow_from_node_capturing_failure,
    ExecutionOptions, ExecutionResult,
};
use crate::error::EngineError;
use crate::event_stream::ExecutionStreamEvent;
use crate::metering::{StoredTenantUsage, WorkflowUsageSummary};
use crate::nodes_ext::WebhookResponseSpec;
use crate::postgres_wire::redact_postgres_url;
use crate::secrets::{
    redact_string_with_list, redact_value_with_list, KeyRotationReport, SecretsManager,
};
use crate::versioning::{
    canonical_workflow_sha256, compute_workflow_diff, BreakingChange, WorkflowAuditRecord,
    WorkflowDiff, WorkflowRevisionRecord, WorkflowRollbackOutcome,
};
use crate::workflow::{parse_workflow, Workflow};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use chrono::Utc;
use rand::RngCore;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

static EXEC_COUNTER: AtomicU64 = AtomicU64::new(1);
static DLQ_COUNTER: AtomicU64 = AtomicU64::new(1);
static TAG_COUNTER: AtomicU64 = AtomicU64::new(1);
static CRED_COUNTER: AtomicU64 = AtomicU64::new(1);
static WEBHOOK_CAPTURE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Default workspace tenant ID used in single-tenant mode.
pub const DEFAULT_TENANT_ID: &str = "default";

/// Cached webhook response persisted for `Idempotency-Key` deduplication.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookIdempotencyRecord {
    pub tenant_id: String,
    pub route_key: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub status_code: u16,
    pub content_type: String,
    pub headers: BTreeMap<String, String>,
    pub body_bytes: Vec<u8>,
    pub execution_id: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

/// Decrypted credential payload held strictly in memory during execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CredentialRecord {
    pub id: String,
    pub name: String,
    pub cred_type: String,
    pub data: Value,
}

/// Metadata summary of a stored credential (never contains secrets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialSummary {
    pub id: String,
    pub name: String,
    pub cred_type: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Persisted workflow record in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredWorkflowRecord {
    pub id: String,
    pub name: String,
    pub active: bool,
    pub json: String,
    pub updated_at: String,
}

/// Persisted execution log record in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionLogRecord {
    pub id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub trigger_type: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_us: u64,
    pub node_outputs: Value,
    pub trace: Value,
    pub errors: Value,
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub input_items: Value,
}

/// Persisted Dead-Letter Queue (DLQ) entry recording a failed workflow execution and its
/// strictly secret-redacted input payload snapshot for safe inspection and replay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeadLetterRecord {
    pub id: String,
    pub execution_id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub trigger_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_node: Option<String>,
    pub error_message: String,
    pub payload: Value,
    pub partial_outputs: Value,
    pub status: String,
    pub replay_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_replay_execution_id: Option<String>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_at: Option<String>,
}

/// Metadata summary of a stored tag scoped to a tenant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TagRecord {
    pub id: String,
    pub name: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
}

/// Outcome returned by replaying a persisted Dead-Letter Queue entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DlqReplayOutcome {
    pub dlq_id: String,
    pub execution_id: String,
    pub workflow_id: String,
    pub status: String,
    pub replay_count: u64,
    #[serde(default)]
    pub already_replayed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ExecutionResult>,
}

/// Full-text search hit returned by SQLite FTS5 over strictly secret-redacted execution metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionSearchHit {
    pub execution_id: String,
    pub tenant_id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub trigger_type: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub started_at: String,
    pub finished_at: String,
    pub duration_us: u64,
    pub rank: f64,
    pub snippet: String,
}

/// Persisted incoming webhook envelope (strictly secret-redacted) enabling inspection
/// and deterministic replay against updated workflows (`n8n-rs webhooks replay`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CapturedWebhookRecord {
    pub id: String,
    pub tenant_id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub node_name: String,
    pub method: String,
    pub path: String,
    pub route_path: String,
    pub headers: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    pub raw_body: String,
    pub body: Value,
    pub content_type: String,
    pub auth_mode: String,
    pub auth_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    pub status_code: u16,
    pub replay_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_replay_execution_id: Option<String>,
    pub captured_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_replayed_at: Option<String>,
}

/// Outcome returned when replaying a captured historical webhook (`--dry-run` or `--apply`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebhookReplayOutcome {
    pub capture_id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub dry_run: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    pub replay_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_response: Option<WebhookResponseSpec>,
    pub node_outputs: Value,
    pub trace: Value,
}

/// Collects all sensitive secret strings from decrypted credentials so they can be
/// scrubbed from errors, traces, logs, and persisted execution records.
pub fn collect_credential_secrets(credentials: &BTreeMap<String, CredentialRecord>) -> Vec<String> {
    let mut secrets: BTreeSet<String> = BTreeSet::new();
    for cred in credentials.values() {
        collect_secrets_from_value(&cred.data, &mut secrets);
        // Also collect Basic auth base64 encoding (`user:password`)
        if let Some(obj) = cred.data.as_object() {
            let user = obj
                .get("user")
                .or_else(|| obj.get("username"))
                .and_then(Value::as_str);
            let pass = obj.get("password").and_then(Value::as_str);
            if let (Some(u), Some(p)) = (user, pass) {
                if !p.is_empty() {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                    secrets.insert(b64);
                }
            }
        }
    }
    // Sort longest-first so compound secrets are redacted before substrings
    let mut ordered: Vec<String> = secrets.into_iter().filter(|s| s.len() >= 4).collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    ordered
}

fn collect_secrets_from_value(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                let is_secret_key = kl.contains("token")
                    || kl.contains("secret")
                    || kl.contains("password")
                    || kl.contains("pass")
                    || kl.contains("key")
                    || kl.contains("auth")
                    || kl.contains("connectionstring")
                    || kl == "value";
                if is_secret_key {
                    if let Some(s) = v.as_str() {
                        if !s.is_empty() {
                            out.insert(s.to_string());
                        }
                    }
                }
                if matches!(v, Value::Object(_) | Value::Array(_)) {
                    collect_secrets_from_value(v, out);
                }
            }
        }
        Value::Array(arr) => {
            for el in arr {
                collect_secrets_from_value(el, out);
            }
        }
        _ => {}
    }
}

/// Redacts all decrypted credential secrets and Postgres passwords from an arbitrary string.
pub fn redact_credential_secrets(
    text: &str,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> String {
    let mut cleaned = redact_postgres_url(text);
    for secret in collect_credential_secrets(credentials) {
        if cleaned.contains(&secret) {
            cleaned = cleaned.replace(&secret, "[REDACTED]");
        }
    }
    cleaned
}

/// Recursively redacts any decrypted credential secrets from a JSON [`Value`].
pub fn redact_secrets_in_value(
    val: &Value,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Value {
    let secrets = collect_credential_secrets(credentials);
    redact_value_with_secrets(val, &secrets)
}

fn redact_value_with_secrets(val: &Value, secrets: &[String]) -> Value {
    match val {
        Value::String(s) => {
            let mut cleaned = redact_postgres_url(s);
            for secret in secrets {
                if cleaned.contains(secret.as_str()) {
                    cleaned = cleaned.replace(secret.as_str(), "[REDACTED]");
                }
            }
            Value::String(cleaned)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|el| redact_value_with_secrets(el, secrets))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), redact_value_with_secrets(v, secrets));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn dlq_secret_patterns() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let specs = [
            r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}",
            r"(?i)\bBasic\s+[A-Za-z0-9+/=]{6,}",
            r"\bsk_(?:live|test)_[A-Za-z0-9]{6,}\b",
            r"\bwhsec_[A-Za-z0-9_]{6,}\b",
            r"\bgh[pousr]_[A-Za-z0-9_]{6,}\b",
            r"\bxox[baprs]-[A-Za-z0-9-]{6,}\b",
            r"\bAKIA[0-9A-Z]{16}\b",
        ];
        specs
            .iter()
            .filter_map(|pat| Regex::new(pat).ok())
            .collect()
    })
}

fn is_sensitive_dlq_key(key: &str) -> bool {
    let kl = key.trim().to_ascii_lowercase();
    if matches!(
        kl.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "x-auth-token"
            | "cookie"
            | "set-cookie"
            | "stripe-signature"
            | "linear-signature"
            | "x-shopify-hmac-sha256"
            | "x-slack-signature"
            | "x-twilio-signature"
            | "x-signature-ed25519"
            | "x-hub-signature-256"
            | "x-hub-signature"
            | "x-signature"
            | "password"
            | "passwd"
            | "passphrase"
            | "secret"
            | "token"
            | "apikey"
            | "api_key"
            | "access_token"
            | "accesstoken"
            | "refresh_token"
            | "refreshtoken"
            | "auth_token"
            | "authtoken"
            | "private_key"
            | "client_secret"
            | "clientsecret"
            | "signing_secret"
            | "signingsecret"
            | "webhook_secret"
            | "hmac_secret"
            | "secretaccesskey"
            | "secret_access_key"
            | "connectionstring"
            | "connection_string"
    ) {
        return true;
    }
    if kl.contains("password")
        || kl.contains("passwd")
        || kl.contains("secret")
        || kl.contains("private_key")
        || kl.contains("apikey")
        || kl.contains("api_key")
    {
        return true;
    }
    if (kl.ends_with("_token") || kl.ends_with("token"))
        && !matches!(
            kl.as_str(),
            "maxtokens"
                | "max_tokens"
                | "tokencount"
                | "token_count"
                | "prompttokens"
                | "prompt_tokens"
                | "completiontokens"
                | "completion_tokens"
                | "totaltokens"
                | "total_tokens"
                | "resumetoken"
                | "resume_token"
        )
    {
        return true;
    }
    false
}

fn dlq_kv_secret_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:password|passwd|secret|api_?key|access_token|refresh_token|private_key|client_secret)\s*=\s*)([^\s&;,\"']+)"#,
        )
        .ok()
    })
    .as_ref()
}

fn scrub_dlq_text_patterns(input: &str) -> String {
    let mut cleaned = input.to_string();
    for re in dlq_secret_patterns() {
        cleaned = re.replace_all(&cleaned, "[REDACTED]").into_owned();
    }
    if let Some(kv_re) = dlq_kv_secret_regex() {
        cleaned = kv_re.replace_all(&cleaned, "${1}[REDACTED]").into_owned();
    }
    cleaned
}

/// Strictly redacts credentials, auth headers, bearer/basic tokens, provider API keys,
/// and Postgres credentials from an arbitrary string before persisting to the DLQ.
pub fn redact_dlq_string(text: &str, credentials: &BTreeMap<String, CredentialRecord>) -> String {
    let cleaned = redact_credential_secrets(text, credentials);
    scrub_dlq_text_patterns(&cleaned)
}

/// Strictly redacts credentials, sensitive headers/keys, and inline secret tokens recursively
/// from a JSON payload snapshot prior to DLQ persistence.
pub fn redact_dlq_payload(val: &Value, credentials: &BTreeMap<String, CredentialRecord>) -> Value {
    let secrets = collect_credential_secrets(credentials);
    redact_dlq_value_inner(val, &secrets)
}

fn redact_dlq_value_inner(val: &Value, secrets: &[String]) -> Value {
    match val {
        Value::String(s) => {
            let mut cleaned = redact_postgres_url(s);
            for secret in secrets {
                if cleaned.contains(secret.as_str()) {
                    cleaned = cleaned.replace(secret.as_str(), "[REDACTED]");
                }
            }
            Value::String(scrub_dlq_text_patterns(&cleaned))
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|el| redact_dlq_value_inner(el, secrets))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if k.eq_ignore_ascii_case("rawbody") {
                    if let Value::String(raw_s) = v {
                        if let Ok(parsed) = serde_json::from_str::<Value>(raw_s) {
                            let safe_parsed = redact_dlq_value_inner(&parsed, secrets);
                            let safe_raw = serde_json::to_string(&safe_parsed).unwrap_or_default();
                            out.insert(k.clone(), Value::String(safe_raw));
                        } else {
                            out.insert(k.clone(), redact_dlq_value_inner(v, secrets));
                        }
                        continue;
                    }
                }
                if is_sensitive_dlq_key(k) {
                    match v {
                        Value::String(_) => {
                            out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                        }
                        Value::Object(_) | Value::Array(_) => {
                            out.insert(k.clone(), redact_dlq_value_inner(v, secrets));
                        }
                        other => {
                            out.insert(k.clone(), other.clone());
                        }
                    }
                } else {
                    out.insert(k.clone(), redact_dlq_value_inner(v, secrets));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// AES-256-GCM cipher derived from `N8N_ENCRYPTION_KEY` via SHA-256.
#[derive(Clone)]
pub struct CredentialCipher {
    key_bytes: [u8; 32],
}

impl std::fmt::Debug for CredentialCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialCipher")
            .field("key_bytes", &"[REDACTED]")
            .finish()
    }
}

impl CredentialCipher {
    /// Derives a 256-bit AES key from an arbitrary passphrase / `N8N_ENCRYPTION_KEY`.
    pub fn from_passphrase(passphrase: &str) -> Result<Self, EngineError> {
        if passphrase.is_empty() {
            return Err(EngineError::Crypto(
                "N8N_ENCRYPTION_KEY must not be empty".into(),
            ));
        }
        let mut hasher = Sha256::new();
        hasher.update(passphrase.as_bytes());
        let digest = hasher.finalize();
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&digest);
        Ok(Self { key_bytes })
    }

    /// Derives a tenant-isolated 256-bit AES key from this master cipher.
    /// The `"default"` tenant retains the base key for full backward compatibility,
    /// while every named tenant receives a cryptographically independent subkey so
    /// Tenant A's cipher can never decrypt Tenant B's ciphertext.
    pub fn for_tenant(&self, tenant_id: &str) -> Self {
        let tid = normalize_tenant_id(tenant_id);
        if tid == DEFAULT_TENANT_ID {
            return self.clone();
        }
        let mut hasher = Sha256::new();
        hasher.update(self.key_bytes);
        hasher.update(b"::n8n-rs::tenant::");
        hasher.update(tid.as_bytes());
        let digest = hasher.finalize();
        let mut derived = [0u8; 32];
        derived.copy_from_slice(&digest);
        Self { key_bytes: derived }
    }

    /// Reads `N8N_ENCRYPTION_KEY` from the environment.
    pub fn from_env() -> Result<Self, EngineError> {
        let key = std::env::var("N8N_ENCRYPTION_KEY").map_err(|_| {
            EngineError::Crypto("environment variable N8N_ENCRYPTION_KEY is not set".into())
        })?;
        Self::from_passphrase(&key)
    }

    /// Computes a safe, non-reversible 12-hex-char fingerprint of this key for rotation reports.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"n8n-rs::cipher-fp::v1::");
        hasher.update(self.key_bytes);
        let full = hex::encode(hasher.finalize());
        full.get(..12).unwrap_or(&full).to_string()
    }

    /// Encrypts a JSON credential payload with a fresh 96-bit random nonce.
    /// Returns `(nonce_12_bytes, ciphertext_with_auth_tag)`.
    pub fn encrypt_json(&self, data: &Value) -> Result<(Vec<u8>, Vec<u8>), EngineError> {
        let plaintext = serde_json::to_vec(data)
            .map_err(|e| EngineError::Crypto(format!("failed serializing credential: {e}")))?;
        let key = Key::<Aes256Gcm>::from_slice(&self.key_bytes);
        let cipher = Aes256Gcm::new(key);
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| EngineError::Crypto("AES-256-GCM encryption failed".into()))?;
        Ok((nonce_bytes.to_vec(), ciphertext))
    }

    /// Decrypts a stored `(nonce, ciphertext)` pair back into a JSON credential payload.
    pub fn decrypt_json(
        &self,
        nonce_bytes: &[u8],
        ciphertext: &[u8],
    ) -> Result<Value, EngineError> {
        if nonce_bytes.len() != 12 {
            return Err(EngineError::Crypto(format!(
                "invalid AES-GCM nonce length: expected 12, got {}",
                nonce_bytes.len()
            )));
        }
        let key = Key::<Aes256Gcm>::from_slice(&self.key_bytes);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|_| {
            EngineError::Crypto(
                "AES-256-GCM decryption failed (invalid encryption key or corrupted ciphertext)"
                    .into(),
            )
        })?;
        serde_json::from_slice(&plaintext).map_err(|e| {
            EngineError::Crypto(format!("decrypted credential is not valid JSON: {e}"))
        })
    }
}

/// SQLite-backed persistence layer for workflows, execution history, and encrypted credentials.
pub struct Storage {
    conn: Connection,
}

impl Storage {
    /// Opens or creates a SQLite database at `path` and runs schema migrations.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, EngineError> {
        let conn = Connection::open(path)
            .map_err(|e| EngineError::Storage(format!("failed opening sqlite db: {e}")))?;
        let storage = Self { conn };
        storage.init_schema()?;
        Ok(storage)
    }

    /// Opens an in-memory SQLite database (ideal for tests and ephemeral runs).
    pub fn open_in_memory() -> Result<Self, EngineError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| EngineError::Storage(format!("failed opening in-memory sqlite: {e}")))?;
        let storage = Self { conn };
        storage.init_schema()?;
        Ok(storage)
    }

    fn init_schema(&self) -> Result<(), EngineError> {
        self.conn
            .execute_batch(
                "
                PRAGMA journal_mode = WAL;
                PRAGMA foreign_keys = ON;

                CREATE TABLE IF NOT EXISTS workflows (
                    id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    name TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, id)
                );

                CREATE TABLE IF NOT EXISTS workflow_revisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    workflow_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    json TEXT NOT NULL,
                    author TEXT NOT NULL DEFAULT 'system',
                    message TEXT NOT NULL DEFAULT '',
                    parent_version INTEGER,
                    is_rollback INTEGER NOT NULL DEFAULT 0,
                    rollback_from_version INTEGER,
                    created_at TEXT NOT NULL,
                    UNIQUE (tenant_id, workflow_id, version)
                );

                CREATE INDEX IF NOT EXISTS idx_wf_revisions_lookup
                    ON workflow_revisions (tenant_id, workflow_id, version DESC);

                CREATE TABLE IF NOT EXISTS workflow_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    workflow_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    from_version INTEGER,
                    to_version INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    breaking_changes_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_wf_audit_lookup
                    ON workflow_audit_log (tenant_id, workflow_id, id DESC);

                CREATE TABLE IF NOT EXISTS executions (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    workflow_id TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    trigger_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    duration_us INTEGER NOT NULL,
                    node_outputs_json TEXT NOT NULL,
                    trace_json TEXT NOT NULL,
                    errors_json TEXT NOT NULL,
                    error_message TEXT,
                    failed_node TEXT,
                    parent_execution_id TEXT,
                    input_items_json TEXT NOT NULL DEFAULT '[]'
                );

                CREATE INDEX IF NOT EXISTS idx_executions_started_at
                    ON executions (started_at DESC);

                CREATE INDEX IF NOT EXISTS idx_executions_workflow_id
                    ON executions (workflow_id);

                CREATE INDEX IF NOT EXISTS idx_executions_status
                    ON executions (status);

                CREATE TABLE IF NOT EXISTS credentials (
                    id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    name TEXT NOT NULL,
                    cred_type TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, id),
                    UNIQUE (tenant_id, name)
                );

                CREATE TABLE IF NOT EXISTS dead_letter_queue (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    execution_id TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    trigger_type TEXT NOT NULL,
                    failed_node TEXT,
                    error_message TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    partial_outputs_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    replay_count INTEGER NOT NULL DEFAULT 0,
                    last_replay_execution_id TEXT,
                    created_at TEXT NOT NULL,
                    replayed_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_dlq_status_created
                    ON dead_letter_queue (status, created_at DESC);

                CREATE INDEX IF NOT EXISTS idx_dlq_workflow_id
                    ON dead_letter_queue (workflow_id);

                CREATE TABLE IF NOT EXISTS webhook_idempotency (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    route_key TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    content_type TEXT NOT NULL,
                    headers_json TEXT NOT NULL,
                    body_bytes BLOB NOT NULL,
                    execution_id TEXT NOT NULL,
                    created_at_unix INTEGER NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, route_key, idempotency_key)
                );

                CREATE INDEX IF NOT EXISTS idx_webhook_idemp_expires
                    ON webhook_idempotency (expires_at_unix);

                CREATE TABLE IF NOT EXISTS tags (
                    id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, id),
                    UNIQUE (tenant_id, name)
                );

                CREATE TABLE IF NOT EXISTS workflow_tags (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    workflow_id TEXT NOT NULL,
                    tag_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, workflow_id, tag_id)
                );

                CREATE INDEX IF NOT EXISTS idx_workflow_tags_tag
                    ON workflow_tags (tenant_id, tag_id);

                CREATE VIRTUAL TABLE IF NOT EXISTS executions_fts USING fts5(
                    execution_id UNINDEXED,
                    tenant_id UNINDEXED,
                    workflow_id,
                    workflow_name,
                    trigger_type,
                    status,
                    failed_node,
                    error_message,
                    node_names,
                    redacted_summary
                );

                CREATE TABLE IF NOT EXISTS execution_events (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    execution_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, execution_id, seq)
                );

                CREATE INDEX IF NOT EXISTS idx_execution_events_lookup
                    ON execution_events (tenant_id, execution_id, seq ASC);

                CREATE TABLE IF NOT EXISTS captured_webhooks (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    workflow_id TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    node_name TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    route_path TEXT NOT NULL,
                    headers_json TEXT NOT NULL,
                    query_json TEXT NOT NULL,
                    raw_body TEXT NOT NULL,
                    body_json TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    auth_mode TEXT NOT NULL DEFAULT 'none',
                    auth_verified INTEGER NOT NULL DEFAULT 1,
                    execution_id TEXT,
                    status_code INTEGER NOT NULL DEFAULT 200,
                    replay_count INTEGER NOT NULL DEFAULT 0,
                    last_replay_execution_id TEXT,
                    captured_at TEXT NOT NULL,
                    last_replayed_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_captured_webhooks_tenant_captured
                    ON captured_webhooks (tenant_id, captured_at DESC);

                CREATE INDEX IF NOT EXISTS idx_captured_webhooks_workflow
                    ON captured_webhooks (tenant_id, workflow_id, captured_at DESC);

                CREATE TABLE IF NOT EXISTS tenant_usage_monthly (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    period_ym TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    executions_total INTEGER NOT NULL DEFAULT 0,
                    executions_success INTEGER NOT NULL DEFAULT 0,
                    executions_error INTEGER NOT NULL DEFAULT 0,
                    executions_waiting INTEGER NOT NULL DEFAULT 0,
                    node_steps_total INTEGER NOT NULL DEFAULT 0,
                    duration_us_total INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, period_ym, workflow_id)
                );

                CREATE INDEX IF NOT EXISTS idx_tenant_usage_monthly_lookup
                    ON tenant_usage_monthly (tenant_id, period_ym, workflow_id);

                CREATE TABLE IF NOT EXISTS tenant_usage_rejections (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    period_ym TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, period_ym, kind)
                );

                CREATE TABLE IF NOT EXISTS workflow_canaries (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    workflow_id TEXT NOT NULL,
                    stable_version INTEGER NOT NULL,
                    canary_version INTEGER NOT NULL,
                    weight_pct INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    bundle_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, workflow_id)
                );

                CREATE INDEX IF NOT EXISTS idx_workflow_canaries_tenant
                    ON workflow_canaries (tenant_id, updated_at DESC);
                ",
            )
            .map_err(|e| EngineError::Storage(format!("schema init failed: {e}")))?;

        // Backward-compatible column migrations for pre-existing databases
        let _ = self.conn.execute(
            "ALTER TABLE workflows ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'",
            [],
        );
        let _ = self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_workflows_tenant_id ON workflows (tenant_id, id)",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE executions ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'",
            [],
        );
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_executions_tenant_started ON executions (tenant_id, started_at DESC)",
            [],
        );
        let _ = self
            .conn
            .execute("ALTER TABLE executions ADD COLUMN failed_node TEXT", []);
        let _ = self.conn.execute(
            "ALTER TABLE executions ADD COLUMN parent_execution_id TEXT",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE executions ADD COLUMN input_items_json TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE credentials ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'",
            [],
        );
        let _ = self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_credentials_tenant_id ON credentials (tenant_id, id)",
            [],
        );
        let _ = self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_credentials_tenant_name ON credentials (tenant_id, name)",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE dead_letter_queue ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'",
            [],
        );
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_dlq_tenant_status ON dead_letter_queue (tenant_id, status, created_at DESC)",
            [],
        );
        Ok(())
    }

    /// Inserts or updates a workflow definition in the default tenant and records an immutable
    /// revision if the canonical workflow definition changed.
    pub fn upsert_workflow(&self, wf: &Workflow) -> Result<String, EngineError> {
        self.upsert_workflow_for_tenant(DEFAULT_TENANT_ID, wf)
    }

    /// Inserts or updates a workflow definition scoped to `tenant_id` and records an immutable
    /// revision in `workflow_revisions` whenever the canonical snapshot changes.
    pub fn upsert_workflow_for_tenant(
        &self,
        tenant_id: &str,
        wf: &Workflow,
    ) -> Result<String, EngineError> {
        let rev = self.save_workflow_revision_internal(
            tenant_id, wf, "system", "", "deploy", false, None, true,
        )?;
        Ok(rev.workflow_id)
    }

    /// Saves a workflow definition for the default tenant and records an immutable revision + audit log.
    pub fn save_workflow_revision(
        &self,
        wf: &Workflow,
        author: &str,
        message: &str,
    ) -> Result<WorkflowRevisionRecord, EngineError> {
        self.save_workflow_revision_for_tenant(DEFAULT_TENANT_ID, wf, author, message)
    }

    /// Saves a workflow definition scoped to `tenant_id` and creates a new immutable revision + audit trail.
    pub fn save_workflow_revision_for_tenant(
        &self,
        tenant_id: &str,
        wf: &Workflow,
        author: &str,
        message: &str,
    ) -> Result<WorkflowRevisionRecord, EngineError> {
        self.save_workflow_revision_internal(
            tenant_id, wf, author, message, "save", false, None, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn save_workflow_revision_internal(
        &self,
        tenant_id: &str,
        wf: &Workflow,
        author: &str,
        message: &str,
        action: &str,
        is_rollback: bool,
        rollback_from_version: Option<u64>,
        dedupe_identical: bool,
    ) -> Result<WorkflowRevisionRecord, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let id = wf
            .id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sanitize_id(&wf.name));
        let json = serde_json::to_string(wf)
            .map_err(|e| EngineError::Storage(format!("failed serializing workflow: {e}")))?;
        let sha256 = canonical_workflow_sha256(wf)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let safe_author = if author.trim().is_empty() {
            "system"
        } else {
            author.trim()
        };

        self.conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| {
            EngineError::Storage(format!("save_workflow_revision BEGIN failed: {e}"))
        })?;

        let tx_res = (|| -> Result<WorkflowRevisionRecord, EngineError> {
            let latest_opt = self.get_latest_workflow_revision_inner(tid, &id)?;
            if dedupe_identical {
                if let Some(ref latest) = latest_opt {
                    if latest.sha256 == sha256
                        && latest.workflow_name == wf.name
                        && latest.active == wf.active
                    {
                        return Ok(latest.clone());
                    }
                }
            }

            let (next_version, parent_version, breaking_changes) = match latest_opt {
                Some(ref prev) => {
                    let breaking = parse_workflow(&prev.json)
                        .map(|old_wf| compute_workflow_diff(&old_wf, wf).breaking_changes)
                        .unwrap_or_default();
                    (prev.version.saturating_add(1), Some(prev.version), breaking)
                }
                None => (1u64, None, Vec::new()),
            };

            self.conn
                .execute(
                    "INSERT INTO workflows (id, tenant_id, name, active, json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(tenant_id, id) DO UPDATE SET
                        name = excluded.name,
                        active = excluded.active,
                        json = excluded.json,
                        updated_at = excluded.updated_at",
                    params![id, tid, wf.name, i64::from(wf.active), json, now],
                )
                .map_err(|e| EngineError::Storage(format!("upsert_workflow failed: {e}")))?;

            self.conn
                .execute(
                    "INSERT INTO workflow_revisions (
                        tenant_id, workflow_id, version, sha256, workflow_name, active,
                        json, author, message, parent_version, is_rollback, rollback_from_version,
                        created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        tid,
                        id,
                        next_version as i64,
                        sha256,
                        wf.name,
                        i64::from(wf.active),
                        json,
                        safe_author,
                        message,
                        parent_version.map(|v| v as i64),
                        i64::from(is_rollback),
                        rollback_from_version.map(|v| v as i64),
                        now
                    ],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("insert workflow_revision failed: {e}"))
                })?;

            let rev_row_id = self.conn.last_insert_rowid();
            let breaking_json =
                serde_json::to_string(&breaking_changes).unwrap_or_else(|_| "[]".into());
            self.conn
                .execute(
                    "INSERT INTO workflow_audit_log (
                        tenant_id, workflow_id, action, from_version, to_version,
                        actor, reason, breaking_changes_json, created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        tid,
                        id,
                        action,
                        parent_version.map(|v| v as i64),
                        next_version as i64,
                        safe_author,
                        message,
                        breaking_json,
                        now
                    ],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("insert workflow_audit_log failed: {e}"))
                })?;

            Ok(WorkflowRevisionRecord {
                id: rev_row_id,
                tenant_id: tid.to_string(),
                workflow_id: id,
                version: next_version,
                sha256,
                workflow_name: wf.name.clone(),
                active: wf.active,
                json,
                author: safe_author.to_string(),
                message: message.to_string(),
                parent_version,
                is_rollback,
                rollback_from_version,
                created_at: now,
            })
        })();

        match tx_res {
            Ok(rec) => {
                self.conn.execute_batch("COMMIT;").map_err(|e| {
                    EngineError::Storage(format!("save_workflow_revision COMMIT failed: {e}"))
                })?;
                Ok(rec)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    fn get_latest_workflow_revision_inner(
        &self,
        tenant_id: &str,
        workflow_id: &str,
    ) -> Result<Option<WorkflowRevisionRecord>, EngineError> {
        self.conn
            .query_row(
                "SELECT id, tenant_id, workflow_id, version, sha256, workflow_name, active,
                        json, author, message, parent_version, is_rollback, rollback_from_version,
                        created_at
                 FROM workflow_revisions
                 WHERE tenant_id = ?1 AND workflow_id = ?2
                 ORDER BY version DESC
                 LIMIT 1",
                params![tenant_id, workflow_id],
                decode_workflow_revision_row,
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_latest_workflow_revision failed: {e}")))
    }

    /// Lists immutable workflow revisions for the default tenant ordered newest-first.
    pub fn list_workflow_revisions(
        &self,
        workflow_id: &str,
        limit: usize,
    ) -> Result<Vec<WorkflowRevisionRecord>, EngineError> {
        self.list_workflow_revisions_for_tenant(DEFAULT_TENANT_ID, workflow_id, limit)
    }

    /// Lists immutable workflow revisions scoped to `tenant_id` ordered newest-first.
    pub fn list_workflow_revisions_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        limit: usize,
    ) -> Result<Vec<WorkflowRevisionRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let lim = limit.clamp(1, 1000) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, tenant_id, workflow_id, version, sha256, workflow_name, active,
                        json, author, message, parent_version, is_rollback, rollback_from_version,
                        created_at
                 FROM workflow_revisions
                 WHERE tenant_id = ?1 AND workflow_id = ?2
                 ORDER BY version DESC
                 LIMIT ?3",
            )
            .map_err(|e| EngineError::Storage(format!("list_workflow_revisions prepare: {e}")))?;
        let rows = stmt
            .query_map(params![tid, workflow_id, lim], decode_workflow_revision_row)
            .map_err(|e| EngineError::Storage(format!("list_workflow_revisions query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EngineError::Storage(format!("revision row decode: {e}")))?);
        }
        Ok(out)
    }

    /// Fetches a specific immutable workflow revision for the default tenant.
    pub fn get_workflow_revision(
        &self,
        workflow_id: &str,
        version: u64,
    ) -> Result<Option<WorkflowRevisionRecord>, EngineError> {
        self.get_workflow_revision_for_tenant(DEFAULT_TENANT_ID, workflow_id, version)
    }

    /// Fetches a specific immutable workflow revision scoped to `tenant_id`.
    pub fn get_workflow_revision_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        version: u64,
    ) -> Result<Option<WorkflowRevisionRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        self.conn
            .query_row(
                "SELECT id, tenant_id, workflow_id, version, sha256, workflow_name, active,
                        json, author, message, parent_version, is_rollback, rollback_from_version,
                        created_at
                 FROM workflow_revisions
                 WHERE tenant_id = ?1 AND workflow_id = ?2 AND version = ?3",
                params![tid, workflow_id, version as i64],
                decode_workflow_revision_row,
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_workflow_revision failed: {e}")))
    }

    /// Computes a semantic diff between two stored revisions in the default tenant.
    pub fn diff_workflow_revisions(
        &self,
        workflow_id: &str,
        from_version: u64,
        to_version: u64,
    ) -> Result<WorkflowDiff, EngineError> {
        self.diff_workflow_revisions_for_tenant(
            DEFAULT_TENANT_ID,
            workflow_id,
            from_version,
            to_version,
        )
    }

    /// Computes a semantic diff between two stored revisions scoped to `tenant_id`.
    pub fn diff_workflow_revisions_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        from_version: u64,
        to_version: u64,
    ) -> Result<WorkflowDiff, EngineError> {
        let rev_a = self
            .get_workflow_revision_for_tenant(tenant_id, workflow_id, from_version)?
            .ok_or_else(|| {
                EngineError::Storage(format!(
                    "workflow '{workflow_id}' revision v{from_version} not found"
                ))
            })?;
        let rev_b = self
            .get_workflow_revision_for_tenant(tenant_id, workflow_id, to_version)?
            .ok_or_else(|| {
                EngineError::Storage(format!(
                    "workflow '{workflow_id}' revision v{to_version} not found"
                ))
            })?;
        let wf_a = parse_workflow(&rev_a.json)?;
        let wf_b = parse_workflow(&rev_b.json)?;
        let mut diff = compute_workflow_diff(&wf_a, &wf_b);
        diff.from_version = Some(from_version);
        diff.to_version = Some(to_version);
        Ok(diff)
    }

    /// Rolls back a workflow in the default tenant to `target_version`, creating a new immutable
    /// revision and recording a full audit trail entry.
    pub fn rollback_workflow(
        &self,
        workflow_id: &str,
        target_version: u64,
        actor: &str,
        reason: &str,
    ) -> Result<WorkflowRollbackOutcome, EngineError> {
        self.rollback_workflow_for_tenant(
            DEFAULT_TENANT_ID,
            workflow_id,
            target_version,
            actor,
            reason,
        )
    }

    /// Rolls back a workflow scoped to `tenant_id` to `target_version`, creating a new immutable
    /// revision (`version = latest + 1`, `is_rollback = true`) and audit record.
    pub fn rollback_workflow_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        target_version: u64,
        actor: &str,
        reason: &str,
    ) -> Result<WorkflowRollbackOutcome, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let latest = self
            .get_latest_workflow_revision_inner(tid, workflow_id)?
            .ok_or_else(|| {
                EngineError::Storage(format!("workflow '{workflow_id}' has no revision history"))
            })?;
        let target = self
            .get_workflow_revision_for_tenant(tid, workflow_id, target_version)?
            .ok_or_else(|| {
                EngineError::Storage(format!(
                    "workflow '{workflow_id}' revision v{target_version} not found"
                ))
            })?;
        let current_wf = parse_workflow(&latest.json)?;
        let mut target_wf = parse_workflow(&target.json)?;
        if target_wf.id.as_deref().unwrap_or("").is_empty() {
            target_wf.id = Some(workflow_id.to_string());
        }

        let mut diff = compute_workflow_diff(&current_wf, &target_wf);
        let effective_reason = if reason.trim().is_empty() {
            format!("rollback to v{target_version}")
        } else {
            reason.trim().to_string()
        };

        let new_rev = self.save_workflow_revision_internal(
            tid,
            &target_wf,
            actor,
            &effective_reason,
            "rollback",
            true,
            Some(target_version),
            false,
        )?;
        diff.from_version = Some(latest.version);
        diff.to_version = Some(new_rev.version);

        Ok(WorkflowRollbackOutcome {
            tenant_id: tid.to_string(),
            workflow_id: workflow_id.to_string(),
            previous_version: latest.version,
            target_version,
            new_version: new_rev.version,
            sha256: new_rev.sha256,
            actor: new_rev.author,
            reason: effective_reason,
            diff,
            created_at: new_rev.created_at,
        })
    }

    /// Lists workflow governance audit records for the default tenant.
    pub fn list_workflow_audit(
        &self,
        workflow_id: &str,
        limit: usize,
    ) -> Result<Vec<WorkflowAuditRecord>, EngineError> {
        self.list_workflow_audit_for_tenant(DEFAULT_TENANT_ID, workflow_id, limit)
    }

    /// Lists workflow governance audit records scoped to `tenant_id` ordered newest-first.
    pub fn list_workflow_audit_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        limit: usize,
    ) -> Result<Vec<WorkflowAuditRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let lim = limit.clamp(1, 1000) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, tenant_id, workflow_id, action, from_version, to_version,
                        actor, reason, breaking_changes_json, created_at
                 FROM workflow_audit_log
                 WHERE tenant_id = ?1 AND workflow_id = ?2
                 ORDER BY id DESC
                 LIMIT ?3",
            )
            .map_err(|e| EngineError::Storage(format!("list_workflow_audit prepare: {e}")))?;
        let rows = stmt
            .query_map(params![tid, workflow_id, lim], decode_workflow_audit_row)
            .map_err(|e| EngineError::Storage(format!("list_workflow_audit query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EngineError::Storage(format!("audit row decode: {e}")))?);
        }
        Ok(out)
    }

    /// Lists all persisted workflows in the default tenant ordered deterministically by id.
    pub fn list_workflows(&self) -> Result<Vec<StoredWorkflowRecord>, EngineError> {
        self.list_workflows_for_tenant(DEFAULT_TENANT_ID)
    }

    /// Lists all persisted workflows scoped to `tenant_id` ordered deterministically by id.
    pub fn list_workflows_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<StoredWorkflowRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, active, json, updated_at
                 FROM workflows
                 WHERE tenant_id = ?1
                 ORDER BY id ASC",
            )
            .map_err(|e| EngineError::Storage(format!("list_workflows prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![tid], |row| {
                Ok(StoredWorkflowRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    active: row.get::<_, i64>(2)? != 0,
                    json: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            })
            .map_err(|e| EngineError::Storage(format!("list_workflows query failed: {e}")))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EngineError::Storage(format!("workflow row decode: {e}")))?);
        }
        Ok(out)
    }

    /// Fetches a single workflow by id in the default tenant.
    pub fn get_workflow(&self, id: &str) -> Result<Option<StoredWorkflowRecord>, EngineError> {
        self.get_workflow_for_tenant(DEFAULT_TENANT_ID, id)
    }

    /// Fetches a single workflow by id scoped to `tenant_id`.
    pub fn get_workflow_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<StoredWorkflowRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        self.conn
            .query_row(
                "SELECT id, name, active, json, updated_at
                 FROM workflows
                 WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
                |row| {
                    Ok(StoredWorkflowRecord {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        active: row.get::<_, i64>(2)? != 0,
                        json: row.get(3)?,
                        updated_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_workflow failed: {e}")))
    }

    /// Deletes a workflow by ID in the default tenant, returning the removed record if found.
    pub fn delete_workflow(&self, id: &str) -> Result<Option<StoredWorkflowRecord>, EngineError> {
        self.delete_workflow_for_tenant(DEFAULT_TENANT_ID, id)
    }

    /// Deletes a workflow and its tag assignments strictly within `tenant_id`.
    pub fn delete_workflow_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<StoredWorkflowRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let existing = self.get_workflow_for_tenant(tid, id)?;
        let Some(rec) = existing else {
            return Ok(None);
        };
        self.conn
            .execute(
                "DELETE FROM workflow_tags WHERE tenant_id = ?1 AND workflow_id = ?2",
                params![tid, id],
            )
            .map_err(|e| EngineError::Storage(format!("delete_workflow tags failed: {e}")))?;
        self.conn
            .execute(
                "DELETE FROM workflows WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
            )
            .map_err(|e| EngineError::Storage(format!("delete_workflow failed: {e}")))?;
        Ok(Some(rec))
    }

    /// Activates or deactivates a workflow in the default tenant.
    pub fn set_workflow_active(
        &self,
        id: &str,
        active: bool,
    ) -> Result<Option<StoredWorkflowRecord>, EngineError> {
        self.set_workflow_active_for_tenant(DEFAULT_TENANT_ID, id, active)
    }

    /// Activates or deactivates a workflow strictly within `tenant_id`, syncing the stored JSON.
    pub fn set_workflow_active_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
        active: bool,
    ) -> Result<Option<StoredWorkflowRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let Some(existing) = self.get_workflow_for_tenant(tid, id)? else {
            return Ok(None);
        };
        let mut wf = parse_workflow(&existing.json)?;
        wf.active = active;
        let updated_json = serde_json::to_string(&wf)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.conn
            .execute(
                "UPDATE workflows
                 SET active = ?1, json = ?2, updated_at = ?3
                 WHERE tenant_id = ?4 AND id = ?5",
                params![i64::from(active), updated_json, now, tid, id],
            )
            .map_err(|e| EngineError::Storage(format!("set_workflow_active failed: {e}")))?;
        Ok(Some(StoredWorkflowRecord {
            id: existing.id,
            name: existing.name,
            active,
            json: updated_json,
            updated_at: now,
        }))
    }

    /// Persists an execution outcome in the default tenant (either `Ok(ExecutionResult)` or `Err(error_message)`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_execution(
        &self,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        started_at: &str,
        finished_at: &str,
        duration_us: u64,
        result: Result<&ExecutionResult, &str>,
    ) -> Result<String, EngineError> {
        self.record_execution_for_tenant(
            DEFAULT_TENANT_ID,
            workflow_id,
            workflow_name,
            trigger_type,
            started_at,
            finished_at,
            duration_us,
            result,
        )
    }

    /// Generates a unique deterministic-format execution ID (`exec-<us>-<seq>`).
    pub fn generate_execution_id() -> String {
        generate_execution_id()
    }

    /// Persists an execution outcome scoped to `tenant_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_execution_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        started_at: &str,
        finished_at: &str,
        duration_us: u64,
        result: Result<&ExecutionResult, &str>,
    ) -> Result<String, EngineError> {
        let exec_id = generate_execution_id();
        self.record_execution_with_id_for_tenant(
            &exec_id,
            tenant_id,
            workflow_id,
            workflow_name,
            trigger_type,
            started_at,
            finished_at,
            duration_us,
            result,
            &BTreeMap::new(),
            None,
        )
    }

    /// Persists an execution outcome using a pre-allocated `exec_id` (enabling live SSE stream
    /// correlation before completion) with strict credential and external secret redaction.
    #[allow(clippy::too_many_arguments)]
    pub fn record_execution_with_id_for_tenant(
        &self,
        exec_id: &str,
        tenant_id: &str,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        started_at: &str,
        finished_at: &str,
        duration_us: u64,
        result: Result<&ExecutionResult, &str>,
        credentials: &BTreeMap<String, CredentialRecord>,
        secrets: Option<&SecretsManager>,
    ) -> Result<String, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let ext_list: Vec<String> = secrets
            .map(SecretsManager::collect_redaction_values)
            .unwrap_or_default();
        let (status, outputs_json, trace_json, errors_json, error_msg) = match result {
            Ok(res) => {
                let mut safe_outputs = redact_dlq_payload(
                    &serde_json::to_value(&res.node_outputs).unwrap_or(Value::Null),
                    credentials,
                );
                let mut safe_trace = redact_dlq_payload(
                    &serde_json::to_value(&res.trace).unwrap_or(Value::Null),
                    credentials,
                );
                let mut safe_errs = redact_dlq_payload(
                    &serde_json::to_value(&res.errors).unwrap_or(Value::Null),
                    credentials,
                );
                if !ext_list.is_empty() {
                    safe_outputs = redact_value_with_list(&safe_outputs, &ext_list);
                    safe_trace = redact_value_with_list(&safe_trace, &ext_list);
                    safe_errs = redact_value_with_list(&safe_errs, &ext_list);
                }
                let outputs = serde_json::to_string(&safe_outputs).unwrap_or_else(|_| "{}".into());
                let trace = serde_json::to_string(&safe_trace).unwrap_or_else(|_| "[]".into());
                let errs = serde_json::to_string(&safe_errs).unwrap_or_else(|_| "[]".into());
                let st = if res.pending_resume.is_some() {
                    "waiting"
                } else {
                    "success"
                };
                (st, outputs, trace, errs, None)
            }
            Err(err) => {
                let mut safe_err = redact_dlq_string(err, credentials);
                if !ext_list.is_empty() {
                    safe_err = redact_string_with_list(&safe_err, &ext_list);
                }
                (
                    "error",
                    "{}".to_string(),
                    "[]".to_string(),
                    "[]".to_string(),
                    Some(safe_err),
                )
            }
        };

        self.conn
            .execute(
                "INSERT INTO executions (
                    id, tenant_id, workflow_id, workflow_name, trigger_type, status,
                    started_at, finished_at, duration_us,
                    node_outputs_json, trace_json, errors_json, error_message,
                    failed_node, parent_execution_id, input_items_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, NULL, '[]')",
                params![
                    exec_id,
                    tid,
                    workflow_id,
                    workflow_name,
                    trigger_type,
                    status,
                    started_at,
                    finished_at,
                    duration_us as i64,
                    outputs_json,
                    trace_json,
                    errors_json,
                    error_msg
                ],
            )
            .map_err(|e| EngineError::Storage(format!("record_execution failed: {e}")))?;

        self.upsert_execution_fts_row(
            exec_id,
            tid,
            workflow_id,
            workflow_name,
            trigger_type,
            status,
            None,
            error_msg.as_deref(),
            &trace_json,
            &outputs_json,
            credentials,
        )?;

        Ok(exec_id.to_string())
    }

    /// Inserts a newly queued execution record (`status = 'queued'`) in the default tenant.
    pub fn enqueue_execution(
        &self,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        input_items: &[Value],
        parent_execution_id: Option<&str>,
    ) -> Result<String, EngineError> {
        self.enqueue_execution_for_tenant(
            DEFAULT_TENANT_ID,
            workflow_id,
            workflow_name,
            trigger_type,
            input_items,
            parent_execution_id,
        )
    }

    /// Inserts a newly queued execution record scoped to `tenant_id`.
    pub fn enqueue_execution_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        input_items: &[Value],
        parent_execution_id: Option<&str>,
    ) -> Result<String, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let exec_id = generate_execution_id();
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let input_json = serde_json::to_string(input_items).unwrap_or_else(|_| "[]".into());
        self.conn
            .execute(
                "INSERT INTO executions (
                    id, tenant_id, workflow_id, workflow_name, trigger_type, status,
                    started_at, finished_at, duration_us,
                    node_outputs_json, trace_json, errors_json, error_message,
                    failed_node, parent_execution_id, input_items_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'queued', ?6, '', 0, '{}', '[]', '[]', NULL, NULL, ?7, ?8)",
                params![
                    exec_id,
                    tid,
                    workflow_id,
                    workflow_name,
                    trigger_type,
                    now,
                    parent_execution_id,
                    input_json
                ],
            )
            .map_err(|e| EngineError::Storage(format!("enqueue_execution failed: {e}")))?;
        Ok(exec_id)
    }

    /// Atomically transitions a `queued` execution to `running`. Returns `false` if it was
    /// already canceled or not in `queued` state.
    pub fn transition_execution_running(&self, exec_id: &str) -> Result<bool, EngineError> {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let changed = self
            .conn
            .execute(
                "UPDATE executions SET status = 'running', started_at = ?1
                 WHERE id = ?2 AND status = 'queued'",
                params![now, exec_id],
            )
            .map_err(|e| {
                EngineError::Storage(format!("transition_execution_running failed: {e}"))
            })?;
        Ok(changed > 0)
    }

    /// Transitions a `running` execution to `success` (or `waiting` if paused at a Wait webhook),
    /// scrubbing any decrypted credential secrets before writing to SQLite.
    pub fn complete_execution_success(
        &self,
        exec_id: &str,
        duration_us: u64,
        result: &ExecutionResult,
        credentials: &BTreeMap<String, CredentialRecord>,
    ) -> Result<(), EngineError> {
        let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let status = if result.pending_resume.is_some() {
            "waiting"
        } else {
            "success"
        };
        let outputs_val = redact_secrets_in_value(
            &serde_json::to_value(&result.node_outputs).unwrap_or(Value::Null),
            credentials,
        );
        let trace_val = redact_secrets_in_value(
            &serde_json::to_value(&result.trace).unwrap_or(Value::Null),
            credentials,
        );
        let errors_val = redact_secrets_in_value(
            &serde_json::to_value(&result.errors).unwrap_or(Value::Null),
            credentials,
        );
        let outputs_json = serde_json::to_string(&outputs_val).unwrap_or_else(|_| "{}".into());
        let trace_json = serde_json::to_string(&trace_val).unwrap_or_else(|_| "[]".into());
        let errors_json = serde_json::to_string(&errors_val).unwrap_or_else(|_| "[]".into());

        self.conn
            .execute(
                "UPDATE executions
                 SET status = ?1, finished_at = ?2, duration_us = ?3,
                     node_outputs_json = ?4, trace_json = ?5, errors_json = ?6,
                     error_message = NULL, failed_node = NULL
                 WHERE id = ?7",
                params![
                    status,
                    finished_at,
                    duration_us as i64,
                    outputs_json,
                    trace_json,
                    errors_json,
                    exec_id
                ],
            )
            .map_err(|e| EngineError::Storage(format!("complete_execution_success failed: {e}")))?;
        self.reindex_execution_fts_by_id(exec_id, credentials)?;
        Ok(())
    }

    /// Transitions a `running` execution to `error`, persisting partial `node_outputs` and
    /// `failed_node` so a subsequent retry can resume strictly from the failed node.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_execution_error(
        &self,
        exec_id: &str,
        duration_us: u64,
        partial_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
        trace: &[crate::engine::NodeExecutionTrace],
        errors: &[crate::engine::ExecutionErrorRecord],
        failed_node: Option<&str>,
        error_message: &str,
        credentials: &BTreeMap<String, CredentialRecord>,
    ) -> Result<(), EngineError> {
        let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let safe_err = redact_credential_secrets(error_message, credentials);
        let outputs_val = redact_secrets_in_value(
            &serde_json::to_value(partial_outputs).unwrap_or(Value::Null),
            credentials,
        );
        let trace_val = redact_secrets_in_value(
            &serde_json::to_value(trace).unwrap_or(Value::Null),
            credentials,
        );
        let errors_val = redact_secrets_in_value(
            &serde_json::to_value(errors).unwrap_or(Value::Null),
            credentials,
        );
        let outputs_json = serde_json::to_string(&outputs_val).unwrap_or_else(|_| "{}".into());
        let trace_json = serde_json::to_string(&trace_val).unwrap_or_else(|_| "[]".into());
        let errors_json = serde_json::to_string(&errors_val).unwrap_or_else(|_| "[]".into());

        self.conn
            .execute(
                "UPDATE executions
                 SET status = 'error', finished_at = ?1, duration_us = ?2,
                     node_outputs_json = ?3, trace_json = ?4, errors_json = ?5,
                     error_message = ?6, failed_node = ?7
                 WHERE id = ?8",
                params![
                    finished_at,
                    duration_us as i64,
                    outputs_json,
                    trace_json,
                    errors_json,
                    safe_err,
                    failed_node,
                    exec_id
                ],
            )
            .map_err(|e| EngineError::Storage(format!("complete_execution_error failed: {e}")))?;
        self.reindex_execution_fts_by_id(exec_id, credentials)?;
        Ok(())
    }

    /// Cancels a `queued` or `waiting` execution atomically. Returns `true` if canceled.
    pub fn cancel_execution(&self, exec_id: &str) -> Result<bool, EngineError> {
        let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let changed = self
            .conn
            .execute(
                "UPDATE executions
                 SET status = 'canceled', finished_at = ?1
                 WHERE id = ?2 AND status IN ('queued', 'waiting')",
                params![finished_at, exec_id],
            )
            .map_err(|e| EngineError::Storage(format!("cancel_execution failed: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists execution logs in the default tenant ordered newest-first, optionally filtered by `workflow_id`.
    pub fn list_executions(
        &self,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ExecutionLogRecord>, EngineError> {
        self.list_executions_for_tenant(DEFAULT_TENANT_ID, workflow_id, limit)
    }

    /// Lists execution logs scoped strictly to `tenant_id`, ordered newest-first.
    pub fn list_executions_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ExecutionLogRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let lim = limit.clamp(1, 1000) as i64;
        let mut out = Vec::new();
        if let Some(wf_id) = workflow_id {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT id, workflow_id, workflow_name, trigger_type, status,
                            started_at, finished_at, duration_us,
                            node_outputs_json, trace_json, errors_json, error_message,
                            failed_node, parent_execution_id, input_items_json
                     FROM executions
                     WHERE tenant_id = ?1 AND workflow_id = ?2
                     ORDER BY started_at DESC, id DESC
                     LIMIT ?3",
                )
                .map_err(|e| EngineError::Storage(format!("list_executions prepare: {e}")))?;
            let rows = stmt
                .query_map(params![tid, wf_id, lim], decode_execution_row)
                .map_err(|e| EngineError::Storage(format!("list_executions query: {e}")))?;
            for r in rows {
                out.push(r.map_err(|e| EngineError::Storage(format!("exec row: {e}")))?);
            }
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT id, workflow_id, workflow_name, trigger_type, status,
                            started_at, finished_at, duration_us,
                            node_outputs_json, trace_json, errors_json, error_message,
                            failed_node, parent_execution_id, input_items_json
                     FROM executions
                     WHERE tenant_id = ?1
                     ORDER BY started_at DESC, id DESC
                     LIMIT ?2",
                )
                .map_err(|e| EngineError::Storage(format!("list_executions prepare: {e}")))?;
            let rows = stmt
                .query_map(params![tid, lim], decode_execution_row)
                .map_err(|e| EngineError::Storage(format!("list_executions query: {e}")))?;
            for r in rows {
                out.push(r.map_err(|e| EngineError::Storage(format!("exec row: {e}")))?);
            }
        }
        Ok(out)
    }

    /// Fetches a single execution record by ID in the default tenant.
    pub fn get_execution(&self, id: &str) -> Result<Option<ExecutionLogRecord>, EngineError> {
        self.get_execution_for_tenant(DEFAULT_TENANT_ID, id)
    }

    /// Fetches a single execution record by ID scoped strictly to `tenant_id`.
    pub fn get_execution_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<ExecutionLogRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        self.conn
            .query_row(
                "SELECT id, workflow_id, workflow_name, trigger_type, status,
                        started_at, finished_at, duration_us,
                        node_outputs_json, trace_json, errors_json, error_message,
                        failed_node, parent_execution_id, input_items_json
                 FROM executions WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
                decode_execution_row,
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_execution failed: {e}")))
    }

    /// Lists execution records filtered by optional `workflow_id` and `status` within `tenant_id`.
    pub fn list_executions_filtered_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ExecutionLogRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let lim = limit.clamp(1, 1000) as i64;
        let mut out = Vec::new();
        match (workflow_id, status) {
            (Some(wf_id), Some(st)) => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT id, workflow_id, workflow_name, trigger_type, status,
                                started_at, finished_at, duration_us,
                                node_outputs_json, trace_json, errors_json, error_message,
                                failed_node, parent_execution_id, input_items_json
                         FROM executions
                         WHERE tenant_id = ?1 AND workflow_id = ?2 AND status = ?3
                         ORDER BY started_at DESC, id DESC
                         LIMIT ?4",
                    )
                    .map_err(|e| {
                        EngineError::Storage(format!("list_executions_filtered prepare: {e}"))
                    })?;
                let rows = stmt
                    .query_map(params![tid, wf_id, st, lim], decode_execution_row)
                    .map_err(|e| {
                        EngineError::Storage(format!("list_executions_filtered query: {e}"))
                    })?;
                for r in rows {
                    out.push(r.map_err(|e| EngineError::Storage(format!("exec row: {e}")))?);
                }
            }
            (Some(wf_id), None) => {
                return self.list_executions_for_tenant(tid, Some(wf_id), limit);
            }
            (None, Some(st)) => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT id, workflow_id, workflow_name, trigger_type, status,
                                started_at, finished_at, duration_us,
                                node_outputs_json, trace_json, errors_json, error_message,
                                failed_node, parent_execution_id, input_items_json
                         FROM executions
                         WHERE tenant_id = ?1 AND status = ?2
                         ORDER BY started_at DESC, id DESC
                         LIMIT ?3",
                    )
                    .map_err(|e| {
                        EngineError::Storage(format!("list_executions_filtered prepare: {e}"))
                    })?;
                let rows = stmt
                    .query_map(params![tid, st, lim], decode_execution_row)
                    .map_err(|e| {
                        EngineError::Storage(format!("list_executions_filtered query: {e}"))
                    })?;
                for r in rows {
                    out.push(r.map_err(|e| EngineError::Storage(format!("exec row: {e}")))?);
                }
            }
            (None, None) => {
                return self.list_executions_for_tenant(tid, None, limit);
            }
        }
        Ok(out)
    }

    /// Deletes a single execution record by ID in the default tenant.
    pub fn delete_execution(&self, id: &str) -> Result<Option<ExecutionLogRecord>, EngineError> {
        self.delete_execution_for_tenant(DEFAULT_TENANT_ID, id)
    }

    /// Deletes an execution record and removes it from the FTS5 index strictly within `tenant_id`.
    pub fn delete_execution_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<ExecutionLogRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let Some(rec) = self.get_execution_for_tenant(tid, id)? else {
            return Ok(None);
        };
        self.conn
            .execute(
                "DELETE FROM executions WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
            )
            .map_err(|e| EngineError::Storage(format!("delete_execution failed: {e}")))?;
        let _ = self.conn.execute(
            "DELETE FROM executions_fts WHERE execution_id = ?1 AND tenant_id = ?2",
            params![id, tid],
        );
        Ok(Some(rec))
    }

    /// Persists redacted input items and failed node name on an existing execution row
    /// so `POST /api/v1/executions/{id}/retry` can accurately replay failed executions.
    pub fn update_execution_failure_metadata(
        &self,
        exec_id: &str,
        failed_node: Option<&str>,
        input_items: &[Value],
        credentials: &BTreeMap<String, CredentialRecord>,
    ) -> Result<(), EngineError> {
        let safe_inputs = redact_dlq_payload(&Value::Array(input_items.to_vec()), credentials);
        let inputs_json = serde_json::to_string(&safe_inputs).unwrap_or_else(|_| "[]".into());
        self.conn
            .execute(
                "UPDATE executions
                 SET failed_node = COALESCE(?1, failed_node),
                     input_items_json = ?2
                 WHERE id = ?3",
                params![failed_node, inputs_json, exec_id],
            )
            .map_err(|e| {
                EngineError::Storage(format!("update_execution_failure_metadata failed: {e}"))
            })?;
        Ok(())
    }

    /// Encrypts and upserts a credential in SQLite using AES-256-GCM in the default tenant.
    pub fn save_credential(
        &self,
        cipher: &CredentialCipher,
        id: &str,
        name: &str,
        cred_type: &str,
        data: &Value,
    ) -> Result<(), EngineError> {
        self.save_credential_for_tenant(DEFAULT_TENANT_ID, cipher, id, name, cred_type, data)
    }

    /// Encrypts and upserts a credential scoped to `tenant_id` using a tenant-derived AES-256-GCM key.
    pub fn save_credential_for_tenant(
        &self,
        tenant_id: &str,
        cipher: &CredentialCipher,
        id: &str,
        name: &str,
        cred_type: &str,
        data: &Value,
    ) -> Result<(), EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let tenant_cipher = cipher.for_tenant(tid);
        let (nonce, ciphertext) = tenant_cipher.encrypt_json(data)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.conn
            .execute(
                "INSERT INTO credentials (id, tenant_id, name, cred_type, nonce, ciphertext, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(tenant_id, id) DO UPDATE SET
                    name = excluded.name,
                    cred_type = excluded.cred_type,
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext,
                    updated_at = excluded.updated_at",
                params![id, tid, name, cred_type, nonce, ciphertext, now, now],
            )
            .map_err(|e| EngineError::Storage(format!("save_credential failed: {e}")))?;
        Ok(())
    }

    /// Decrypts a single credential by id or name in the default tenant.
    pub fn load_credential(
        &self,
        cipher: &CredentialCipher,
        id_or_name: &str,
    ) -> Result<Option<CredentialRecord>, EngineError> {
        self.load_credential_for_tenant(DEFAULT_TENANT_ID, cipher, id_or_name)
    }

    /// Decrypts a single credential scoped strictly to `tenant_id`.
    pub fn load_credential_for_tenant(
        &self,
        tenant_id: &str,
        cipher: &CredentialCipher,
        id_or_name: &str,
    ) -> Result<Option<CredentialRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let tenant_cipher = cipher.for_tenant(tid);
        type CredRow = (String, String, String, Vec<u8>, Vec<u8>);
        let row_opt: Option<CredRow> = self
            .conn
            .query_row(
                "SELECT id, name, cred_type, nonce, ciphertext
                 FROM credentials
                 WHERE tenant_id = ?1 AND (id = ?2 OR name = ?2)
                 LIMIT 1",
                params![tid, id_or_name],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("load_credential failed: {e}")))?;

        let Some((id, name, cred_type, nonce, ciphertext)) = row_opt else {
            return Ok(None);
        };
        let data = tenant_cipher.decrypt_json(&nonce, &ciphertext)?;
        Ok(Some(CredentialRecord {
            id,
            name,
            cred_type,
            data,
        }))
    }

    /// Loads and decrypts all credentials in the default tenant into a lookup map keyed by both ID and Name.
    pub fn load_all_credentials(
        &self,
        cipher: &CredentialCipher,
    ) -> Result<BTreeMap<String, CredentialRecord>, EngineError> {
        self.load_all_credentials_for_tenant(DEFAULT_TENANT_ID, cipher)
    }

    /// Loads and decrypts all credentials scoped strictly to `tenant_id`.
    pub fn load_all_credentials_for_tenant(
        &self,
        tenant_id: &str,
        cipher: &CredentialCipher,
    ) -> Result<BTreeMap<String, CredentialRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let tenant_cipher = cipher.for_tenant(tid);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, cred_type, nonce, ciphertext
                 FROM credentials
                 WHERE tenant_id = ?1
                 ORDER BY id ASC",
            )
            .map_err(|e| EngineError::Storage(format!("load_all_credentials prepare: {e}")))?;
        let rows = stmt
            .query_map(params![tid], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            })
            .map_err(|e| EngineError::Storage(format!("load_all_credentials query: {e}")))?;

        let mut map = BTreeMap::new();
        for row in rows {
            let (id, name, cred_type, nonce, ciphertext) =
                row.map_err(|e| EngineError::Storage(format!("cred row decode: {e}")))?;
            let data = tenant_cipher.decrypt_json(&nonce, &ciphertext)?;
            let rec = CredentialRecord {
                id: id.clone(),
                name: name.clone(),
                cred_type,
                data,
            };
            map.insert(id, rec.clone());
            map.insert(name, rec);
        }
        Ok(map)
    }

    /// Lists non-secret credential metadata summaries in the default tenant.
    pub fn list_credential_summaries(&self) -> Result<Vec<CredentialSummary>, EngineError> {
        self.list_credential_summaries_for_tenant(DEFAULT_TENANT_ID)
    }

    /// Lists non-secret credential metadata summaries scoped strictly to `tenant_id`.
    pub fn list_credential_summaries_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CredentialSummary>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, cred_type, created_at, updated_at
                 FROM credentials
                 WHERE tenant_id = ?1
                 ORDER BY id ASC",
            )
            .map_err(|e| EngineError::Storage(format!("list_credentials prepare: {e}")))?;
        let rows = stmt
            .query_map(params![tid], |row| {
                Ok(CredentialSummary {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    cred_type: row.get(2)?,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            })
            .map_err(|e| EngineError::Storage(format!("list_credentials query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EngineError::Storage(format!("cred summary row: {e}")))?);
        }
        Ok(out)
    }

    /// Deletes a stored credential by ID in the default tenant, returning non-secret metadata.
    pub fn delete_credential(&self, id: &str) -> Result<Option<CredentialSummary>, EngineError> {
        self.delete_credential_for_tenant(DEFAULT_TENANT_ID, id)
    }

    /// Deletes a stored credential strictly within `tenant_id`, returning non-secret metadata only.
    pub fn delete_credential_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<CredentialSummary>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let summary = self
            .conn
            .query_row(
                "SELECT id, name, cred_type, created_at, updated_at
                 FROM credentials WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
                |row| {
                    Ok(CredentialSummary {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        cred_type: row.get(2)?,
                        created_at: row.get(3)?,
                        updated_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("delete_credential lookup failed: {e}")))?;
        let Some(summary) = summary else {
            return Ok(None);
        };
        self.conn
            .execute(
                "DELETE FROM credentials WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
            )
            .map_err(|e| EngineError::Storage(format!("delete_credential failed: {e}")))?;
        Ok(Some(summary))
    }

    /// Generates a unique credential ID when a REST client omits `id`.
    pub fn generate_credential_id() -> String {
        let seq = CRED_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ts = Utc::now().timestamp_micros();
        format!("cred-{ts}-{seq:04}")
    }

    // ========================================================================
    // Tags & Workflow Tag Associations (n8n Public API v1)
    // ========================================================================

    /// Creates a new tag strictly within `tenant_id`.
    pub fn create_tag_for_tenant(
        &self,
        tenant_id: &str,
        id: Option<&str>,
        name: &str,
    ) -> Result<TagRecord, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(EngineError::InvalidInput("tag name cannot be empty".into()));
        }
        let tag_id = match id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_string(),
            None => generate_tag_id(),
        };
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.conn
            .execute(
                "INSERT INTO tags (id, tenant_id, name, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![tag_id, tid, trimmed, now, now],
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("UNIQUE") {
                    EngineError::InvalidInput(format!("tag '{trimmed}' already exists"))
                } else {
                    EngineError::Storage(format!("create_tag failed: {e}"))
                }
            })?;
        Ok(TagRecord {
            id: tag_id,
            name: trimmed.to_string(),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// Lists all tags scoped to `tenant_id` in deterministic ID order.
    pub fn list_tags_for_tenant(&self, tenant_id: &str) -> Result<Vec<TagRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, created_at, updated_at
                 FROM tags
                 WHERE tenant_id = ?1
                 ORDER BY id ASC",
            )
            .map_err(|e| EngineError::Storage(format!("list_tags prepare: {e}")))?;
        let rows = stmt
            .query_map(params![tid], |row| {
                Ok(TagRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    created_at: row.get(2)?,
                    updated_at: row.get(3)?,
                })
            })
            .map_err(|e| EngineError::Storage(format!("list_tags query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EngineError::Storage(format!("tag row: {e}")))?);
        }
        Ok(out)
    }

    /// Fetches a single tag by ID within `tenant_id`.
    pub fn get_tag_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<TagRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        self.conn
            .query_row(
                "SELECT id, name, created_at, updated_at
                 FROM tags WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
                |row| {
                    Ok(TagRecord {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        created_at: row.get(2)?,
                        updated_at: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_tag failed: {e}")))
    }

    /// Updates a tag's name within `tenant_id`.
    pub fn update_tag_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
        name: &str,
    ) -> Result<Option<TagRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(EngineError::InvalidInput("tag name cannot be empty".into()));
        }
        let Some(existing) = self.get_tag_for_tenant(tid, id)? else {
            return Ok(None);
        };
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.conn
            .execute(
                "UPDATE tags SET name = ?1, updated_at = ?2 WHERE tenant_id = ?3 AND id = ?4",
                params![trimmed, now, tid, id],
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("UNIQUE") {
                    EngineError::InvalidInput(format!("tag '{trimmed}' already exists"))
                } else {
                    EngineError::Storage(format!("update_tag failed: {e}"))
                }
            })?;
        Ok(Some(TagRecord {
            id: existing.id,
            name: trimmed.to_string(),
            created_at: existing.created_at,
            updated_at: now,
        }))
    }

    /// Deletes a tag and removes all its workflow associations strictly within `tenant_id`.
    pub fn delete_tag_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<TagRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let Some(existing) = self.get_tag_for_tenant(tid, id)? else {
            return Ok(None);
        };
        self.conn
            .execute(
                "DELETE FROM workflow_tags WHERE tenant_id = ?1 AND tag_id = ?2",
                params![tid, id],
            )
            .map_err(|e| EngineError::Storage(format!("delete_tag links failed: {e}")))?;
        self.conn
            .execute(
                "DELETE FROM tags WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
            )
            .map_err(|e| EngineError::Storage(format!("delete_tag failed: {e}")))?;
        Ok(Some(existing))
    }

    /// Lists all tags assigned to `workflow_id` within `tenant_id`.
    pub fn get_workflow_tags_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
    ) -> Result<Vec<TagRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT t.id, t.name, t.created_at, t.updated_at
                 FROM tags t
                 INNER JOIN workflow_tags wt
                   ON wt.tenant_id = t.tenant_id AND wt.tag_id = t.id
                 WHERE wt.tenant_id = ?1 AND wt.workflow_id = ?2
                 ORDER BY t.id ASC",
            )
            .map_err(|e| EngineError::Storage(format!("get_workflow_tags prepare: {e}")))?;
        let rows = stmt
            .query_map(params![tid, workflow_id], |row| {
                Ok(TagRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    created_at: row.get(2)?,
                    updated_at: row.get(3)?,
                })
            })
            .map_err(|e| EngineError::Storage(format!("get_workflow_tags query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EngineError::Storage(format!("wf tag row: {e}")))?);
        }
        Ok(out)
    }

    /// Replaces the tag set assigned to `workflow_id` within `tenant_id`.
    /// Every referenced `tag_id` must exist in the same tenant.
    pub fn set_workflow_tags_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        tag_ids: &[String],
    ) -> Result<Vec<TagRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut unique_ids = BTreeSet::new();
        for raw_id in tag_ids {
            let clean = raw_id.trim();
            if clean.is_empty() {
                continue;
            }
            if self.get_tag_for_tenant(tid, clean)?.is_none() {
                return Err(EngineError::Storage(format!(
                    "tag '{clean}' not found in tenant '{tid}'"
                )));
            }
            unique_ids.insert(clean.to_string());
        }
        self.conn
            .execute(
                "DELETE FROM workflow_tags WHERE tenant_id = ?1 AND workflow_id = ?2",
                params![tid, workflow_id],
            )
            .map_err(|e| EngineError::Storage(format!("set_workflow_tags clear failed: {e}")))?;
        for tag_id in &unique_ids {
            self.conn
                .execute(
                    "INSERT INTO workflow_tags (tenant_id, workflow_id, tag_id)
                     VALUES (?1, ?2, ?3)",
                    params![tid, workflow_id, tag_id],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("set_workflow_tags insert failed: {e}"))
                })?;
        }
        self.get_workflow_tags_for_tenant(tid, workflow_id)
    }
    pub fn rotate_credential_key(
        &self,
        old_cipher: &CredentialCipher,
        new_cipher: &CredentialCipher,
    ) -> Result<usize, EngineError> {
        self.conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| {
            EngineError::Storage(format!("rotate_credential_key BEGIN failed: {e}"))
        })?;

        let result = (|| -> Result<usize, EngineError> {
            let rows_to_rotate: Vec<(String, String, Vec<u8>, Vec<u8>)> = {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT tenant_id, id, nonce, ciphertext FROM credentials ORDER BY tenant_id ASC, id ASC",
                    )
                    .map_err(|e| {
                        EngineError::Storage(format!("rotate_credential_key prepare: {e}"))
                    })?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, Vec<u8>>(3)?,
                        ))
                    })
                    .map_err(|e| {
                        EngineError::Storage(format!("rotate_credential_key query: {e}"))
                    })?;
                let mut collected = Vec::new();
                for r in rows {
                    collected.push(r.map_err(|e| {
                        EngineError::Storage(format!("rotate_credential_key row: {e}"))
                    })?);
                }
                collected
            };

            let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let mut rotated = 0usize;
            for (tid, id, old_nonce, old_ct) in rows_to_rotate {
                let decrypted = old_cipher
                    .for_tenant(&tid)
                    .decrypt_json(&old_nonce, &old_ct)?;
                let (new_nonce, new_ct) = new_cipher.for_tenant(&tid).encrypt_json(&decrypted)?;
                self.conn
                    .execute(
                        "UPDATE credentials SET nonce = ?1, ciphertext = ?2, updated_at = ?3
                         WHERE tenant_id = ?4 AND id = ?5",
                        params![new_nonce, new_ct, now, tid, id],
                    )
                    .map_err(|e| {
                        EngineError::Storage(format!("rotate_credential_key update failed: {e}"))
                    })?;
                rotated += 1;
            }
            Ok(rotated)
        })();

        match result {
            Ok(count) => {
                self.conn.execute_batch("COMMIT;").map_err(|e| {
                    EngineError::Storage(format!("rotate_credential_key COMMIT failed: {e}"))
                })?;
                Ok(count)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Atomically re-encrypts every credential row across all tenants inside a single
    /// `BEGIN IMMEDIATE ... COMMIT` transaction, verifies every newly encrypted blob decrypts
    /// cleanly under `new_cipher` prior to commit, and executes a complete `ROLLBACK` on wrong key
    /// or any failure. Returns a secret-free [`KeyRotationReport`].
    pub fn rotate_credentials_atomic(
        &self,
        old_cipher: &CredentialCipher,
        new_cipher: &CredentialCipher,
    ) -> Result<KeyRotationReport, EngineError> {
        self.conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| {
            EngineError::Storage(format!("rotate_credentials_atomic BEGIN failed: {e}"))
        })?;

        let result = (|| -> Result<(usize, Vec<String>, String), EngineError> {
            let rows_to_rotate: Vec<(String, String, Vec<u8>, Vec<u8>)> = {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT tenant_id, id, nonce, ciphertext FROM credentials ORDER BY tenant_id ASC, id ASC",
                    )
                    .map_err(|e| {
                        EngineError::Storage(format!("rotate_credentials_atomic prepare: {e}"))
                    })?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, Vec<u8>>(3)?,
                        ))
                    })
                    .map_err(|e| {
                        EngineError::Storage(format!("rotate_credentials_atomic query: {e}"))
                    })?;
                let mut collected = Vec::new();
                for r in rows {
                    collected.push(r.map_err(|e| {
                        EngineError::Storage(format!("rotate_credentials_atomic row: {e}"))
                    })?);
                }
                collected
            };

            let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let mut rotated = 0usize;
            let mut tenants = BTreeSet::new();

            for (tid, id, old_nonce, old_ct) in rows_to_rotate {
                let old_tenant_cipher = old_cipher.for_tenant(&tid);
                let new_tenant_cipher = new_cipher.for_tenant(&tid);
                let decrypted = old_tenant_cipher.decrypt_json(&old_nonce, &old_ct)?;
                let (new_nonce, new_ct) = new_tenant_cipher.encrypt_json(&decrypted)?;
                // Verify newly encrypted blob decrypts back identically before committing
                let roundtrip = new_tenant_cipher.decrypt_json(&new_nonce, &new_ct)?;
                if roundtrip != decrypted {
                    return Err(EngineError::Crypto(format!(
                        "envelope rotation roundtrip mismatch for credential '{id}'"
                    )));
                }
                self.conn
                    .execute(
                        "UPDATE credentials SET nonce = ?1, ciphertext = ?2, updated_at = ?3
                         WHERE tenant_id = ?4 AND id = ?5",
                        params![new_nonce, new_ct, now, tid, id],
                    )
                    .map_err(|e| {
                        EngineError::Storage(format!(
                            "rotate_credentials_atomic update failed: {e}"
                        ))
                    })?;
                tenants.insert(tid);
                rotated += 1;
            }
            Ok((rotated, tenants.into_iter().collect(), now))
        })();

        match result {
            Ok((rotated_count, tenants_rotated, rotated_at)) => {
                self.conn.execute_batch("COMMIT;").map_err(|e| {
                    EngineError::Storage(format!("rotate_credentials_atomic COMMIT failed: {e}"))
                })?;
                Ok(KeyRotationReport {
                    rotated_count,
                    tenants_rotated,
                    old_key_fingerprint: old_cipher.fingerprint(),
                    new_key_fingerprint: new_cipher.fingerprint(),
                    rotated_at,
                    verified: true,
                })
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    // ========================================================================
    // Persisted SSE Execution Event Log (for Last-Event-ID resume across restarts)
    // ========================================================================

    /// Persists already-redacted SSE execution events for `execution_id` in `tenant_id`.
    pub fn record_execution_events_for_tenant(
        &self,
        tenant_id: &str,
        events: &[ExecutionStreamEvent],
    ) -> Result<(), EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        for ev in events {
            let data_json = serde_json::to_string(&ev.data).unwrap_or_else(|_| "{}".to_string());
            self.conn
                .execute(
                    "INSERT INTO execution_events (
                        tenant_id, execution_id, seq, event_type,
                        workflow_id, workflow_name, timestamp, data_json
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(tenant_id, execution_id, seq) DO UPDATE SET
                        event_type = excluded.event_type,
                        timestamp = excluded.timestamp,
                        data_json = excluded.data_json",
                    params![
                        tid,
                        ev.execution_id,
                        ev.seq as i64,
                        ev.event_type,
                        ev.workflow_id,
                        ev.workflow_name,
                        ev.timestamp,
                        data_json
                    ],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("record_execution_events failed: {e}"))
                })?;
        }
        Ok(())
    }

    /// Loads persisted SSE events for `execution_id` with `seq > after_seq`, ordered by `seq ASC`.
    pub fn list_execution_events_for_tenant(
        &self,
        tenant_id: &str,
        execution_id: &str,
        after_seq: u64,
    ) -> Result<Vec<ExecutionStreamEvent>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, event_type, execution_id, workflow_id, workflow_name, tenant_id, timestamp, data_json
                 FROM execution_events
                 WHERE tenant_id = ?1 AND execution_id = ?2 AND seq > ?3
                 ORDER BY seq ASC",
            )
            .map_err(|e| EngineError::Storage(format!("list_execution_events prepare: {e}")))?;
        let rows = stmt
            .query_map(params![tid, execution_id, after_seq as i64], |row| {
                let data_str: String = row.get(7)?;
                Ok(ExecutionStreamEvent {
                    seq: row.get::<_, i64>(0)?.max(0) as u64,
                    event_type: row.get(1)?,
                    execution_id: row.get(2)?,
                    workflow_id: row.get(3)?,
                    workflow_name: row.get(4)?,
                    tenant_id: row.get(5)?,
                    timestamp: row.get(6)?,
                    data: serde_json::from_str(&data_str).unwrap_or(Value::Null),
                })
            })
            .map_err(|e| EngineError::Storage(format!("list_execution_events query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EngineError::Storage(format!("execution_event row: {e}")))?);
        }
        Ok(out)
    }

    // ========================================================================
    // Captured Webhook Envelope Inspector & Deterministic Replay
    // ========================================================================

    /// Persists a strictly secret-redacted incoming webhook envelope in the default tenant.
    #[allow(clippy::too_many_arguments)]
    pub fn record_captured_webhook(
        &self,
        workflow_id: &str,
        workflow_name: &str,
        node_name: &str,
        method: &str,
        path: &str,
        route_path: &str,
        headers: &BTreeMap<String, String>,
        query: &BTreeMap<String, String>,
        raw_body: &str,
        body: &Value,
        content_type: &str,
        auth_mode: &str,
        auth_verified: bool,
        execution_id: Option<&str>,
        status_code: u16,
        credentials: &BTreeMap<String, CredentialRecord>,
        secrets: Option<&SecretsManager>,
    ) -> Result<String, EngineError> {
        self.record_captured_webhook_for_tenant(
            DEFAULT_TENANT_ID,
            workflow_id,
            workflow_name,
            node_name,
            method,
            path,
            route_path,
            headers,
            query,
            raw_body,
            body,
            content_type,
            auth_mode,
            auth_verified,
            execution_id,
            status_code,
            credentials,
            secrets,
        )
    }

    /// Persists a strictly secret-redacted incoming webhook envelope scoped to `tenant_id`.
    /// All auth/signature/cookie/API-key headers, credential values, and resolved external secrets
    /// are replaced with `[REDACTED]` prior to persistence.
    #[allow(clippy::too_many_arguments)]
    pub fn record_captured_webhook_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        workflow_name: &str,
        node_name: &str,
        method: &str,
        path: &str,
        route_path: &str,
        headers: &BTreeMap<String, String>,
        query: &BTreeMap<String, String>,
        raw_body: &str,
        body: &Value,
        content_type: &str,
        auth_mode: &str,
        auth_verified: bool,
        execution_id: Option<&str>,
        status_code: u16,
        credentials: &BTreeMap<String, CredentialRecord>,
        secrets: Option<&SecretsManager>,
    ) -> Result<String, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let id = generate_webhook_capture_id();
        let captured_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let ext_list: Vec<String> = secrets
            .map(SecretsManager::collect_redaction_values)
            .unwrap_or_default();

        // Redact headers (always scrub sensitive auth/signature headers + inline secrets)
        let mut safe_headers = BTreeMap::new();
        for (k, v) in headers {
            if is_sensitive_dlq_key(k) {
                safe_headers.insert(k.clone(), "[REDACTED]".to_string());
            } else {
                let mut sv = redact_dlq_string(v, credentials);
                if !ext_list.is_empty() {
                    sv = redact_string_with_list(&sv, &ext_list);
                }
                safe_headers.insert(k.clone(), sv);
            }
        }

        // Redact query parameters
        let mut safe_query = BTreeMap::new();
        for (k, v) in query {
            if is_sensitive_dlq_key(k) {
                safe_query.insert(k.clone(), "[REDACTED]".to_string());
            } else {
                let mut sv = redact_dlq_string(v, credentials);
                if !ext_list.is_empty() {
                    sv = redact_string_with_list(&sv, &ext_list);
                }
                safe_query.insert(k.clone(), sv);
            }
        }

        // Redact parsed body & raw body
        let mut safe_body = redact_dlq_payload(body, credentials);
        if !ext_list.is_empty() {
            safe_body = redact_value_with_list(&safe_body, &ext_list);
        }

        let safe_raw_body = if let Ok(parsed_raw) = serde_json::from_str::<Value>(raw_body) {
            let mut clean_raw_val = redact_dlq_payload(&parsed_raw, credentials);
            if !ext_list.is_empty() {
                clean_raw_val = redact_value_with_list(&clean_raw_val, &ext_list);
            }
            serde_json::to_string(&clean_raw_val).unwrap_or_default()
        } else {
            let mut s = redact_dlq_string(raw_body, credentials);
            if !ext_list.is_empty() {
                s = redact_string_with_list(&s, &ext_list);
            }
            s
        };

        let headers_json = serde_json::to_string(&safe_headers).unwrap_or_else(|_| "{}".into());
        let query_json = serde_json::to_string(&safe_query).unwrap_or_else(|_| "{}".into());
        let body_json = serde_json::to_string(&safe_body).unwrap_or_else(|_| "{}".into());

        self.conn
            .execute(
                "INSERT INTO captured_webhooks (
                    id, tenant_id, workflow_id, workflow_name, node_name,
                    method, path, route_path, headers_json, query_json,
                    raw_body, body_json, content_type, auth_mode, auth_verified,
                    execution_id, status_code, replay_count, last_replay_execution_id,
                    captured_at, last_replayed_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, 0, NULL,
                    ?18, NULL
                 )",
                params![
                    id,
                    tid,
                    workflow_id,
                    workflow_name,
                    node_name,
                    method.to_ascii_uppercase(),
                    path,
                    route_path,
                    headers_json,
                    query_json,
                    safe_raw_body,
                    body_json,
                    content_type,
                    auth_mode,
                    if auth_verified { 1i64 } else { 0i64 },
                    execution_id,
                    i64::from(status_code),
                    captured_at
                ],
            )
            .map_err(|e| EngineError::Storage(format!("record_captured_webhook failed: {e}")))?;

        Ok(id)
    }

    /// Lists captured webhook envelopes in the default tenant, newest first.
    pub fn list_captured_webhooks(
        &self,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CapturedWebhookRecord>, EngineError> {
        self.list_captured_webhooks_for_tenant(DEFAULT_TENANT_ID, workflow_id, limit)
    }

    /// Lists captured webhook envelopes scoped to `tenant_id`, newest first.
    pub fn list_captured_webhooks_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CapturedWebhookRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let lim = limit.clamp(1, 1000) as i64;
        let mut out = Vec::new();
        if let Some(wf_id) = workflow_id {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT id, tenant_id, workflow_id, workflow_name, node_name,
                            method, path, route_path, headers_json, query_json,
                            raw_body, body_json, content_type, auth_mode, auth_verified,
                            execution_id, status_code, replay_count, last_replay_execution_id,
                            captured_at, last_replayed_at
                     FROM captured_webhooks
                     WHERE tenant_id = ?1 AND workflow_id = ?2
                     ORDER BY captured_at DESC, id DESC LIMIT ?3",
                )
                .map_err(|e| {
                    EngineError::Storage(format!("list_captured_webhooks prepare: {e}"))
                })?;
            let rows = stmt
                .query_map(params![tid, wf_id, lim], decode_captured_webhook_row)
                .map_err(|e| EngineError::Storage(format!("list_captured_webhooks query: {e}")))?;
            for r in rows {
                out.push(
                    r.map_err(|e| EngineError::Storage(format!("captured_webhook row: {e}")))?,
                );
            }
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT id, tenant_id, workflow_id, workflow_name, node_name,
                            method, path, route_path, headers_json, query_json,
                            raw_body, body_json, content_type, auth_mode, auth_verified,
                            execution_id, status_code, replay_count, last_replay_execution_id,
                            captured_at, last_replayed_at
                     FROM captured_webhooks
                     WHERE tenant_id = ?1
                     ORDER BY captured_at DESC, id DESC LIMIT ?2",
                )
                .map_err(|e| {
                    EngineError::Storage(format!("list_captured_webhooks prepare: {e}"))
                })?;
            let rows = stmt
                .query_map(params![tid, lim], decode_captured_webhook_row)
                .map_err(|e| EngineError::Storage(format!("list_captured_webhooks query: {e}")))?;
            for r in rows {
                out.push(
                    r.map_err(|e| EngineError::Storage(format!("captured_webhook row: {e}")))?,
                );
            }
        }
        Ok(out)
    }

    /// Fetches a single captured webhook envelope in the default tenant.
    pub fn get_captured_webhook(
        &self,
        capture_id: &str,
    ) -> Result<Option<CapturedWebhookRecord>, EngineError> {
        self.get_captured_webhook_for_tenant(DEFAULT_TENANT_ID, capture_id)
    }

    /// Fetches a single captured webhook envelope scoped to `tenant_id`.
    pub fn get_captured_webhook_for_tenant(
        &self,
        tenant_id: &str,
        capture_id: &str,
    ) -> Result<Option<CapturedWebhookRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        self.conn
            .query_row(
                "SELECT id, tenant_id, workflow_id, workflow_name, node_name,
                        method, path, route_path, headers_json, query_json,
                        raw_body, body_json, content_type, auth_mode, auth_verified,
                        execution_id, status_code, replay_count, last_replay_execution_id,
                        captured_at, last_replayed_at
                 FROM captured_webhooks
                 WHERE tenant_id = ?1 AND id = ?2",
                params![tid, capture_id],
                decode_captured_webhook_row,
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_captured_webhook failed: {e}")))
    }

    /// Replays a captured historical webhook envelope in the default tenant against the latest
    /// persisted (or explicitly overridden) workflow in either `--dry-run` or `--apply` mode.
    pub fn replay_captured_webhook(
        &self,
        capture_id: &str,
        workflow_override: Option<&Workflow>,
        options: &ExecutionOptions,
        dry_run: bool,
    ) -> Result<WebhookReplayOutcome, EngineError> {
        self.replay_captured_webhook_for_tenant(
            DEFAULT_TENANT_ID,
            capture_id,
            workflow_override,
            options,
            dry_run,
        )
    }

    /// Replays a captured historical webhook envelope scoped to `tenant_id`.
    /// - When `dry_run == true`: executes deterministically in memory without persisting an
    ///   execution record or incrementing `replay_count`, returning the full redacted preview.
    /// - When `dry_run == false` (`--apply`): executes against the latest workflow, persists
    ///   the new execution (`trigger_type = "webhook_replay"`), and updates `replay_count` and
    ///   `last_replay_execution_id` in SQLite.
    pub fn replay_captured_webhook_for_tenant(
        &self,
        tenant_id: &str,
        capture_id: &str,
        workflow_override: Option<&Workflow>,
        options: &ExecutionOptions,
        dry_run: bool,
    ) -> Result<WebhookReplayOutcome, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let cap = self
            .get_captured_webhook_for_tenant(tid, capture_id)?
            .ok_or_else(|| {
                EngineError::InvalidInput(format!("captured webhook '{capture_id}' not found"))
            })?;

        let wf = match workflow_override {
            Some(w) => w.clone(),
            None => {
                let stored = self
                    .get_workflow_for_tenant(tid, &cap.workflow_id)?
                    .ok_or_else(|| {
                        EngineError::InvalidWorkflow(format!(
                            "workflow '{}' referenced by captured webhook '{}' not found in storage",
                            cap.workflow_id, cap.id
                        ))
                    })?;
                parse_workflow(&stored.json)?
            }
        };

        // Reconstruct deterministic n8n webhook item from captured envelope
        let mut headers_map = serde_json::Map::new();
        for (k, v) in &cap.headers {
            headers_map.insert(k.clone(), Value::String(v.clone()));
        }
        let mut query_map = serde_json::Map::new();
        for (k, v) in &cap.query {
            query_map.insert(k.clone(), Value::String(v.clone()));
        }
        let mut wh_item = serde_json::Map::new();
        wh_item.insert("headers".to_string(), Value::Object(headers_map));
        wh_item.insert("params".to_string(), Value::Object(serde_json::Map::new()));
        wh_item.insert("query".to_string(), Value::Object(query_map));
        wh_item.insert("body".to_string(), cap.body.clone());
        wh_item.insert("rawBody".to_string(), Value::String(cap.raw_body.clone()));
        wh_item.insert("webhookUrl".to_string(), Value::String(cap.path.clone()));
        wh_item.insert(
            "executionMode".to_string(),
            Value::String(if dry_run {
                "webhook_replay_dry_run".to_string()
            } else {
                "webhook_replay".to_string()
            }),
        );
        wh_item.insert(
            "replayedFromCaptureId".to_string(),
            Value::String(cap.id.clone()),
        );
        let input_items = vec![Value::Object(wh_item)];

        let mut replay_opts = options.clone();
        replay_opts.execution_mode = if dry_run {
            "webhook_replay_dry_run".to_string()
        } else {
            "webhook_replay".to_string()
        };
        let planned_exec_id = if dry_run {
            format!("dryrun-{}", generate_execution_id())
        } else {
            generate_execution_id()
        };
        replay_opts.execution_id = Some(planned_exec_id.clone());

        let started_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let t0 = Instant::now();
        let exec_res = execute_workflow_capturing_failure(&wf, input_items, &replay_opts);
        let duration_us = t0.elapsed().as_micros() as u64;
        let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        let ext_list: Vec<String> = replay_opts
            .secrets
            .as_deref()
            .map(SecretsManager::collect_redaction_values)
            .unwrap_or_default();

        match exec_res {
            Ok(res) => {
                let mut safe_outputs = redact_dlq_payload(
                    &serde_json::to_value(&res.node_outputs).unwrap_or(Value::Null),
                    &replay_opts.credentials,
                );
                let mut safe_trace = redact_dlq_payload(
                    &serde_json::to_value(&res.trace).unwrap_or(Value::Null),
                    &replay_opts.credentials,
                );
                if !ext_list.is_empty() {
                    safe_outputs = redact_value_with_list(&safe_outputs, &ext_list);
                    safe_trace = redact_value_with_list(&safe_trace, &ext_list);
                }

                let (persisted_exec_id, new_replay_count) = if dry_run {
                    (None, cap.replay_count)
                } else {
                    let eid = self.record_execution_with_id_for_tenant(
                        &planned_exec_id,
                        tid,
                        &cap.workflow_id,
                        &wf.name,
                        "webhook_replay",
                        &started_at,
                        &finished_at,
                        duration_us,
                        Ok(&res),
                        &replay_opts.credentials,
                        replay_opts.secrets.as_deref(),
                    )?;
                    let next_cnt = cap.replay_count.saturating_add(1);
                    self.conn
                        .execute(
                            "UPDATE captured_webhooks
                             SET replay_count = ?1, last_replay_execution_id = ?2, last_replayed_at = ?3
                             WHERE tenant_id = ?4 AND id = ?5",
                            params![next_cnt as i64, eid, finished_at, tid, cap.id],
                        )
                        .map_err(|e| {
                            EngineError::Storage(format!(
                                "replay_captured_webhook update failed: {e}"
                            ))
                        })?;
                    (Some(eid), next_cnt)
                };

                Ok(WebhookReplayOutcome {
                    capture_id: cap.id,
                    workflow_id: cap.workflow_id,
                    workflow_name: wf.name,
                    dry_run,
                    status: if dry_run {
                        "dry_run_ok".to_string()
                    } else {
                        "replayed".to_string()
                    },
                    execution_id: persisted_exec_id,
                    replay_count: new_replay_count,
                    failed_node: None,
                    error_message: None,
                    webhook_response: res.webhook_response,
                    node_outputs: safe_outputs,
                    trace: safe_trace,
                })
            }
            Err(snap) => {
                let mut safe_err =
                    redact_dlq_string(&snap.error.to_string(), &replay_opts.credentials);
                let mut safe_outputs = redact_dlq_payload(
                    &serde_json::to_value(&snap.partial_outputs).unwrap_or(Value::Null),
                    &replay_opts.credentials,
                );
                let mut safe_trace = redact_dlq_payload(
                    &serde_json::to_value(&snap.trace).unwrap_or(Value::Null),
                    &replay_opts.credentials,
                );
                if !ext_list.is_empty() {
                    safe_err = redact_string_with_list(&safe_err, &ext_list);
                    safe_outputs = redact_value_with_list(&safe_outputs, &ext_list);
                    safe_trace = redact_value_with_list(&safe_trace, &ext_list);
                }

                let (persisted_exec_id, new_replay_count) = if dry_run {
                    (None, cap.replay_count)
                } else {
                    let eid = self.record_execution_with_id_for_tenant(
                        &planned_exec_id,
                        tid,
                        &cap.workflow_id,
                        &wf.name,
                        "webhook_replay",
                        &started_at,
                        &finished_at,
                        duration_us,
                        Err(&safe_err),
                        &replay_opts.credentials,
                        replay_opts.secrets.as_deref(),
                    )?;
                    let next_cnt = cap.replay_count.saturating_add(1);
                    self.conn
                        .execute(
                            "UPDATE captured_webhooks
                             SET replay_count = ?1, last_replay_execution_id = ?2, last_replayed_at = ?3
                             WHERE tenant_id = ?4 AND id = ?5",
                            params![next_cnt as i64, eid, finished_at, tid, cap.id],
                        )
                        .map_err(|e| {
                            EngineError::Storage(format!(
                                "replay_captured_webhook update failed: {e}"
                            ))
                        })?;
                    (Some(eid), next_cnt)
                };

                Ok(WebhookReplayOutcome {
                    capture_id: cap.id,
                    workflow_id: cap.workflow_id,
                    workflow_name: wf.name,
                    dry_run,
                    status: if dry_run {
                        "dry_run_error".to_string()
                    } else {
                        "error".to_string()
                    },
                    execution_id: persisted_exec_id,
                    replay_count: new_replay_count,
                    failed_node: snap.failed_node,
                    error_message: Some(safe_err),
                    webhook_response: None,
                    node_outputs: safe_outputs,
                    trace: safe_trace,
                })
            }
        }
    }

    /// Returns raw `(nonce, ciphertext)` for verification tests in a given tenant.
    #[allow(clippy::type_complexity)]
    pub fn raw_credential_ciphertext_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        self.conn
            .query_row(
                "SELECT nonce, ciphertext FROM credentials WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("raw_credential_ciphertext failed: {e}")))
    }

    /// Returns raw ciphertext bytes for verification tests (proves plaintext is not stored).
    pub fn raw_credential_ciphertext(&self, id: &str) -> Result<Option<Vec<u8>>, EngineError> {
        self.conn
            .query_row(
                "SELECT ciphertext FROM credentials WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("raw_credential_ciphertext failed: {e}")))
    }

    // ========================================================================
    // Persistent Dead-Letter Queue (DLQ) with Strict Secret Redaction & Replay
    // ========================================================================

    /// Persists a failed execution into the SQLite Dead-Letter Queue in the default tenant.
    #[allow(clippy::too_many_arguments)]
    pub fn record_dead_letter(
        &self,
        execution_id: &str,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        failed_node: Option<&str>,
        error_message: &str,
        input_items: &[Value],
        partial_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
        credentials: &BTreeMap<String, CredentialRecord>,
    ) -> Result<String, EngineError> {
        self.record_dead_letter_for_tenant(
            DEFAULT_TENANT_ID,
            execution_id,
            workflow_id,
            workflow_name,
            trigger_type,
            failed_node,
            error_message,
            input_items,
            partial_outputs,
            credentials,
        )
    }

    /// Persists a failed execution into the SQLite Dead-Letter Queue scoped strictly to `tenant_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_dead_letter_for_tenant(
        &self,
        tenant_id: &str,
        execution_id: &str,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        failed_node: Option<&str>,
        error_message: &str,
        input_items: &[Value],
        partial_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
        credentials: &BTreeMap<String, CredentialRecord>,
    ) -> Result<String, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let dlq_id = generate_dlq_id();
        let created_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let safe_err = redact_dlq_string(error_message, credentials);
        let safe_payload = redact_dlq_payload(&Value::Array(input_items.to_vec()), credentials);
        let safe_partial = redact_dlq_payload(
            &serde_json::to_value(partial_outputs)
                .unwrap_or_else(|_| Value::Object(Default::default())),
            credentials,
        );
        let payload_json = serde_json::to_string(&safe_payload).unwrap_or_else(|_| "[]".into());
        let partial_json = serde_json::to_string(&safe_partial).unwrap_or_else(|_| "{}".into());

        self.conn
            .execute(
                "INSERT INTO dead_letter_queue (
                    id, tenant_id, execution_id, workflow_id, workflow_name, trigger_type,
                    failed_node, error_message, payload_json, partial_outputs_json,
                    status, replay_count, last_replay_execution_id, created_at, replayed_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'pending', 0, NULL, ?11, NULL)",
                params![
                    dlq_id,
                    tid,
                    execution_id,
                    workflow_id,
                    workflow_name,
                    trigger_type,
                    failed_node,
                    safe_err,
                    payload_json,
                    partial_json,
                    created_at
                ],
            )
            .map_err(|e| EngineError::Storage(format!("record_dead_letter failed: {e}")))?;

        Ok(dlq_id)
    }

    /// Lists Dead-Letter Queue records in the default tenant ordered newest-first.
    pub fn list_dead_letters(
        &self,
        status: Option<&str>,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeadLetterRecord>, EngineError> {
        self.list_dead_letters_for_tenant(DEFAULT_TENANT_ID, status, workflow_id, limit)
    }

    /// Lists Dead-Letter Queue records scoped strictly to `tenant_id`, ordered newest-first.
    pub fn list_dead_letters_for_tenant(
        &self,
        tenant_id: &str,
        status: Option<&str>,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeadLetterRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let lim = limit.clamp(1, 1000) as i64;
        let mut out = Vec::new();
        match (status, workflow_id) {
            (Some(st), Some(wf_id)) => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT id, execution_id, workflow_id, workflow_name, trigger_type,
                                failed_node, error_message, payload_json, partial_outputs_json,
                                status, replay_count, last_replay_execution_id, created_at, replayed_at
                         FROM dead_letter_queue
                         WHERE tenant_id = ?1 AND status = ?2 AND workflow_id = ?3
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?4",
                    )
                    .map_err(|e| EngineError::Storage(format!("list_dead_letters prepare: {e}")))?;
                let rows = stmt
                    .query_map(params![tid, st, wf_id, lim], decode_dlq_row)
                    .map_err(|e| EngineError::Storage(format!("list_dead_letters query: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| EngineError::Storage(format!("dlq row: {e}")))?);
                }
            }
            (Some(st), None) => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT id, execution_id, workflow_id, workflow_name, trigger_type,
                                failed_node, error_message, payload_json, partial_outputs_json,
                                status, replay_count, last_replay_execution_id, created_at, replayed_at
                         FROM dead_letter_queue
                         WHERE tenant_id = ?1 AND status = ?2
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?3",
                    )
                    .map_err(|e| EngineError::Storage(format!("list_dead_letters prepare: {e}")))?;
                let rows = stmt
                    .query_map(params![tid, st, lim], decode_dlq_row)
                    .map_err(|e| EngineError::Storage(format!("list_dead_letters query: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| EngineError::Storage(format!("dlq row: {e}")))?);
                }
            }
            (None, Some(wf_id)) => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT id, execution_id, workflow_id, workflow_name, trigger_type,
                                failed_node, error_message, payload_json, partial_outputs_json,
                                status, replay_count, last_replay_execution_id, created_at, replayed_at
                         FROM dead_letter_queue
                         WHERE tenant_id = ?1 AND workflow_id = ?2
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?3",
                    )
                    .map_err(|e| EngineError::Storage(format!("list_dead_letters prepare: {e}")))?;
                let rows = stmt
                    .query_map(params![tid, wf_id, lim], decode_dlq_row)
                    .map_err(|e| EngineError::Storage(format!("list_dead_letters query: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| EngineError::Storage(format!("dlq row: {e}")))?);
                }
            }
            (None, None) => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT id, execution_id, workflow_id, workflow_name, trigger_type,
                                failed_node, error_message, payload_json, partial_outputs_json,
                                status, replay_count, last_replay_execution_id, created_at, replayed_at
                         FROM dead_letter_queue
                         WHERE tenant_id = ?1
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?2",
                    )
                    .map_err(|e| EngineError::Storage(format!("list_dead_letters prepare: {e}")))?;
                let rows = stmt
                    .query_map(params![tid, lim], decode_dlq_row)
                    .map_err(|e| EngineError::Storage(format!("list_dead_letters query: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| EngineError::Storage(format!("dlq row: {e}")))?);
                }
            }
        }
        Ok(out)
    }

    /// Fetches a single Dead-Letter Queue entry by ID in the default tenant.
    pub fn get_dead_letter(&self, id: &str) -> Result<Option<DeadLetterRecord>, EngineError> {
        self.get_dead_letter_for_tenant(DEFAULT_TENANT_ID, id)
    }

    /// Fetches a single Dead-Letter Queue entry by ID scoped strictly to `tenant_id`.
    pub fn get_dead_letter_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<DeadLetterRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        self.conn
            .query_row(
                "SELECT id, execution_id, workflow_id, workflow_name, trigger_type,
                        failed_node, error_message, payload_json, partial_outputs_json,
                        status, replay_count, last_replay_execution_id, created_at, replayed_at
                 FROM dead_letter_queue WHERE tenant_id = ?1 AND id = ?2",
                params![tid, id],
                decode_dlq_row,
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_dead_letter failed: {e}")))
    }

    /// Updates a DLQ entry after a replay attempt.
    pub fn mark_dead_letter_replayed(
        &self,
        dlq_id: &str,
        replay_execution_id: &str,
        succeeded: bool,
    ) -> Result<u64, EngineError> {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let status = if succeeded {
            "replayed"
        } else {
            "replay_failed"
        };
        self.conn
            .execute(
                "UPDATE dead_letter_queue
                 SET status = ?1,
                     replay_count = replay_count + 1,
                     last_replay_execution_id = ?2,
                     replayed_at = ?3
                 WHERE id = ?4",
                params![status, replay_execution_id, now, dlq_id],
            )
            .map_err(|e| EngineError::Storage(format!("mark_dead_letter_replayed failed: {e}")))?;
        let count: i64 = self
            .conn
            .query_row(
                "SELECT replay_count FROM dead_letter_queue WHERE id = ?1",
                params![dlq_id],
                |row| row.get(0),
            )
            .unwrap_or(1);
        Ok(count.max(0) as u64)
    }

    /// Replays a persisted Dead-Letter Queue entry in the default tenant.
    pub fn replay_dead_letter(
        &self,
        dlq_id: &str,
        workflow_override: Option<&Workflow>,
        options: &ExecutionOptions,
        from_failed_node: bool,
    ) -> Result<DlqReplayOutcome, EngineError> {
        self.replay_dead_letter_for_tenant(
            DEFAULT_TENANT_ID,
            dlq_id,
            workflow_override,
            options,
            from_failed_node,
        )
    }

    /// Replays a persisted Dead-Letter Queue entry scoped strictly to `tenant_id`.
    pub fn replay_dead_letter_for_tenant(
        &self,
        tenant_id: &str,
        dlq_id: &str,
        workflow_override: Option<&Workflow>,
        options: &ExecutionOptions,
        from_failed_node: bool,
    ) -> Result<DlqReplayOutcome, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let rec = self
            .get_dead_letter_for_tenant(tid, dlq_id)?
            .ok_or_else(|| {
                EngineError::Storage(format!("dead-letter entry '{dlq_id}' not found"))
            })?;

        // Strict idempotency guard: never double-deliver an already replayed DLQ entry.
        if rec.status == "replayed" {
            return Ok(DlqReplayOutcome {
                dlq_id: dlq_id.to_string(),
                execution_id: rec
                    .last_replay_execution_id
                    .clone()
                    .unwrap_or_else(|| rec.execution_id.clone()),
                workflow_id: rec.workflow_id,
                status: "already_replayed".to_string(),
                replay_count: rec.replay_count,
                already_replayed: true,
                failed_node: None,
                error_message: None,
                result: None,
            });
        }

        // Atomic conditional claim so concurrent replay attempts cannot double-deliver.
        let claimed = self
            .conn
            .execute(
                "UPDATE dead_letter_queue
                 SET status = 'replaying'
                 WHERE tenant_id = ?1 AND id = ?2 AND status IN ('pending', 'replay_failed')",
                params![tid, dlq_id],
            )
            .map_err(|e| EngineError::Storage(format!("dlq idempotent claim failed: {e}")))?;
        if claimed == 0 {
            let latest = self
                .get_dead_letter_for_tenant(tid, dlq_id)?
                .ok_or_else(|| {
                    EngineError::Storage(format!("dead-letter entry '{dlq_id}' not found"))
                })?;
            return Ok(DlqReplayOutcome {
                dlq_id: dlq_id.to_string(),
                execution_id: latest
                    .last_replay_execution_id
                    .clone()
                    .unwrap_or_else(|| latest.execution_id.clone()),
                workflow_id: latest.workflow_id,
                status: if latest.status == "replayed" {
                    "already_replayed".to_string()
                } else {
                    latest.status
                },
                replay_count: latest.replay_count,
                already_replayed: true,
                failed_node: None,
                error_message: None,
                result: None,
            });
        }

        let wf = if let Some(over) = workflow_override {
            over.clone()
        } else {
            let stored = self
                .get_workflow_for_tenant(tid, &rec.workflow_id)?
                .ok_or_else(|| {
                    EngineError::Storage(format!(
                        "workflow '{}' for dead-letter entry '{dlq_id}' not found in SQLite",
                        rec.workflow_id
                    ))
                })?;
            parse_workflow(&stored.json)?
        };

        let input_items: Vec<Value> = match rec.payload {
            Value::Array(arr) => arr,
            Value::Null => Vec::new(),
            other => vec![other],
        };

        let mut replay_opts = options.clone();
        replay_opts.execution_mode = "dlq-replay".to_string();

        let exec_id = self.enqueue_execution_for_tenant(
            tid,
            &rec.workflow_id,
            &rec.workflow_name,
            "dlq-replay",
            &input_items,
            Some(&rec.execution_id),
        )?;
        let _ = self.transition_execution_running(&exec_id)?;
        replay_opts.execution_id = Some(exec_id.clone());

        let t0 = Instant::now();
        let exec_res = if from_failed_node {
            if let Some(ref fnode) = rec.failed_node {
                let prior: BTreeMap<String, Vec<Vec<Value>>> =
                    serde_json::from_value(rec.partial_outputs.clone()).unwrap_or_default();
                execute_workflow_from_node_capturing_failure(
                    &wf,
                    fnode,
                    prior,
                    input_items,
                    &replay_opts,
                )
            } else {
                execute_workflow_capturing_failure(&wf, input_items, &replay_opts)
            }
        } else {
            execute_workflow_capturing_failure(&wf, input_items, &replay_opts)
        };
        let duration_us = t0.elapsed().as_micros() as u64;

        match exec_res {
            Ok(res) => {
                self.complete_execution_success(
                    &exec_id,
                    duration_us,
                    &res,
                    &replay_opts.credentials,
                )?;
                let replay_count = self.mark_dead_letter_replayed(dlq_id, &exec_id, true)?;
                Ok(DlqReplayOutcome {
                    dlq_id: dlq_id.to_string(),
                    execution_id: exec_id,
                    workflow_id: rec.workflow_id,
                    status: "replayed".to_string(),
                    replay_count,
                    already_replayed: false,
                    failed_node: None,
                    error_message: None,
                    result: Some(res),
                })
            }
            Err(snap) => {
                let safe_err = redact_dlq_string(&snap.error.to_string(), &replay_opts.credentials);
                self.complete_execution_error(
                    &exec_id,
                    duration_us,
                    &snap.partial_outputs,
                    &snap.trace,
                    &snap.errors,
                    snap.failed_node.as_deref(),
                    &safe_err,
                    &replay_opts.credentials,
                )?;
                let replay_count = self.mark_dead_letter_replayed(dlq_id, &exec_id, false)?;
                Ok(DlqReplayOutcome {
                    dlq_id: dlq_id.to_string(),
                    execution_id: exec_id,
                    workflow_id: rec.workflow_id,
                    status: "replay_failed".to_string(),
                    replay_count,
                    already_replayed: false,
                    failed_node: snap.failed_node,
                    error_message: Some(safe_err),
                    result: None,
                })
            }
        }
    }

    /// Purges Dead-Letter Queue entries in the default tenant matching optional filters.
    pub fn purge_dead_letters(
        &self,
        status: Option<&str>,
        workflow_id: Option<&str>,
        id: Option<&str>,
    ) -> Result<usize, EngineError> {
        self.purge_dead_letters_for_tenant(DEFAULT_TENANT_ID, status, workflow_id, id)
    }

    /// Purges Dead-Letter Queue entries strictly scoped to `tenant_id` matching optional filters.
    pub fn purge_dead_letters_for_tenant(
        &self,
        tenant_id: &str,
        status: Option<&str>,
        workflow_id: Option<&str>,
        id: Option<&str>,
    ) -> Result<usize, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let deleted = match (id, status, workflow_id) {
            (Some(dlq_id), _, _) => self
                .conn
                .execute(
                    "DELETE FROM dead_letter_queue WHERE tenant_id = ?1 AND id = ?2",
                    params![tid, dlq_id],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("purge_dead_letters by id failed: {e}"))
                })?,
            (None, Some(st), Some(wf_id)) => self
                .conn
                .execute(
                    "DELETE FROM dead_letter_queue
                     WHERE tenant_id = ?1 AND status = ?2 AND workflow_id = ?3",
                    params![tid, st, wf_id],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("purge_dead_letters status+wf failed: {e}"))
                })?,
            (None, Some(st), None) => self
                .conn
                .execute(
                    "DELETE FROM dead_letter_queue WHERE tenant_id = ?1 AND status = ?2",
                    params![tid, st],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("purge_dead_letters by status failed: {e}"))
                })?,
            (None, None, Some(wf_id)) => self
                .conn
                .execute(
                    "DELETE FROM dead_letter_queue WHERE tenant_id = ?1 AND workflow_id = ?2",
                    params![tid, wf_id],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("purge_dead_letters by workflow failed: {e}"))
                })?,
            (None, None, None) => self
                .conn
                .execute(
                    "DELETE FROM dead_letter_queue WHERE tenant_id = ?1",
                    params![tid],
                )
                .map_err(|e| EngineError::Storage(format!("purge_dead_letters all failed: {e}")))?,
        };
        Ok(deleted)
    }

    // ========================================================================
    // TTL-Bounded Webhook Idempotency-Key Deduplication Store
    // ========================================================================

    /// Looks up a non-expired cached webhook response for `(tenant_id, route_key, idempotency_key)`.
    pub fn get_webhook_idempotency(
        &self,
        tenant_id: &str,
        route_key: &str,
        idempotency_key: &str,
        now_unix: i64,
    ) -> Result<Option<WebhookIdempotencyRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let _ = self.conn.execute(
            "DELETE FROM webhook_idempotency
             WHERE tenant_id = ?1 AND route_key = ?2 AND idempotency_key = ?3 AND expires_at_unix <= ?4",
            params![tid, route_key, idempotency_key, now_unix],
        );
        self.conn
            .query_row(
                "SELECT tenant_id, route_key, idempotency_key, request_hash, status_code,
                        content_type, headers_json, body_bytes, execution_id,
                        created_at_unix, expires_at_unix
                 FROM webhook_idempotency
                 WHERE tenant_id = ?1 AND route_key = ?2 AND idempotency_key = ?3 AND expires_at_unix > ?4",
                params![tid, route_key, idempotency_key, now_unix],
                |row| {
                    let hdrs_str: String = row.get(6)?;
                    let headers: BTreeMap<String, String> =
                        serde_json::from_str(&hdrs_str).unwrap_or_default();
                    Ok(WebhookIdempotencyRecord {
                        tenant_id: row.get(0)?,
                        route_key: row.get(1)?,
                        idempotency_key: row.get(2)?,
                        request_hash: row.get(3)?,
                        status_code: row.get::<_, i64>(4)?.clamp(100, 599) as u16,
                        content_type: row.get(5)?,
                        headers,
                        body_bytes: row.get(7)?,
                        execution_id: row.get(8)?,
                        created_at_unix: row.get(9)?,
                        expires_at_unix: row.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_webhook_idempotency failed: {e}")))
    }

    /// Persists a cached webhook response for `Idempotency-Key` deduplication.
    pub fn save_webhook_idempotency(
        &self,
        rec: &WebhookIdempotencyRecord,
    ) -> Result<(), EngineError> {
        let tid = normalize_tenant_id(&rec.tenant_id);
        let headers_json = serde_json::to_string(&rec.headers).unwrap_or_else(|_| "{}".into());
        self.conn
            .execute(
                "INSERT INTO webhook_idempotency (
                    tenant_id, route_key, idempotency_key, request_hash, status_code,
                    content_type, headers_json, body_bytes, execution_id,
                    created_at_unix, expires_at_unix
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(tenant_id, route_key, idempotency_key) DO UPDATE SET
                    request_hash = excluded.request_hash,
                    status_code = excluded.status_code,
                    content_type = excluded.content_type,
                    headers_json = excluded.headers_json,
                    body_bytes = excluded.body_bytes,
                    execution_id = excluded.execution_id,
                    created_at_unix = excluded.created_at_unix,
                    expires_at_unix = excluded.expires_at_unix",
                params![
                    tid,
                    rec.route_key,
                    rec.idempotency_key,
                    rec.request_hash,
                    i64::from(rec.status_code),
                    rec.content_type,
                    headers_json,
                    rec.body_bytes,
                    rec.execution_id,
                    rec.created_at_unix,
                    rec.expires_at_unix
                ],
            )
            .map_err(|e| EngineError::Storage(format!("save_webhook_idempotency failed: {e}")))?;
        Ok(())
    }

    /// Removes all expired webhook idempotency records as of `now_unix`.
    pub fn purge_expired_webhook_idempotency(&self, now_unix: i64) -> Result<usize, EngineError> {
        let deleted = self
            .conn
            .execute(
                "DELETE FROM webhook_idempotency WHERE expires_at_unix <= ?1",
                params![now_unix],
            )
            .map_err(|e| {
                EngineError::Storage(format!("purge_expired_webhook_idempotency failed: {e}"))
            })?;
        Ok(deleted)
    }

    // ========================================================================
    // SQLite FTS5 Full-Text Execution Search (Strictly Secret-Redacted)
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    fn upsert_execution_fts_row(
        &self,
        exec_id: &str,
        tenant_id: &str,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        status: &str,
        failed_node: Option<&str>,
        error_message: Option<&str>,
        trace_json: &str,
        outputs_json: &str,
        credentials: &BTreeMap<String, CredentialRecord>,
    ) -> Result<(), EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let safe_wf_name = redact_dlq_string(workflow_name, credentials);
        let safe_err = error_message
            .map(|e| redact_dlq_string(e, credentials))
            .unwrap_or_default();
        let safe_failed = failed_node.unwrap_or_default();
        let node_names = extract_fts_node_names(trace_json);
        let redacted_summary = build_fts_redacted_summary(outputs_json, credentials);

        let _ = self.conn.execute(
            "DELETE FROM executions_fts WHERE execution_id = ?1",
            params![exec_id],
        );
        self.conn
            .execute(
                "INSERT INTO executions_fts (
                    execution_id, tenant_id, workflow_id, workflow_name, trigger_type,
                    status, failed_node, error_message, node_names, redacted_summary
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    exec_id,
                    tid,
                    workflow_id,
                    safe_wf_name,
                    trigger_type,
                    status,
                    safe_failed,
                    safe_err,
                    node_names,
                    redacted_summary
                ],
            )
            .map_err(|e| EngineError::Storage(format!("executions_fts insert failed: {e}")))?;
        Ok(())
    }

    fn reindex_execution_fts_by_id(
        &self,
        exec_id: &str,
        credentials: &BTreeMap<String, CredentialRecord>,
    ) -> Result<(), EngineError> {
        struct FtsRow {
            tid: String,
            wf_id: String,
            wf_name: String,
            trig: String,
            status: String,
            failed_node: Option<String>,
            error_msg: Option<String>,
            trace_json: String,
            outputs_json: String,
        }
        let row_opt: Option<FtsRow> = self
            .conn
            .query_row(
                "SELECT tenant_id, workflow_id, workflow_name, trigger_type, status,
                        failed_node, error_message, trace_json, node_outputs_json
                 FROM executions WHERE id = ?1",
                params![exec_id],
                |r| {
                    Ok(FtsRow {
                        tid: r.get(0)?,
                        wf_id: r.get(1)?,
                        wf_name: r.get(2)?,
                        trig: r.get(3)?,
                        status: r.get(4)?,
                        failed_node: r.get(5)?,
                        error_msg: r.get(6)?,
                        trace_json: r.get(7)?,
                        outputs_json: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|e| {
                EngineError::Storage(format!("reindex_execution_fts lookup failed: {e}"))
            })?;

        if let Some(row) = row_opt {
            self.upsert_execution_fts_row(
                exec_id,
                &row.tid,
                &row.wf_id,
                &row.wf_name,
                &row.trig,
                &row.status,
                row.failed_node.as_deref(),
                row.error_msg.as_deref(),
                &row.trace_json,
                &row.outputs_json,
                credentials,
            )?;
        }
        Ok(())
    }

    /// Rebuilds the SQLite FTS5 execution search index from all persisted executions (scrubbing
    /// all secrets before indexing). Returns the number of indexed execution records.
    pub fn rebuild_executions_fts_index(
        &self,
        credentials: &BTreeMap<String, CredentialRecord>,
    ) -> Result<usize, EngineError> {
        self.conn
            .execute("DELETE FROM executions_fts", [])
            .map_err(|e| EngineError::Storage(format!("clear executions_fts failed: {e}")))?;

        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, tenant_id, workflow_id, workflow_name, trigger_type, status,
                        failed_node, error_message, trace_json, node_outputs_json
                 FROM executions",
            )
            .map_err(|e| EngineError::Storage(format!("rebuild fts prepare failed: {e}")))?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(|e| EngineError::Storage(format!("rebuild fts query failed: {e}")))?;

        let mut count = 0usize;
        for row in rows {
            let (id, tid, wf_id, wf_name, trig, status, failed, err_msg, trace_j, out_j) =
                row.map_err(|e| EngineError::Storage(format!("rebuild fts row failed: {e}")))?;
            self.upsert_execution_fts_row(
                &id,
                &tid,
                &wf_id,
                &wf_name,
                &trig,
                &status,
                failed.as_deref(),
                err_msg.as_deref(),
                &trace_j,
                &out_j,
                credentials,
            )?;
            count += 1;
        }
        Ok(count)
    }

    /// Searches persisted execution metadata in the default tenant using SQLite FTS5.
    pub fn search_executions(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ExecutionSearchHit>, EngineError> {
        self.search_executions_for_tenant(DEFAULT_TENANT_ID, query, None, None, limit)
    }

    /// Searches persisted execution metadata strictly scoped to `tenant_id` using SQLite FTS5
    /// BM25 ranking over redacted workflow names, node names, statuses, error messages, and output
    /// summaries.
    pub fn search_executions_for_tenant(
        &self,
        tenant_id: &str,
        query: &str,
        status_filter: Option<&str>,
        workflow_id_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ExecutionSearchHit>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let q = query.trim();
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let lim = limit.clamp(1, 500) as i64;
        let sql = "SELECT e.id, e.tenant_id, e.workflow_id, e.workflow_name, e.trigger_type,
                          e.status, e.failed_node, e.error_message, e.started_at, e.finished_at,
                          e.duration_us, bm25(executions_fts) AS rank,
                          snippet(executions_fts, -1, '[', ']', '...', 16) AS snip
                   FROM executions_fts
                   INNER JOIN executions e ON e.id = executions_fts.execution_id
                   WHERE executions_fts MATCH ?1
                     AND executions_fts.tenant_id = ?2
                     AND (?3 IS NULL OR e.status = ?3)
                     AND (?4 IS NULL OR e.workflow_id = ?4)
                   ORDER BY rank ASC, e.started_at DESC, e.id DESC
                   LIMIT ?5";

        let run_query = |fts_expr: &str| -> Result<Vec<ExecutionSearchHit>, rusqlite::Error> {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt.query_map(
                params![fts_expr, tid, status_filter, workflow_id_filter, lim],
                |r| {
                    Ok(ExecutionSearchHit {
                        execution_id: r.get(0)?,
                        tenant_id: r.get(1)?,
                        workflow_id: r.get(2)?,
                        workflow_name: r.get(3)?,
                        trigger_type: r.get(4)?,
                        status: r.get(5)?,
                        failed_node: r.get(6)?,
                        error_message: r.get(7)?,
                        started_at: r.get(8)?,
                        finished_at: r.get(9)?,
                        duration_us: r.get::<_, i64>(10)?.max(0) as u64,
                        rank: r.get::<_, f64>(11).unwrap_or(0.0),
                        snippet: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
                    })
                },
            )?;
            let mut hits = Vec::new();
            for row in rows {
                hits.push(row?);
            }
            Ok(hits)
        };

        match run_query(q) {
            Ok(hits) => Ok(hits),
            Err(_) => {
                // Safely escape raw query as quoted phrase if user supplied punctuation like hyphens/colons
                let escaped = format!("\"{}\"", q.replace('"', "\"\""));
                run_query(&escaped)
                    .map_err(|e| EngineError::Storage(format!("FTS5 execution search failed: {e}")))
            }
        }
    }

    // =========================================================================
    // Multi-Tenant Usage Metering & Quota Audit Persistence (`tenant_usage_*`)
    // =========================================================================

    /// Atomically increments auditable per-tenant/per-workflow execution & node-step counters
    /// for the given UTC `period_ym` (`YYYY-MM`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_tenant_usage_execution(
        &self,
        tenant_id: &str,
        period_ym: &str,
        workflow_id: &str,
        workflow_name: &str,
        status: &str,
        node_steps: u64,
        duration_us: u64,
    ) -> Result<(), EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let succ_inc: i64 = if status == "success" { 1 } else { 0 };
        let err_inc: i64 = if status == "error" { 1 } else { 0 };
        let wait_inc: i64 = if status == "waiting" { 1 } else { 0 };
        self.conn
            .execute(
                "INSERT INTO tenant_usage_monthly (
                     tenant_id, period_ym, workflow_id, workflow_name,
                     executions_total, executions_success, executions_error, executions_waiting,
                     node_steps_total, duration_us_total, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(tenant_id, period_ym, workflow_id) DO UPDATE SET
                     workflow_name = excluded.workflow_name,
                     executions_total = tenant_usage_monthly.executions_total + 1,
                     executions_success = tenant_usage_monthly.executions_success + excluded.executions_success,
                     executions_error = tenant_usage_monthly.executions_error + excluded.executions_error,
                     executions_waiting = tenant_usage_monthly.executions_waiting + excluded.executions_waiting,
                     node_steps_total = tenant_usage_monthly.node_steps_total + excluded.node_steps_total,
                     duration_us_total = tenant_usage_monthly.duration_us_total + excluded.duration_us_total,
                     updated_at = excluded.updated_at",
                params![
                    tid,
                    period_ym,
                    workflow_id,
                    workflow_name,
                    succ_inc,
                    err_inc,
                    wait_inc,
                    node_steps.min(i64::MAX as u64) as i64,
                    duration_us.min(i64::MAX as u64) as i64,
                    now,
                ],
            )
            .map_err(|e| EngineError::Storage(format!("record_tenant_usage_execution failed: {e}")))?;
        Ok(())
    }

    /// Atomically increments a tenant quota/rate-limit rejection counter for auditing.
    pub fn record_tenant_usage_rejection(
        &self,
        tenant_id: &str,
        period_ym: &str,
        kind: &str,
    ) -> Result<(), EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.conn
            .execute(
                "INSERT INTO tenant_usage_rejections (tenant_id, period_ym, kind, count, updated_at)
                 VALUES (?1, ?2, ?3, 1, ?4)
                 ON CONFLICT(tenant_id, period_ym, kind) DO UPDATE SET
                     count = tenant_usage_rejections.count + 1,
                     updated_at = excluded.updated_at",
                params![tid, period_ym, kind, now],
            )
            .map_err(|e| EngineError::Storage(format!("record_tenant_usage_rejection failed: {e}")))?;
        Ok(())
    }

    /// Returns total persisted executions for `(tenant_id, period_ym)`.
    pub fn get_tenant_monthly_execution_count(
        &self,
        tenant_id: &str,
        period_ym: &str,
    ) -> Result<u64, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let total: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(executions_total), 0)
                 FROM tenant_usage_monthly
                 WHERE tenant_id = ?1 AND period_ym = ?2",
                params![tid, period_ym],
                |r| r.get(0),
            )
            .map_err(|e| {
                EngineError::Storage(format!("get_tenant_monthly_execution_count failed: {e}"))
            })?;
        Ok(total.max(0) as u64)
    }

    /// Returns all persisted per-tenant execution totals for `period_ym` (for startup hydration).
    pub fn list_tenant_monthly_execution_counts(
        &self,
        period_ym: &str,
    ) -> Result<BTreeMap<String, u64>, EngineError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT tenant_id, COALESCE(SUM(executions_total), 0)
                 FROM tenant_usage_monthly
                 WHERE period_ym = ?1
                 GROUP BY tenant_id
                 ORDER BY tenant_id ASC",
            )
            .map_err(|e| {
                EngineError::Storage(format!("list_tenant_monthly_execution_counts prepare: {e}"))
            })?;
        let rows = stmt
            .query_map(params![period_ym], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
            })
            .map_err(|e| {
                EngineError::Storage(format!("list_tenant_monthly_execution_counts query: {e}"))
            })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (tid, cnt) = row.map_err(|e| {
                EngineError::Storage(format!("list_tenant_monthly_execution_counts row: {e}"))
            })?;
            out.insert(tid, cnt);
        }
        Ok(out)
    }

    /// Loads per-workflow usage and rejection counters for `(tenant_id, period_ym)`.
    pub fn get_tenant_usage(
        &self,
        tenant_id: &str,
        period_ym: &str,
    ) -> Result<StoredTenantUsage, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut wf_stmt = self
            .conn
            .prepare(
                "SELECT workflow_id, workflow_name, executions_total, executions_success,
                        executions_error, executions_waiting, node_steps_total, duration_us_total
                 FROM tenant_usage_monthly
                 WHERE tenant_id = ?1 AND period_ym = ?2
                 ORDER BY workflow_id ASC",
            )
            .map_err(|e| {
                EngineError::Storage(format!("get_tenant_usage workflows prepare: {e}"))
            })?;
        let wf_rows = wf_stmt
            .query_map(params![tid, period_ym], |r| {
                Ok(WorkflowUsageSummary {
                    workflow_id: r.get(0)?,
                    workflow_name: r.get(1)?,
                    executions_total: r.get::<_, i64>(2)?.max(0) as u64,
                    executions_success: r.get::<_, i64>(3)?.max(0) as u64,
                    executions_error: r.get::<_, i64>(4)?.max(0) as u64,
                    executions_waiting: r.get::<_, i64>(5)?.max(0) as u64,
                    node_steps_total: r.get::<_, i64>(6)?.max(0) as u64,
                    duration_us_total: r.get::<_, i64>(7)?.max(0) as u64,
                })
            })
            .map_err(|e| EngineError::Storage(format!("get_tenant_usage workflows query: {e}")))?;
        let mut workflows = Vec::new();
        for row in wf_rows {
            workflows.push(row.map_err(|e| {
                EngineError::Storage(format!("get_tenant_usage workflows row: {e}"))
            })?);
        }

        let mut rej_stmt = self
            .conn
            .prepare(
                "SELECT kind, count
                 FROM tenant_usage_rejections
                 WHERE tenant_id = ?1 AND period_ym = ?2
                 ORDER BY kind ASC",
            )
            .map_err(|e| {
                EngineError::Storage(format!("get_tenant_usage rejections prepare: {e}"))
            })?;
        let rej_rows = rej_stmt
            .query_map(params![tid, period_ym], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
            })
            .map_err(|e| EngineError::Storage(format!("get_tenant_usage rejections query: {e}")))?;
        let mut rejections = BTreeMap::new();
        for row in rej_rows {
            let (kind, count) = row.map_err(|e| {
                EngineError::Storage(format!("get_tenant_usage rejections row: {e}"))
            })?;
            rejections.insert(kind, count);
        }

        Ok(StoredTenantUsage {
            workflows,
            rejections,
        })
    }

    /// Saves a candidate canary workflow as a new immutable revision (`vN+1`) inside
    /// `workflow_revisions` WITHOUT modifying the active live row in `workflows` (so `stable`
    /// traffic remains pinned on `vN` until explicitly promoted).
    pub fn save_canary_candidate_revision_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        wf: &Workflow,
        author: &str,
        message: &str,
    ) -> Result<WorkflowRevisionRecord, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let wfid = workflow_id.trim();
        if wfid.is_empty() {
            return Err(EngineError::InvalidInput(
                "workflow_id must not be empty".into(),
            ));
        }
        let mut wf_copy = wf.clone();
        wf_copy.id = Some(wfid.to_string());
        let json = serde_json::to_string(&wf_copy).map_err(|e| {
            EngineError::Storage(format!("failed serializing canary workflow: {e}"))
        })?;
        let sha256 = canonical_workflow_sha256(&wf_copy)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let safe_author = if author.trim().is_empty() {
            "system"
        } else {
            author.trim()
        };

        self.conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| {
            EngineError::Storage(format!("save_canary_candidate_revision BEGIN failed: {e}"))
        })?;

        let tx_res = (|| -> Result<WorkflowRevisionRecord, EngineError> {
            let latest_opt = self.get_latest_workflow_revision_inner(tid, wfid)?;
            let Some(prev) = latest_opt else {
                return Err(EngineError::InvalidInput(format!(
                    "workflow '{wfid}' not found (save a stable v1 revision before creating a canary)"
                )));
            };
            let next_version = prev.version.saturating_add(1);
            let breaking = parse_workflow(&prev.json)
                .map(|old_wf| compute_workflow_diff(&old_wf, &wf_copy).breaking_changes)
                .unwrap_or_default();

            self.conn
                .execute(
                    "INSERT INTO workflow_revisions (
                        tenant_id, workflow_id, version, sha256, workflow_name, active,
                        json, author, message, parent_version, is_rollback, rollback_from_version,
                        created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, NULL, ?11)",
                    params![
                        tid,
                        wfid,
                        next_version as i64,
                        sha256,
                        wf_copy.name,
                        i64::from(wf_copy.active),
                        json,
                        safe_author,
                        message,
                        prev.version as i64,
                        now
                    ],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("insert canary workflow_revision failed: {e}"))
                })?;
            let rev_row_id = self.conn.last_insert_rowid();
            let breaking_json = serde_json::to_string(&breaking).unwrap_or_else(|_| "[]".into());
            self.conn
                .execute(
                    "INSERT INTO workflow_audit_log (
                        tenant_id, workflow_id, action, from_version, to_version,
                        actor, reason, breaking_changes_json, created_at
                     ) VALUES (?1, ?2, 'canary_stage', ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        tid,
                        wfid,
                        prev.version as i64,
                        next_version as i64,
                        safe_author,
                        message,
                        breaking_json,
                        now
                    ],
                )
                .map_err(|e| {
                    EngineError::Storage(format!("insert canary stage audit failed: {e}"))
                })?;

            Ok(WorkflowRevisionRecord {
                id: rev_row_id,
                tenant_id: tid.to_string(),
                workflow_id: wfid.to_string(),
                version: next_version,
                sha256,
                workflow_name: wf_copy.name,
                active: wf_copy.active,
                json,
                author: safe_author.to_string(),
                message: message.to_string(),
                parent_version: Some(prev.version),
                is_rollback: false,
                rollback_from_version: None,
                created_at: now,
            })
        })();

        match tx_res {
            Ok(rec) => {
                self.conn.execute_batch("COMMIT;").map_err(|e| {
                    EngineError::Storage(format!("save_canary_candidate COMMIT failed: {e}"))
                })?;
                Ok(rec)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Persists a canary rollout bundle (config, state, lifetime counters, and sliding window).
    pub fn save_canary_bundle(&self, bundle: &PersistedCanaryBundle) -> Result<(), EngineError> {
        let tid = normalize_tenant_id(&bundle.record.tenant_id);
        let bundle_json = serde_json::to_string(bundle)
            .map_err(|e| EngineError::Storage(format!("serialize canary bundle failed: {e}")))?;
        self.conn
            .execute(
                "INSERT INTO workflow_canaries (
                    tenant_id, workflow_id, stable_version, canary_version,
                    weight_pct, state, bundle_json, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(tenant_id, workflow_id) DO UPDATE SET
                    stable_version = excluded.stable_version,
                    canary_version = excluded.canary_version,
                    weight_pct = excluded.weight_pct,
                    state = excluded.state,
                    bundle_json = excluded.bundle_json,
                    updated_at = excluded.updated_at",
                params![
                    tid,
                    bundle.record.workflow_id,
                    bundle.record.stable_version as i64,
                    bundle.record.canary_version as i64,
                    i64::from(bundle.record.weight_pct),
                    bundle.record.state.as_str(),
                    bundle_json,
                    bundle.record.updated_at,
                ],
            )
            .map_err(|e| EngineError::Storage(format!("save_canary_bundle failed: {e}")))?;
        Ok(())
    }

    /// Loads a persisted canary rollout bundle for the default tenant.
    pub fn get_canary_bundle(
        &self,
        workflow_id: &str,
    ) -> Result<Option<PersistedCanaryBundle>, EngineError> {
        self.get_canary_bundle_for_tenant(DEFAULT_TENANT_ID, workflow_id)
    }

    /// Loads a persisted canary rollout bundle scoped to `tenant_id`.
    pub fn get_canary_bundle_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
    ) -> Result<Option<PersistedCanaryBundle>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let raw_opt: Option<String> = self
            .conn
            .query_row(
                "SELECT bundle_json FROM workflow_canaries
                 WHERE tenant_id = ?1 AND workflow_id = ?2",
                params![tid, workflow_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_canary_bundle failed: {e}")))?;
        match raw_opt {
            Some(raw) => {
                let bundle: PersistedCanaryBundle = serde_json::from_str(&raw).map_err(|e| {
                    EngineError::Storage(format!("decode canary bundle failed: {e}"))
                })?;
                Ok(Some(bundle))
            }
            None => Ok(None),
        }
    }

    /// Lists all persisted canary bundles across all tenants (used at server startup).
    pub fn list_all_canary_bundles(&self) -> Result<Vec<PersistedCanaryBundle>, EngineError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT bundle_json FROM workflow_canaries
                 ORDER BY tenant_id ASC, workflow_id ASC",
            )
            .map_err(|e| EngineError::Storage(format!("list_all_canary_bundles prepare: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| EngineError::Storage(format!("list_all_canary_bundles query: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let raw =
                row.map_err(|e| EngineError::Storage(format!("list_all_canary_bundles row: {e}")))?;
            let bundle: PersistedCanaryBundle = serde_json::from_str(&raw)
                .map_err(|e| EngineError::Storage(format!("decode canary bundle failed: {e}")))?;
            out.push(bundle);
        }
        Ok(out)
    }

    /// Lists all persisted canary rollout records scoped to `tenant_id`.
    pub fn list_canary_rollouts_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CanaryRolloutRecord>, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT bundle_json FROM workflow_canaries
                 WHERE tenant_id = ?1
                 ORDER BY workflow_id ASC",
            )
            .map_err(|e| {
                EngineError::Storage(format!("list_canary_rollouts_for_tenant prepare: {e}"))
            })?;
        let rows = stmt
            .query_map(params![tid], |r| r.get::<_, String>(0))
            .map_err(|e| {
                EngineError::Storage(format!("list_canary_rollouts_for_tenant query: {e}"))
            })?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| {
                EngineError::Storage(format!("list_canary_rollouts_for_tenant row: {e}"))
            })?;
            let bundle: PersistedCanaryBundle = serde_json::from_str(&raw)
                .map_err(|e| EngineError::Storage(format!("decode canary bundle failed: {e}")))?;
            out.push(bundle.record);
        }
        Ok(out)
    }

    /// Deletes a persisted canary rollout scoped to `tenant_id`.
    pub fn delete_canary_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
    ) -> Result<bool, EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let affected = self
            .conn
            .execute(
                "DELETE FROM workflow_canaries WHERE tenant_id = ?1 AND workflow_id = ?2",
                params![tid, workflow_id],
            )
            .map_err(|e| EngineError::Storage(format!("delete_canary_for_tenant failed: {e}")))?;
        Ok(affected > 0)
    }

    /// Records a canary lifecycle audit event (`canary_configure`, `canary_promote`,
    /// `canary_rollback`, `canary_auto_rollback`) in `workflow_audit_log`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_canary_audit_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        action: &str,
        from_version: Option<u64>,
        to_version: u64,
        actor: &str,
        reason: &str,
    ) -> Result<(), EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let safe_actor = if actor.trim().is_empty() {
            "system"
        } else {
            actor.trim()
        };
        self.conn
            .execute(
                "INSERT INTO workflow_audit_log (
                    tenant_id, workflow_id, action, from_version, to_version,
                    actor, reason, breaking_changes_json, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '[]', ?8)",
                params![
                    tid,
                    workflow_id,
                    action,
                    from_version.map(|v| v as i64),
                    to_version as i64,
                    safe_actor,
                    reason,
                    now
                ],
            )
            .map_err(|e| EngineError::Storage(format!("record_canary_audit failed: {e}")))?;
        Ok(())
    }

    /// Configures and persists a canary rollout in SQLite after verifying both revisions exist.
    pub fn configure_canary_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        policy: &CanaryPolicyConfig,
        actor: &str,
    ) -> Result<PersistedCanaryBundle, EngineError> {
        let cfg = policy.validate()?;
        let tid = normalize_tenant_id(tenant_id);
        if self
            .get_workflow_revision_for_tenant(tid, workflow_id, cfg.stable_version)?
            .is_none()
        {
            return Err(EngineError::InvalidInput(format!(
                "workflow '{workflow_id}' stable revision v{} not found",
                cfg.stable_version
            )));
        }
        if self
            .get_workflow_revision_for_tenant(tid, workflow_id, cfg.canary_version)?
            .is_none()
        {
            return Err(EngineError::InvalidInput(format!(
                "workflow '{workflow_id}' canary revision v{} not found",
                cfg.canary_version
            )));
        }
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let state = if cfg.weight_pct == 0 {
            CanaryState::Paused
        } else {
            CanaryState::Active
        };
        let bundle = PersistedCanaryBundle {
            record: CanaryRolloutRecord {
                tenant_id: tid.to_string(),
                workflow_id: workflow_id.to_string(),
                stable_version: cfg.stable_version,
                canary_version: cfg.canary_version,
                weight_pct: cfg.weight_pct,
                max_error_rate_pct: cfg.max_error_rate_pct,
                min_samples: cfg.min_samples,
                window_size: cfg.window_size,
                max_p95_latency_us: cfg.max_p95_latency_us,
                auto_rollback: cfg.auto_rollback,
                state,
                stable_stats: CanaryTrackWindowStats::default(),
                canary_stats: CanaryTrackWindowStats::default(),
                rollback_reason: None,
                rolled_back_at: None,
                promoted_at: None,
                updated_at: now,
            },
            stable_samples: Vec::new(),
            canary_samples: Vec::new(),
        };
        self.save_canary_bundle(&bundle)?;
        self.record_canary_audit_for_tenant(
            tid,
            workflow_id,
            "canary_configure",
            Some(cfg.stable_version),
            cfg.canary_version,
            actor,
            &format!(
                "weight={}%, max_error_rate={}%, min_samples={}",
                cfg.weight_pct, cfg.max_error_rate_pct, cfg.min_samples
            ),
        )?;
        Ok(bundle)
    }

    /// Promotes a persisted canary rollout in SQLite: updates `workflows` to the canary revision,
    /// sets `state = promoted`, `stable_version = canary_version`, `weight_pct = 0`, and records audit log.
    pub fn promote_canary_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        actor: &str,
    ) -> Result<(PersistedCanaryBundle, Workflow), EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut bundle = self
            .get_canary_bundle_for_tenant(tid, workflow_id)?
            .ok_or_else(|| {
                EngineError::InvalidInput(format!(
                    "no canary rollout configured for workflow '{workflow_id}'"
                ))
            })?;
        let canary_ver = bundle.record.canary_version;
        let prev_stable = bundle.record.stable_version;
        let canary_rev = self
            .get_workflow_revision_for_tenant(tid, workflow_id, canary_ver)?
            .ok_or_else(|| {
                EngineError::Storage(format!(
                    "workflow '{workflow_id}' canary revision v{canary_ver} not found"
                ))
            })?;
        let promoted_wf = parse_workflow(&canary_rev.json)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        self.conn
            .execute(
                "INSERT INTO workflows (id, tenant_id, name, active, json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(tenant_id, id) DO UPDATE SET
                    name = excluded.name,
                    active = excluded.active,
                    json = excluded.json,
                    updated_at = excluded.updated_at",
                params![
                    workflow_id,
                    tid,
                    promoted_wf.name,
                    i64::from(promoted_wf.active),
                    canary_rev.json,
                    now
                ],
            )
            .map_err(|e| {
                EngineError::Storage(format!("promote_canary update workflow failed: {e}"))
            })?;

        bundle.record.stable_version = canary_ver;
        bundle.record.weight_pct = 0;
        bundle.record.state = CanaryState::Promoted;
        bundle.record.promoted_at = Some(now.clone());
        bundle.record.updated_at = now;
        self.save_canary_bundle(&bundle)?;
        self.record_canary_audit_for_tenant(
            tid,
            workflow_id,
            "canary_promote",
            Some(prev_stable),
            canary_ver,
            actor,
            &format!("promoted canary v{canary_ver} over stable v{prev_stable}"),
        )?;
        Ok((bundle, promoted_wf))
    }

    /// Rolls back a persisted canary rollout in SQLite to `0%` canary, restores `workflows` to
    /// `stable_version`, and logs a `canary_rollback` / `canary_auto_rollback` audit entry.
    pub fn rollback_canary_for_tenant(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        actor: &str,
        reason: &str,
        is_auto: bool,
    ) -> Result<(PersistedCanaryBundle, Workflow), EngineError> {
        let tid = normalize_tenant_id(tenant_id);
        let mut bundle = self
            .get_canary_bundle_for_tenant(tid, workflow_id)?
            .ok_or_else(|| {
                EngineError::InvalidInput(format!(
                    "no canary rollout configured for workflow '{workflow_id}'"
                ))
            })?;
        let stable_ver = bundle.record.stable_version;
        let canary_ver = bundle.record.canary_version;
        let stable_rev = self
            .get_workflow_revision_for_tenant(tid, workflow_id, stable_ver)?
            .ok_or_else(|| {
                EngineError::Storage(format!(
                    "workflow '{workflow_id}' stable revision v{stable_ver} not found"
                ))
            })?;
        let stable_wf = parse_workflow(&stable_rev.json)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let clean_reason = if reason.trim().is_empty() {
            "manual rollback".to_string()
        } else {
            reason.trim().to_string()
        };

        self.conn
            .execute(
                "INSERT INTO workflows (id, tenant_id, name, active, json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(tenant_id, id) DO UPDATE SET
                    name = excluded.name,
                    active = excluded.active,
                    json = excluded.json,
                    updated_at = excluded.updated_at",
                params![
                    workflow_id,
                    tid,
                    stable_wf.name,
                    i64::from(stable_wf.active),
                    stable_rev.json,
                    now
                ],
            )
            .map_err(|e| {
                EngineError::Storage(format!("rollback_canary restore workflow failed: {e}"))
            })?;

        bundle.record.weight_pct = 0;
        bundle.record.state = CanaryState::RolledBack;
        bundle.record.rollback_reason = Some(clean_reason.clone());
        bundle.record.rolled_back_at = Some(now.clone());
        bundle.record.updated_at = now;
        self.save_canary_bundle(&bundle)?;
        self.record_canary_audit_for_tenant(
            tid,
            workflow_id,
            if is_auto {
                "canary_auto_rollback"
            } else {
                "canary_rollback"
            },
            Some(canary_ver),
            stable_ver,
            actor,
            &clean_reason,
        )?;
        Ok((bundle, stable_wf))
    }
}

fn extract_fts_node_names(trace_json: &str) -> String {
    let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trace_json) else {
        return String::new();
    };
    let mut names = BTreeSet::new();
    for entry in arr {
        if let Some(n) = entry.get("node_name").and_then(Value::as_str) {
            if !n.is_empty() {
                names.insert(n.to_string());
            }
        }
    }
    names.into_iter().collect::<Vec<_>>().join(" ")
}

fn build_fts_redacted_summary(
    outputs_json: &str,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> String {
    const MAX_FTS_SUMMARY_BYTES: usize = 16_384;
    let parsed = serde_json::from_str::<Value>(outputs_json).unwrap_or(Value::Null);
    let safe_val = redact_dlq_payload(&parsed, credentials);
    let mut parts: Vec<String> = Vec::new();
    let mut total_bytes = 0usize;
    collect_fts_tokens(
        &safe_val,
        &mut parts,
        &mut total_bytes,
        MAX_FTS_SUMMARY_BYTES,
    );
    redact_dlq_string(&parts.join(" "), credentials)
}

fn collect_fts_tokens(val: &Value, out: &mut Vec<String>, used: &mut usize, max_bytes: usize) {
    if *used >= max_bytes {
        return;
    }
    match val {
        Value::String(s) => {
            if s != "[REDACTED]" && !s.is_empty() {
                let take = s.len().min(max_bytes.saturating_sub(*used));
                let mut end = take;
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                if let Some(slice) = s.get(..end) {
                    out.push(slice.to_string());
                    *used = used.saturating_add(slice.len() + 1);
                }
            }
        }
        Value::Number(n) => {
            let s = n.to_string();
            *used = used.saturating_add(s.len() + 1);
            out.push(s);
        }
        Value::Bool(b) => {
            let s = if *b { "true" } else { "false" };
            *used = used.saturating_add(s.len() + 1);
            out.push(s.to_string());
        }
        Value::Array(arr) => {
            for el in arr {
                if *used >= max_bytes {
                    break;
                }
                collect_fts_tokens(el, out, used, max_bytes);
            }
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            for (k, v) in sorted {
                if *used >= max_bytes {
                    break;
                }
                if !is_sensitive_dlq_key(k) {
                    *used = used.saturating_add(k.len() + 1);
                    out.push(k.clone());
                    collect_fts_tokens(v, out, used, max_bytes);
                }
            }
        }
        Value::Null => {}
    }
}

fn normalize_tenant_id(tenant_id: &str) -> &str {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        DEFAULT_TENANT_ID
    } else {
        trimmed
    }
}

fn decode_workflow_revision_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<WorkflowRevisionRecord> {
    Ok(WorkflowRevisionRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        workflow_id: row.get(2)?,
        version: row.get::<_, i64>(3)?.max(0) as u64,
        sha256: row.get(4)?,
        workflow_name: row.get(5)?,
        active: row.get::<_, i64>(6)? != 0,
        json: row.get(7)?,
        author: row.get(8)?,
        message: row.get(9)?,
        parent_version: row.get::<_, Option<i64>>(10)?.map(|v| v.max(0) as u64),
        is_rollback: row.get::<_, i64>(11)? != 0,
        rollback_from_version: row.get::<_, Option<i64>>(12)?.map(|v| v.max(0) as u64),
        created_at: row.get(13)?,
    })
}

fn decode_workflow_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WorkflowAuditRecord> {
    let breaking_str: String = row.get(8)?;
    let breaking_changes: Vec<BreakingChange> =
        serde_json::from_str(&breaking_str).unwrap_or_default();
    Ok(WorkflowAuditRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        workflow_id: row.get(2)?,
        action: row.get(3)?,
        from_version: row.get::<_, Option<i64>>(4)?.map(|v| v.max(0) as u64),
        to_version: row.get::<_, i64>(5)?.max(0) as u64,
        actor: row.get(6)?,
        reason: row.get(7)?,
        breaking_changes,
        created_at: row.get(9)?,
    })
}

fn decode_dlq_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeadLetterRecord> {
    let payload_str: String = row.get(7)?;
    let partial_str: String = row.get(8)?;
    Ok(DeadLetterRecord {
        id: row.get(0)?,
        execution_id: row.get(1)?,
        workflow_id: row.get(2)?,
        workflow_name: row.get(3)?,
        trigger_type: row.get(4)?,
        failed_node: row.get(5)?,
        error_message: row.get(6)?,
        payload: serde_json::from_str(&payload_str).unwrap_or(Value::Array(Vec::new())),
        partial_outputs: serde_json::from_str(&partial_str)
            .unwrap_or_else(|_| Value::Object(Default::default())),
        status: row.get(9)?,
        replay_count: row.get::<_, i64>(10)?.max(0) as u64,
        last_replay_execution_id: row.get(11)?,
        created_at: row.get(12)?,
        replayed_at: row.get(13)?,
    })
}

fn decode_execution_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ExecutionLogRecord> {
    let node_outputs_str: String = row.get(8)?;
    let trace_str: String = row.get(9)?;
    let errors_str: String = row.get(10)?;
    let input_items_str: String = row.get(14).unwrap_or_else(|_| "[]".to_string());
    Ok(ExecutionLogRecord {
        id: row.get(0)?,
        workflow_id: row.get(1)?,
        workflow_name: row.get(2)?,
        trigger_type: row.get(3)?,
        status: row.get(4)?,
        started_at: row.get(5)?,
        finished_at: row.get(6)?,
        duration_us: row.get::<_, i64>(7)?.max(0) as u64,
        node_outputs: serde_json::from_str(&node_outputs_str).unwrap_or(Value::Null),
        trace: serde_json::from_str(&trace_str).unwrap_or(Value::Null),
        errors: serde_json::from_str(&errors_str).unwrap_or(Value::Null),
        error_message: row.get(11)?,
        failed_node: row.get(12).ok().flatten(),
        parent_execution_id: row.get(13).ok().flatten(),
        input_items: serde_json::from_str(&input_items_str).unwrap_or(Value::Array(Vec::new())),
    })
}

fn sanitize_id(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "unnamed-workflow".to_string()
    } else {
        trimmed.to_string()
    }
}

fn generate_execution_id() -> String {
    let seq = EXEC_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = Utc::now().timestamp_micros();
    format!("exec-{ts}-{seq:04}")
}

fn generate_dlq_id() -> String {
    let seq = DLQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = Utc::now().timestamp_micros();
    format!("dlq-{ts}-{seq:04}")
}

fn generate_tag_id() -> String {
    let seq = TAG_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = Utc::now().timestamp_micros();
    format!("tag-{ts}-{seq:04}")
}

fn generate_webhook_capture_id() -> String {
    let seq = WEBHOOK_CAPTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = Utc::now().timestamp_micros();
    format!("whcap-{ts}-{seq:04}")
}

fn decode_captured_webhook_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CapturedWebhookRecord> {
    let headers_str: String = row.get(8)?;
    let query_str: String = row.get(9)?;
    let body_str: String = row.get(11)?;
    Ok(CapturedWebhookRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        workflow_id: row.get(2)?,
        workflow_name: row.get(3)?,
        node_name: row.get(4)?,
        method: row.get(5)?,
        path: row.get(6)?,
        route_path: row.get(7)?,
        headers: serde_json::from_str(&headers_str).unwrap_or_default(),
        query: serde_json::from_str(&query_str).unwrap_or_default(),
        raw_body: row.get(10)?,
        body: serde_json::from_str(&body_str).unwrap_or(Value::Null),
        content_type: row.get(12)?,
        auth_mode: row.get(13)?,
        auth_verified: row.get::<_, i64>(14)? != 0,
        execution_id: row.get(15)?,
        status_code: row.get::<_, i64>(16)?.clamp(0, 999) as u16,
        replay_count: row.get::<_, i64>(17)?.max(0) as u64,
        last_replay_execution_id: row.get(18)?,
        captured_at: row.get(19)?,
        last_replayed_at: row.get(20)?,
    })
}
