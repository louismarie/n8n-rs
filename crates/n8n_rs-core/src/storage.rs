use crate::engine::ExecutionResult;
use crate::error::EngineError;
use crate::postgres_wire::redact_postgres_url;
use crate::workflow::Workflow;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use chrono::Utc;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static EXEC_COUNTER: AtomicU64 = AtomicU64::new(1);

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

/// AES-256-GCM cipher derived from `N8N_ENCRYPTION_KEY` via SHA-256.
#[derive(Clone)]
pub struct CredentialCipher {
    key_bytes: [u8; 32],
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

    /// Reads `N8N_ENCRYPTION_KEY` from the environment.
    pub fn from_env() -> Result<Self, EngineError> {
        let key = std::env::var("N8N_ENCRYPTION_KEY").map_err(|_| {
            EngineError::Crypto("environment variable N8N_ENCRYPTION_KEY is not set".into())
        })?;
        Self::from_passphrase(&key)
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
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS executions (
                    id TEXT PRIMARY KEY,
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
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    cred_type TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                ",
            )
            .map_err(|e| EngineError::Storage(format!("schema init failed: {e}")))?;

        // Backward-compatible column migrations for pre-existing databases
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
        Ok(())
    }

    /// Inserts or updates a workflow definition.
    pub fn upsert_workflow(&self, wf: &Workflow) -> Result<String, EngineError> {
        let id = wf
            .id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sanitize_id(&wf.name));
        let json = serde_json::to_string(wf)
            .map_err(|e| EngineError::Storage(format!("failed serializing workflow: {e}")))?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.conn
            .execute(
                "INSERT INTO workflows (id, name, active, json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    active = excluded.active,
                    json = excluded.json,
                    updated_at = excluded.updated_at",
                params![id, wf.name, i64::from(wf.active), json, now],
            )
            .map_err(|e| EngineError::Storage(format!("upsert_workflow failed: {e}")))?;
        Ok(id)
    }

    /// Lists all persisted workflows ordered deterministically by id.
    pub fn list_workflows(&self) -> Result<Vec<StoredWorkflowRecord>, EngineError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, active, json, updated_at FROM workflows ORDER BY id ASC")
            .map_err(|e| EngineError::Storage(format!("list_workflows prepare failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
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

    /// Fetches a single workflow by id.
    pub fn get_workflow(&self, id: &str) -> Result<Option<StoredWorkflowRecord>, EngineError> {
        self.conn
            .query_row(
                "SELECT id, name, active, json, updated_at FROM workflows WHERE id = ?1",
                params![id],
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

    /// Persists an execution outcome (either `Ok(ExecutionResult)` or `Err(error_message)`).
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
        let exec_id = generate_execution_id();
        let (status, outputs_json, trace_json, errors_json, error_msg) = match result {
            Ok(res) => {
                let outputs =
                    serde_json::to_string(&res.node_outputs).unwrap_or_else(|_| "{}".into());
                let trace = serde_json::to_string(&res.trace).unwrap_or_else(|_| "[]".into());
                let errs = serde_json::to_string(&res.errors).unwrap_or_else(|_| "[]".into());
                ("success", outputs, trace, errs, None)
            }
            Err(err) => (
                "error",
                "{}".to_string(),
                "[]".to_string(),
                "[]".to_string(),
                Some(err.to_string()),
            ),
        };

        self.conn
            .execute(
                "INSERT INTO executions (
                    id, workflow_id, workflow_name, trigger_type, status,
                    started_at, finished_at, duration_us,
                    node_outputs_json, trace_json, errors_json, error_message,
                    failed_node, parent_execution_id, input_items_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, NULL, NULL, '[]')",
                params![
                    exec_id,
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

        Ok(exec_id)
    }

    /// Inserts a newly queued execution record (`status = 'queued'`) for the worker-pool queue.
    pub fn enqueue_execution(
        &self,
        workflow_id: &str,
        workflow_name: &str,
        trigger_type: &str,
        input_items: &[Value],
        parent_execution_id: Option<&str>,
    ) -> Result<String, EngineError> {
        let exec_id = generate_execution_id();
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let input_json = serde_json::to_string(input_items).unwrap_or_else(|_| "[]".into());
        self.conn
            .execute(
                "INSERT INTO executions (
                    id, workflow_id, workflow_name, trigger_type, status,
                    started_at, finished_at, duration_us,
                    node_outputs_json, trace_json, errors_json, error_message,
                    failed_node, parent_execution_id, input_items_json
                 ) VALUES (?1, ?2, ?3, ?4, 'queued', ?5, '', 0, '{}', '[]', '[]', NULL, NULL, ?6, ?7)",
                params![
                    exec_id,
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

    /// Lists execution logs ordered newest-first, optionally filtered by `workflow_id`.
    pub fn list_executions(
        &self,
        workflow_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ExecutionLogRecord>, EngineError> {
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
                     WHERE workflow_id = ?1
                     ORDER BY started_at DESC, id DESC
                     LIMIT ?2",
                )
                .map_err(|e| EngineError::Storage(format!("list_executions prepare: {e}")))?;
            let rows = stmt
                .query_map(params![wf_id, lim], decode_execution_row)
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
                     ORDER BY started_at DESC, id DESC
                     LIMIT ?1",
                )
                .map_err(|e| EngineError::Storage(format!("list_executions prepare: {e}")))?;
            let rows = stmt
                .query_map(params![lim], decode_execution_row)
                .map_err(|e| EngineError::Storage(format!("list_executions query: {e}")))?;
            for r in rows {
                out.push(r.map_err(|e| EngineError::Storage(format!("exec row: {e}")))?);
            }
        }
        Ok(out)
    }

    /// Fetches a single execution record by ID.
    pub fn get_execution(&self, id: &str) -> Result<Option<ExecutionLogRecord>, EngineError> {
        self.conn
            .query_row(
                "SELECT id, workflow_id, workflow_name, trigger_type, status,
                        started_at, finished_at, duration_us,
                        node_outputs_json, trace_json, errors_json, error_message,
                        failed_node, parent_execution_id, input_items_json
                 FROM executions WHERE id = ?1",
                params![id],
                decode_execution_row,
            )
            .optional()
            .map_err(|e| EngineError::Storage(format!("get_execution failed: {e}")))
    }

    /// Encrypts and upserts a credential in SQLite using AES-256-GCM.
    pub fn save_credential(
        &self,
        cipher: &CredentialCipher,
        id: &str,
        name: &str,
        cred_type: &str,
        data: &Value,
    ) -> Result<(), EngineError> {
        let (nonce, ciphertext) = cipher.encrypt_json(data)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.conn
            .execute(
                "INSERT INTO credentials (id, name, cred_type, nonce, ciphertext, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    cred_type = excluded.cred_type,
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext,
                    updated_at = excluded.updated_at",
                params![id, name, cred_type, nonce, ciphertext, now, now],
            )
            .map_err(|e| EngineError::Storage(format!("save_credential failed: {e}")))?;
        Ok(())
    }

    /// Decrypts a single credential by id or name.
    pub fn load_credential(
        &self,
        cipher: &CredentialCipher,
        id_or_name: &str,
    ) -> Result<Option<CredentialRecord>, EngineError> {
        type CredRow = (String, String, String, Vec<u8>, Vec<u8>);
        let row_opt: Option<CredRow> = self
            .conn
            .query_row(
                "SELECT id, name, cred_type, nonce, ciphertext
                 FROM credentials WHERE id = ?1 OR name = ?1 LIMIT 1",
                params![id_or_name],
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
        let data = cipher.decrypt_json(&nonce, &ciphertext)?;
        Ok(Some(CredentialRecord {
            id,
            name,
            cred_type,
            data,
        }))
    }

    /// Loads and decrypts all credentials into a lookup map keyed by both ID and Name.
    pub fn load_all_credentials(
        &self,
        cipher: &CredentialCipher,
    ) -> Result<BTreeMap<String, CredentialRecord>, EngineError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, cred_type, nonce, ciphertext FROM credentials ORDER BY id ASC",
            )
            .map_err(|e| EngineError::Storage(format!("load_all_credentials prepare: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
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
            let data = cipher.decrypt_json(&nonce, &ciphertext)?;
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

    /// Lists non-secret credential metadata summaries.
    pub fn list_credential_summaries(&self) -> Result<Vec<CredentialSummary>, EngineError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, cred_type, created_at, updated_at FROM credentials ORDER BY id ASC",
            )
            .map_err(|e| EngineError::Storage(format!("list_credentials prepare: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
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

    /// Atomically rotates the AES-256-GCM encryption key for all stored credential rows.
    /// Decrypts every row using `old_cipher`, re-encrypts with a fresh random 96-bit nonce
    /// under `new_cipher`, and commits inside a single SQLite transaction (rolls back on any error).
    pub fn rotate_credential_key(
        &self,
        old_cipher: &CredentialCipher,
        new_cipher: &CredentialCipher,
    ) -> Result<usize, EngineError> {
        self.conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| {
            EngineError::Storage(format!("rotate_credential_key BEGIN failed: {e}"))
        })?;

        let result = (|| -> Result<usize, EngineError> {
            let rows_to_rotate: Vec<(String, Vec<u8>, Vec<u8>)> = {
                let mut stmt = self
                    .conn
                    .prepare("SELECT id, nonce, ciphertext FROM credentials ORDER BY id ASC")
                    .map_err(|e| {
                        EngineError::Storage(format!("rotate_credential_key prepare: {e}"))
                    })?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Vec<u8>>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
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
            for (id, old_nonce, old_ct) in rows_to_rotate {
                let decrypted = old_cipher.decrypt_json(&old_nonce, &old_ct)?;
                let (new_nonce, new_ct) = new_cipher.encrypt_json(&decrypted)?;
                self.conn
                    .execute(
                        "UPDATE credentials SET nonce = ?1, ciphertext = ?2, updated_at = ?3 WHERE id = ?4",
                        params![new_nonce, new_ct, now, id],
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
