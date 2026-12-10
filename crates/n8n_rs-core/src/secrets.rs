use crate::aws_sigv4::{sign_aws_v4, SigV4Request};
use crate::error::EngineError;
use crate::http_client::{execute_http_request_with_policy, HttpRequestSpec, HttpSecurityPolicy};
use crate::postgres_wire::redact_postgres_url;
use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default TTL for cached external secrets (60 seconds).
pub const DEFAULT_SECRETS_TTL_MS: u64 = 60_000;

/// Configuration for the environment-variable external secret provider (`{{$secrets.env.KEY}}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvSecretsConfig {
    /// Explicit deterministic overrides checked before `std::env::var`.
    #[serde(default)]
    pub overrides: BTreeMap<String, String>,
    /// Whether to fall back to OS process environment variables when not in `overrides`.
    #[serde(default = "default_true")]
    pub allow_process_env: bool,
    /// Optional prefix prepended when reading from process env.
    #[serde(default)]
    pub prefix: Option<String>,
}

impl Default for EnvSecretsConfig {
    fn default() -> Self {
        Self {
            overrides: BTreeMap::new(),
            allow_process_env: true,
            prefix: None,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_vault_mount() -> String {
    "secret".to_string()
}

fn default_vault_path() -> String {
    "app".to_string()
}

fn default_timeout_ms() -> u64 {
    5_000
}

fn default_ttl_ms() -> u64 {
    DEFAULT_SECRETS_TTL_MS
}

/// Configuration for the pure-Rust HashiCorp Vault KV v2 HTTP client (`{{$secrets.vault.<key>}}`).
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultKv2Config {
    /// Base Vault server URL (e.g. `http://127.0.0.1:8200` or `https://vault.example.test`).
    pub addr: String,
    /// Vault authentication token sent in `X-Vault-Token` (never logged or emitted).
    pub token: String,
    /// KV v2 mount name (default: `"secret"` -> `/v1/secret/data/<path>`).
    #[serde(default = "default_vault_mount")]
    pub mount: String,
    /// Default secret path queried for single-segment keys like `{{$secrets.vault.db_password}}`.
    #[serde(default = "default_vault_path")]
    pub default_path: String,
    /// Optional Vault Enterprise namespace sent in `X-Vault-Namespace`.
    #[serde(default)]
    pub namespace: Option<String>,
    /// HTTP timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl std::fmt::Debug for VaultKv2Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKv2Config")
            .field("addr", &self.addr)
            .field("token", &"[REDACTED]")
            .field("mount", &self.mount)
            .field("default_path", &self.default_path)
            .field("namespace", &self.namespace)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Configuration for the pure-Rust AWS Secrets Manager SigV4 client (`{{$secrets.aws.<secret_id>}}`).
#[derive(Clone, Serialize, Deserialize)]
pub struct AwsSecretsManagerConfig {
    /// AWS Secrets Manager endpoint URL (e.g. `http://127.0.0.1:4566` or `https://secretsmanager.us-east-1.amazonaws.com`).
    pub endpoint: String,
    /// AWS region (e.g. `us-east-1`).
    pub region: String,
    /// AWS access key ID used in SigV4 `Authorization` credential scope.
    pub access_key_id: String,
    /// AWS secret access key used to derive the SigV4 signing key (never logged or emitted).
    pub secret_access_key: String,
    /// Optional temporary STS session token (`X-Amz-Security-Token`).
    #[serde(default)]
    pub session_token: Option<String>,
    /// Optional prefix prepended to secret IDs (e.g. `"prod/"`).
    #[serde(default)]
    pub prefix: Option<String>,
    /// Optional deterministic `x-amz-date` (`YYYYMMDDTHHMMSSZ`) for reproducible SigV4 tests.
    #[serde(default)]
    pub amz_date_override: Option<String>,
    /// HTTP timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl std::fmt::Debug for AwsSecretsManagerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsSecretsManagerConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("prefix", &self.prefix)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Unified configuration for pluggable external secret providers with TTL caching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretsConfig {
    /// Cache TTL in milliseconds (`0` disables caching).
    #[serde(default = "default_ttl_ms")]
    pub ttl_ms: u64,
    /// Environment variable provider (`$secrets.env.<KEY>`).
    #[serde(default)]
    pub env: EnvSecretsConfig,
    /// Optional HashiCorp Vault KV v2 provider (`$secrets.vault.<KEY>`).
    #[serde(default)]
    pub vault: Option<VaultKv2Config>,
    /// Optional AWS Secrets Manager SigV4 provider (`$secrets.aws.<SECRET_ID>`).
    #[serde(default)]
    pub aws: Option<AwsSecretsManagerConfig>,
    /// Optional custom static/mock providers (`$secrets.<provider>.<key>`).
    #[serde(default)]
    pub custom: BTreeMap<String, BTreeMap<String, Value>>,
    /// HTTP security policy enforced for Vault & AWS Secrets Manager requests.
    #[serde(default)]
    pub http_security_policy: HttpSecurityPolicy,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            ttl_ms: DEFAULT_SECRETS_TTL_MS,
            env: EnvSecretsConfig::default(),
            vault: None,
            aws: None,
            custom: BTreeMap::new(),
            http_security_policy: HttpSecurityPolicy::default(),
        }
    }
}

/// Observable cache statistics for [`SecretsManager`] (never contains secret values).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretsCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub provider_calls: u64,
    pub expired_evictions: u64,
    pub cached_entries: usize,
}

/// Structured audit report emitted after atomic SQLite credential envelope key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationReport {
    pub rotated_count: usize,
    pub tenants_rotated: Vec<String>,
    pub old_key_fingerprint: String,
    pub new_key_fingerprint: String,
    pub rotated_at: String,
    pub verified: bool,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    value: Value,
    expires_at_ms: u64,
}

/// Thread-safe external secrets resolver with pluggable providers (`env`, `vault`, `aws`, custom),
/// deterministic TTL caching, and automatic redaction tracking of every resolved secret.
#[derive(Debug)]
pub struct SecretsManager {
    config: SecretsConfig,
    cache: Mutex<BTreeMap<(String, String), CacheEntry>>,
    resolved_secrets: Mutex<BTreeSet<String>>,
    stats: Mutex<SecretsCacheStats>,
    clock_override_ms: Mutex<Option<u64>>,
}

impl SecretsManager {
    /// Creates a new [`SecretsManager`] from [`SecretsConfig`].
    pub fn new(config: SecretsConfig) -> Self {
        let mut initial_secrets = BTreeSet::new();
        if let Some(ref v) = config.vault {
            if v.token.len() >= 4 {
                initial_secrets.insert(v.token.clone());
            }
        }
        if let Some(ref a) = config.aws {
            if a.secret_access_key.len() >= 4 {
                initial_secrets.insert(a.secret_access_key.clone());
            }
            if let Some(ref st) = a.session_token {
                if st.len() >= 4 {
                    initial_secrets.insert(st.clone());
                }
            }
        }
        Self {
            config,
            cache: Mutex::new(BTreeMap::new()),
            resolved_secrets: Mutex::new(initial_secrets),
            stats: Mutex::new(SecretsCacheStats::default()),
            clock_override_ms: Mutex::new(None),
        }
    }

    /// Overrides the monotonic clock (in milliseconds) for deterministic TTL cache testing.
    pub fn set_clock_ms(&self, now_ms: Option<u64>) {
        if let Ok(mut g) = self.clock_override_ms.lock() {
            *g = now_ms;
        }
    }

    /// Advances the overridden clock by `delta_ms` (initializing from current time if unset).
    pub fn advance_clock_ms(&self, delta_ms: u64) -> u64 {
        let now = self.now_ms();
        let next = now.saturating_add(delta_ms);
        self.set_clock_ms(Some(next));
        next
    }

    /// Clears all cached secret entries while retaining redaction memory of already-resolved secrets.
    pub fn invalidate_cache(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
        if let Ok(mut s) = self.stats.lock() {
            s.cached_entries = 0;
        }
    }

    /// Returns a snapshot of secret cache hit/miss/provider-call counters.
    pub fn stats(&self) -> SecretsCacheStats {
        let cached_entries = self.cache.lock().map(|c| c.len()).unwrap_or(0);
        let mut snap = self.stats.lock().map(|s| s.clone()).unwrap_or_default();
        snap.cached_entries = cached_entries;
        snap
    }

    fn now_ms(&self) -> u64 {
        if let Ok(g) = self.clock_override_ms.lock() {
            if let Some(ms) = *g {
                return ms;
            }
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Resolves a secret from `provider` (`env`, `vault`, `aws`, or custom) with TTL caching.
    /// Every resolved string value is immediately registered in the strict redaction set.
    pub fn resolve(&self, provider: &str, key: &str) -> Result<Value, EngineError> {
        let prov = provider.trim().to_ascii_lowercase();
        let norm_key = key.trim();
        if prov.is_empty() || norm_key.is_empty() {
            return Err(EngineError::Expression(
                "secret reference must specify both provider and key (e.g. $secrets.vault.db_password)".into(),
            ));
        }

        let cache_key = (prov.clone(), norm_key.to_string());
        let now = self.now_ms();

        if self.config.ttl_ms > 0 {
            if let Ok(mut cache) = self.cache.lock() {
                if let Some(entry) = cache.get(&cache_key) {
                    if now < entry.expires_at_ms {
                        if let Ok(mut st) = self.stats.lock() {
                            st.hits = st.hits.saturating_add(1);
                        }
                        return Ok(entry.value.clone());
                    }
                    cache.remove(&cache_key);
                    if let Ok(mut st) = self.stats.lock() {
                        st.expired_evictions = st.expired_evictions.saturating_add(1);
                    }
                }
            }
        }

        if let Ok(mut st) = self.stats.lock() {
            st.misses = st.misses.saturating_add(1);
            st.provider_calls = st.provider_calls.saturating_add(1);
        }

        let resolved = match prov.as_str() {
            "env" => self.resolve_env(norm_key),
            "vault" => self.resolve_vault(norm_key),
            "aws" => self.resolve_aws(norm_key),
            other => self.resolve_custom(other, norm_key),
        }
        .map_err(|e| self.sanitize_error(e))?;

        self.register_resolved_value(&resolved);

        if self.config.ttl_ms > 0 {
            if let Ok(mut cache) = self.cache.lock() {
                cache.insert(
                    cache_key,
                    CacheEntry {
                        value: resolved.clone(),
                        expires_at_ms: now.saturating_add(self.config.ttl_ms),
                    },
                );
            }
        }

        Ok(resolved)
    }

    fn resolve_env(&self, key: &str) -> Result<Value, EngineError> {
        if let Some(val) = self.config.env.overrides.get(key) {
            return Ok(Value::String(val.clone()));
        }
        if self.config.env.allow_process_env {
            let lookup_key = match self.config.env.prefix {
                Some(ref pref) if !pref.is_empty() => format!("{pref}{key}"),
                _ => key.to_string(),
            };
            if let Ok(val) = std::env::var(&lookup_key) {
                return Ok(Value::String(val));
            }
        }
        Err(EngineError::Expression(format!(
            "external secret 'env.{key}' not found"
        )))
    }

    fn resolve_custom(&self, provider: &str, key: &str) -> Result<Value, EngineError> {
        let Some(map) = self.config.custom.get(provider) else {
            return Err(EngineError::Expression(format!(
                "external secrets provider '{provider}' is not configured"
            )));
        };
        map.get(key).cloned().ok_or_else(|| {
            EngineError::Expression(format!("external secret '{provider}.{key}' not found"))
        })
    }

    fn resolve_vault(&self, key: &str) -> Result<Value, EngineError> {
        let Some(ref cfg) = self.config.vault else {
            return Err(EngineError::Expression(
                "Vault KV v2 secrets provider is not configured".into(),
            ));
        };

        // Support three ergonomic patterns:
        // 1. `path#field` -> GET /v1/<mount>/data/<path>, return data.data[field]
        // 2. `path/subpath` -> GET /v1/<mount>/data/<path/subpath>, return data.data object
        // 3. `field` -> GET /v1/<mount>/data/<default_path>, return data.data[field]
        //    (falling back to GET /v1/<mount>/data/<field> if not in default_path)
        if let Some((path, field)) = key.split_once('#') {
            let data = self.fetch_vault_kv2_path(cfg, path.trim())?;
            return data.get(field.trim()).cloned().ok_or_else(|| {
                EngineError::Expression(format!(
                    "Vault secret field '{field}' not found at path '{path}'"
                ))
            });
        }

        if key.contains('/') {
            let data = self.fetch_vault_kv2_path(cfg, key)?;
            return Ok(data);
        }

        match self.fetch_vault_kv2_path(cfg, &cfg.default_path) {
            Ok(data) => {
                if let Some(v) = data.get(key) {
                    return Ok(v.clone());
                }
                // Fallback: maybe `key` is itself a Vault path containing nested fields
                self.fetch_vault_kv2_path(cfg, key)
            }
            Err(default_err) => {
                if cfg.default_path != key {
                    self.fetch_vault_kv2_path(cfg, key).map_err(|_| default_err)
                } else {
                    Err(default_err)
                }
            }
        }
    }

    fn fetch_vault_kv2_path(&self, cfg: &VaultKv2Config, path: &str) -> Result<Value, EngineError> {
        let base = cfg.addr.trim_end_matches('/');
        let mount = cfg.mount.trim_matches('/');
        let clean_path = path.trim_matches('/');
        if base.is_empty() || mount.is_empty() || clean_path.is_empty() {
            return Err(EngineError::Expression(
                "Vault KV v2 config requires non-empty addr, mount, and path".into(),
            ));
        }

        let url = format!("{base}/v1/{mount}/data/{clean_path}");
        let mut headers = BTreeMap::new();
        headers.insert("X-Vault-Token".to_string(), cfg.token.clone());
        headers.insert("Accept".to_string(), "application/json".to_string());
        if let Some(ref ns) = cfg.namespace {
            if !ns.trim().is_empty() {
                headers.insert("X-Vault-Namespace".to_string(), ns.trim().to_string());
            }
        }

        let resp = execute_http_request_with_policy(
            &HttpRequestSpec {
                method: "GET".to_string(),
                url,
                headers,
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms: cfg.timeout_ms.max(100),
            },
            &self.config.http_security_policy,
        )?;

        if resp.status < 200 || resp.status >= 300 {
            return Err(EngineError::Http(format!(
                "Vault KV v2 GET '{mount}/data/{clean_path}' failed with HTTP {}",
                resp.status
            )));
        }

        // Standard Vault KV v2 response envelope: {"data": {"data": {...}, "metadata": {...}}}
        let payload = resp
            .body_json
            .get("data")
            .and_then(|outer| outer.get("data").or(Some(outer)))
            .cloned()
            .ok_or_else(|| {
                EngineError::Http(format!(
                    "Vault KV v2 response for '{clean_path}' missing 'data.data' object"
                ))
            })?;

        Ok(payload)
    }

    fn resolve_aws(&self, key: &str) -> Result<Value, EngineError> {
        let Some(ref cfg) = self.config.aws else {
            return Err(EngineError::Expression(
                "AWS Secrets Manager provider is not configured".into(),
            ));
        };

        let secret_id = match cfg.prefix {
            Some(ref pref) if !pref.is_empty() => format!("{pref}{key}"),
            _ => key.to_string(),
        };
        let endpoint = cfg.endpoint.trim_end_matches('/');
        if endpoint.is_empty() {
            return Err(EngineError::Expression(
                "AWS Secrets Manager endpoint must not be empty".into(),
            ));
        }
        let host = extract_host_header(endpoint)?;

        let payload_str = json!({ "SecretId": secret_id }).to_string();
        let payload_bytes = payload_str.as_bytes();
        let amz_date = cfg
            .amz_date_override
            .clone()
            .unwrap_or_else(|| Utc::now().format("%Y%m%dT%H%M%SZ").to_string());

        let mut sig_headers = BTreeMap::new();
        sig_headers.insert("host".to_string(), host.clone());
        sig_headers.insert(
            "content-type".to_string(),
            "application/x-amz-json-1.1".to_string(),
        );
        sig_headers.insert(
            "x-amz-target".to_string(),
            "secretsmanager.GetSecretValue".to_string(),
        );

        let signed = sign_aws_v4(&SigV4Request {
            method: "POST",
            canonical_uri: "/",
            query_params: &[],
            headers: &sig_headers,
            payload: payload_bytes,
            access_key_id: &cfg.access_key_id,
            secret_access_key: &cfg.secret_access_key,
            session_token: cfg.session_token.as_deref(),
            region: &cfg.region,
            service: "secretsmanager",
            amz_date: &amz_date,
        })?;

        let mut req_headers = BTreeMap::new();
        req_headers.insert("Host".to_string(), host);
        req_headers.insert(
            "Content-Type".to_string(),
            "application/x-amz-json-1.1".to_string(),
        );
        req_headers.insert(
            "X-Amz-Target".to_string(),
            "secretsmanager.GetSecretValue".to_string(),
        );
        req_headers.insert("X-Amz-Date".to_string(), signed.amz_date);
        req_headers.insert("X-Amz-Content-Sha256".to_string(), signed.payload_sha256);
        req_headers.insert("Authorization".to_string(), signed.authorization_header);
        if let Some(ref st) = cfg.session_token {
            if !st.is_empty() {
                req_headers.insert("X-Amz-Security-Token".to_string(), st.clone());
            }
        }

        let url = format!("{endpoint}/");
        let resp = execute_http_request_with_policy(
            &HttpRequestSpec {
                method: "POST".to_string(),
                url,
                headers: req_headers,
                query: BTreeMap::new(),
                body: Some(payload_str),
                body_json: None,
                timeout_ms: cfg.timeout_ms.max(100),
            },
            &self.config.http_security_policy,
        )?;

        if resp.status < 200 || resp.status >= 300 {
            return Err(EngineError::Http(format!(
                "AWS Secrets Manager GetSecretValue('{secret_id}') failed with HTTP {}",
                resp.status
            )));
        }

        if let Some(secret_str) = resp.body_json.get("SecretString").and_then(Value::as_str) {
            // If SecretString encodes a JSON object, return the parsed object so dot access
            // (`$secrets.aws.prod_bundle.db_pass`) works natively; otherwise return the plain string.
            let trimmed = secret_str.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
                    return Ok(Value::Object(map));
                }
            }
            return Ok(Value::String(secret_str.to_string()));
        }

        if let Some(secret_b64) = resp.body_json.get("SecretBinary").and_then(Value::as_str) {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(secret_b64)
                .map_err(|e| {
                    EngineError::Crypto(format!("invalid AWS SecretBinary base64: {e}"))
                })?;
            let text = String::from_utf8_lossy(&decoded).to_string();
            return Ok(Value::String(text));
        }

        Err(EngineError::Http(format!(
            "AWS Secrets Manager response for '{secret_id}' contained neither SecretString nor SecretBinary"
        )))
    }

    fn register_resolved_value(&self, val: &Value) {
        if let Ok(mut set) = self.resolved_secrets.lock() {
            collect_all_secret_strings(val, &mut set);
        }
    }

    /// Returns every resolved secret string (plus provider auth tokens), sorted longest-first
    /// for safe substring redaction without partial-match leaks.
    pub fn collect_redaction_values(&self) -> Vec<String> {
        let mut list: Vec<String> = self
            .resolved_secrets
            .lock()
            .map(|g| g.iter().filter(|s| s.len() >= 4).cloned().collect())
            .unwrap_or_default();
        list.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        list
    }

    /// Scrubs all resolved external secrets and provider tokens from `text`.
    pub fn redact_str(&self, text: &str) -> String {
        redact_string_with_list(text, &self.collect_redaction_values())
    }

    /// Recursively scrubs all resolved external secrets and provider tokens from a JSON [`Value`].
    pub fn redact_value(&self, val: &Value) -> Value {
        let list = self.collect_redaction_values();
        redact_value_with_list(val, &list)
    }

    fn sanitize_error(&self, err: EngineError) -> EngineError {
        let list = self.collect_redaction_values();
        match err {
            EngineError::Http(msg) => EngineError::Http(redact_string_with_list(&msg, &list)),
            EngineError::Expression(msg) => {
                EngineError::Expression(redact_string_with_list(&msg, &list))
            }
            EngineError::SsrfBlocked { url, reason } => EngineError::SsrfBlocked {
                url: redact_string_with_list(&url, &list),
                reason: redact_string_with_list(&reason, &list),
            },
            EngineError::Crypto(msg) => EngineError::Crypto(redact_string_with_list(&msg, &list)),
            other => other,
        }
    }
}

fn collect_all_secret_strings(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::String(s) => {
            if s.len() >= 4 {
                out.insert(s.clone());
            }
        }
        Value::Array(arr) => {
            for el in arr {
                collect_all_secret_strings(el, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_all_secret_strings(v, out);
            }
        }
        _ => {}
    }
}

/// Scrubs an explicit list of secret strings (longest-first) and Postgres URL passwords from `text`.
pub fn redact_string_with_list(text: &str, secrets: &[String]) -> String {
    let mut cleaned = redact_postgres_url(text);
    for secret in secrets {
        if secret.len() >= 4 && cleaned.contains(secret.as_str()) {
            cleaned = cleaned.replace(secret.as_str(), "[REDACTED]");
        }
    }
    cleaned
}

/// Recursively scrubs an explicit list of secret strings from a JSON [`Value`].
pub fn redact_value_with_list(val: &Value, secrets: &[String]) -> Value {
    if secrets.is_empty() {
        return val.clone();
    }
    match val {
        Value::String(s) => Value::String(redact_string_with_list(s, secrets)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|el| redact_value_with_list(el, secrets))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), redact_value_with_list(v, secrets));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Computes a safe, non-reversible 12-hex-character key fingerprint for audit logs (never exposes key material).
pub fn key_fingerprint(passphrase: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"n8n-rs::key-fp::v1::");
    hasher.update(passphrase.as_bytes());
    let full = hex::encode(hasher.finalize());
    full.get(..12).unwrap_or(&full).to_string()
}

fn extract_host_header(endpoint: &str) -> Result<String, EngineError> {
    let without_scheme = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .ok_or_else(|| {
            EngineError::InvalidInput(format!(
                "invalid AWS Secrets Manager endpoint '{endpoint}': expected http:// or https://"
            ))
        })?;
    let host_port = without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if host_port.is_empty() {
        return Err(EngineError::InvalidInput(format!(
            "invalid AWS Secrets Manager endpoint '{endpoint}': missing host"
        )));
    }
    Ok(host_port)
}
