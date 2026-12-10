use crate::error::EngineError;
use crate::http_client::{
    execute_http_request_with_policy, percent_encode, HttpRequestSpec, HttpSecurityPolicy,
};
use crate::storage::{CredentialCipher, CredentialRecord, Storage, DEFAULT_TENANT_ID};
use crate::workflow::WorkflowNode;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Runtime handle enabling automatic OAuth2 `refresh_token` rotation on HTTP `401 Unauthorized`,
/// sharing refreshed tokens across downstream nodes in the same execution, persisting rotated
/// credentials AES-256-GCM encrypted in SQLite, and accumulating all old + new secrets for
/// guaranteed zero-leak redaction.
#[derive(Clone, Default)]
pub struct OAuth2RuntimeState {
    credentials: Arc<Mutex<BTreeMap<String, CredentialRecord>>>,
    extra_secrets: Arc<Mutex<Vec<String>>>,
    db_path: Option<String>,
    cipher: Option<CredentialCipher>,
    tenant_id: String,
}

impl std::fmt::Debug for OAuth2RuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2RuntimeState")
            .field("has_db_path", &self.db_path.is_some())
            .field("has_cipher", &self.cipher.is_some())
            .field("tenant_id", &self.tenant_id)
            .finish()
    }
}

/// Summary of an OAuth2 token refresh operation (never contains raw secret tokens).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuth2RefreshResult {
    pub credential_id: String,
    pub token_type: String,
    pub rotated_refresh_token: bool,
    pub persisted_to_sqlite: bool,
    pub expires_in: Option<u64>,
}

/// Extracted OAuth2 credential metadata needed to perform a `grant_type=refresh_token` exchange.
#[derive(Debug, Clone)]
pub struct OAuth2CredentialBinding {
    pub lookup_key: String,
    pub record: CredentialRecord,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_url: Option<String>,
    pub client_id: String,
    pub client_secret: String,
    pub token_type: String,
    pub scope: Option<String>,
}

impl OAuth2RuntimeState {
    pub fn new(
        initial_credentials: &BTreeMap<String, CredentialRecord>,
        db_path: Option<String>,
        cipher: Option<CredentialCipher>,
        tenant_id: &str,
    ) -> Self {
        let tid = if tenant_id.trim().is_empty() {
            DEFAULT_TENANT_ID.to_string()
        } else {
            tenant_id.trim().to_string()
        };
        Self {
            credentials: Arc::new(Mutex::new(initial_credentials.clone())),
            extra_secrets: Arc::new(Mutex::new(Vec::new())),
            db_path,
            cipher,
            tenant_id: tid,
        }
    }

    /// Returns a snapshot of the live credentials map (including any OAuth2 tokens refreshed
    /// earlier in this execution).
    pub fn snapshot_credentials(&self) -> BTreeMap<String, CredentialRecord> {
        let mut map = self
            .credentials
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let Ok(extras) = self.extra_secrets.lock() {
            if !extras.is_empty() {
                let mut secret_obj = Map::new();
                for (i, s) in extras.iter().enumerate() {
                    secret_obj.insert(format!("token_{i}"), Value::String(s.clone()));
                }
                map.insert(
                    "__oauth2_rotated_redaction_secrets__".to_string(),
                    CredentialRecord {
                        id: "__oauth2_rotated_redaction_secrets__".to_string(),
                        name: "__oauth2_rotated_redaction_secrets__".to_string(),
                        cred_type: "oAuth2Api".to_string(),
                        data: Value::Object(secret_obj),
                    },
                );
            }
        }
        map
    }

    /// Finds an OAuth2 credential bound to `node`, if any.
    pub fn find_oauth2_binding(&self, node: &WorkflowNode) -> Option<OAuth2CredentialBinding> {
        let cred_obj = node.credentials.as_ref()?.as_object()?;
        let guard = self.credentials.lock().ok()?;

        for (cred_type_key, ref_val) in cred_obj {
            let lookup_id = ref_val.get("id").and_then(Value::as_str);
            let lookup_name = ref_val.get("name").and_then(Value::as_str);

            let (lookup_key, record) = if let Some(id) = lookup_id {
                if let Some(rec) = guard.get(id) {
                    (id.to_string(), rec.clone())
                } else if let Some(name) = lookup_name {
                    if let Some(rec) = guard.get(name) {
                        (name.to_string(), rec.clone())
                    } else {
                        continue;
                    }
                } else {
                    continue;
                }
            } else if let Some(name) = lookup_name {
                if let Some(rec) = guard.get(name) {
                    (name.to_string(), rec.clone())
                } else {
                    continue;
                }
            } else {
                continue;
            };

            let eff_type = if record.cred_type.is_empty() {
                cred_type_key.as_str()
            } else {
                record.cred_type.as_str()
            };

            if !is_oauth2_cred_type(eff_type, &record.data) {
                continue;
            }

            let access_token =
                extract_oauth_field(&record.data, &["access_token", "accessToken", "token"])
                    .unwrap_or_default();
            let refresh_token =
                extract_oauth_field(&record.data, &["refresh_token", "refreshToken"]);
            let token_url = extract_oauth_field(
                &record.data,
                &[
                    "token_url",
                    "tokenUrl",
                    "accessTokenUrl",
                    "oauthTokenUrl",
                    "refreshUrl",
                ],
            );
            let client_id =
                extract_oauth_field(&record.data, &["client_id", "clientId"]).unwrap_or_default();
            let client_secret =
                extract_oauth_field(&record.data, &["client_secret", "clientSecret"])
                    .unwrap_or_default();
            let token_type = extract_oauth_field(&record.data, &["token_type", "tokenType"])
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Bearer".to_string());
            let scope = extract_oauth_field(&record.data, &["scope"]);

            return Some(OAuth2CredentialBinding {
                lookup_key,
                record,
                access_token,
                refresh_token,
                token_url,
                client_id,
                client_secret,
                token_type,
                scope,
            });
        }
        None
    }

    /// Executes an OAuth2 `grant_type=refresh_token` token exchange, updates in-memory credentials,
    /// records both old and new secrets for strict zero-leak redaction, and persists the rotated
    /// credential AES-256-GCM encrypted to SQLite when `db_path` + `cipher` are configured.
    ///
    /// Returns `(new_authorization_header_value, OAuth2RefreshResult)`.
    pub fn refresh_token_on_401(
        &self,
        binding: &OAuth2CredentialBinding,
        security_policy: &HttpSecurityPolicy,
    ) -> Result<(String, OAuth2RefreshResult), EngineError> {
        let token_url = binding.token_url.as_deref().ok_or_else(|| {
            EngineError::Http("OAuth2 credential is missing 'tokenUrl' / 'accessTokenUrl'".into())
        })?;
        let refresh_token = binding.refresh_token.as_deref().ok_or_else(|| {
            EngineError::Http("OAuth2 credential is missing 'refresh_token'".into())
        })?;
        if refresh_token.is_empty() {
            return Err(EngineError::Http(
                "OAuth2 credential has empty 'refresh_token'".into(),
            ));
        }

        // Track existing secrets so they stay redacted even after credential mutation
        self.remember_secret(&binding.access_token);
        self.remember_secret(refresh_token);
        self.remember_secret(&binding.client_secret);

        let mut form_pairs = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token.to_string()),
        ];
        if !binding.client_id.is_empty() {
            form_pairs.push(("client_id", binding.client_id.clone()));
        }
        if !binding.client_secret.is_empty() {
            form_pairs.push(("client_secret", binding.client_secret.clone()));
        }
        if let Some(ref sc) = binding.scope {
            if !sc.is_empty() {
                form_pairs.push(("scope", sc.clone()));
            }
        }
        let body = form_pairs
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let mut headers = BTreeMap::new();
        headers.insert(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        );
        headers.insert("Accept".to_string(), "application/json".to_string());

        let spec = HttpRequestSpec {
            method: "POST".to_string(),
            url: token_url.to_string(),
            headers,
            query: BTreeMap::new(),
            body: Some(body),
            body_json: None,
            timeout_ms: 10_000,
        };

        let resp = execute_http_request_with_policy(&spec, security_policy)?;
        if resp.status >= 400 {
            let err_code = resp
                .body_json
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("token_refresh_failed");
            return Err(EngineError::Http(format!(
                "OAuth2 token refresh failed with status {} ({})",
                resp.status, err_code
            )));
        }

        let new_access = resp
            .body_json
            .get("access_token")
            .or_else(|| resp.body_json.get("accessToken"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                EngineError::Http("OAuth2 refresh response missing 'access_token'".into())
            })?
            .to_string();

        let rotated_refresh_opt = resp
            .body_json
            .get("refresh_token")
            .or_else(|| resp.body_json.get("refreshToken"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from);

        let new_token_type = resp
            .body_json
            .get("token_type")
            .or_else(|| resp.body_json.get("tokenType"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(binding.token_type.as_str())
            .to_string();

        let expires_in = resp.body_json.get("expires_in").and_then(Value::as_u64);

        // Track newly issued secrets for strict zero-leak redaction across logs/history/debugger
        self.remember_secret(&new_access);
        if let Some(ref rt) = rotated_refresh_opt {
            self.remember_secret(rt);
        }

        // Mutate credential payload preserving all other fields
        let mut updated_record = binding.record.clone();
        let mut data_map = updated_record.data.as_object().cloned().unwrap_or_default();
        data_map.insert(
            "access_token".to_string(),
            Value::String(new_access.clone()),
        );
        if data_map.contains_key("accessToken") {
            data_map.insert("accessToken".to_string(), Value::String(new_access.clone()));
        }
        let rotated_refresh_token = if let Some(ref new_rt) = rotated_refresh_opt {
            data_map.insert("refresh_token".to_string(), Value::String(new_rt.clone()));
            if data_map.contains_key("refreshToken") {
                data_map.insert("refreshToken".to_string(), Value::String(new_rt.clone()));
            }
            true
        } else {
            false
        };
        data_map.insert(
            "token_type".to_string(),
            Value::String(new_token_type.clone()),
        );
        if let Some(exp) = expires_in {
            let expires_at = Utc::now().timestamp().saturating_add(exp as i64);
            data_map.insert("expires_in".to_string(), Value::from(exp));
            data_map.insert("expires_at".to_string(), Value::from(expires_at));
        }
        if let Some(Value::Object(mut nested)) = data_map.get("oauthTokenData").cloned() {
            nested.insert(
                "access_token".to_string(),
                Value::String(new_access.clone()),
            );
            if let Some(ref new_rt) = rotated_refresh_opt {
                nested.insert("refresh_token".to_string(), Value::String(new_rt.clone()));
            }
            data_map.insert("oauthTokenData".to_string(), Value::Object(nested));
        }
        updated_record.data = Value::Object(data_map);

        // Update in-memory credential store (under id, name, and lookup key)
        if let Ok(mut guard) = self.credentials.lock() {
            guard.insert(binding.lookup_key.clone(), updated_record.clone());
            if !updated_record.id.is_empty() {
                guard.insert(updated_record.id.clone(), updated_record.clone());
            }
            if !updated_record.name.is_empty() {
                guard.insert(updated_record.name.clone(), updated_record.clone());
            }
        }

        // Persist encrypted to SQLite when configured
        let persisted_to_sqlite =
            if let (Some(ref db), Some(ref cipher)) = (&self.db_path, &self.cipher) {
                let storage = Storage::open(db)?;
                storage.save_credential_for_tenant(
                    &self.tenant_id,
                    cipher,
                    &updated_record.id,
                    &updated_record.name,
                    &updated_record.cred_type,
                    &updated_record.data,
                )?;
                true
            } else {
                false
            };

        let auth_header_val = format!("{new_token_type} {new_access}");
        Ok((
            auth_header_val,
            OAuth2RefreshResult {
                credential_id: updated_record.id,
                token_type: new_token_type,
                rotated_refresh_token,
                persisted_to_sqlite,
                expires_in,
            },
        ))
    }

    fn remember_secret(&self, secret: &str) {
        if secret.len() >= 4 {
            if let Ok(mut guard) = self.extra_secrets.lock() {
                if !guard.iter().any(|s| s == secret) {
                    guard.push(secret.to_string());
                }
            }
        }
    }
}

/// Checks whether a credential type or payload represents an OAuth2 credential.
pub fn is_oauth2_cred_type(cred_type: &str, data: &Value) -> bool {
    let lower = cred_type.to_ascii_lowercase();
    if lower.contains("oauth2") || lower == "oauth" {
        return true;
    }
    data.get("refresh_token").is_some()
        || data.get("refreshToken").is_some()
        || data.get("oauthTokenData").is_some()
}

fn extract_oauth_field(data: &Value, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(s) = data.get(k).and_then(Value::as_str) {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    if let Some(nested) = data.get("oauthTokenData") {
        for &k in keys {
            if let Some(s) = nested.get(k).and_then(Value::as_str) {
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}
