use crate::error::EngineError;
use crate::server::{RegisteredWebhook, TenantRole};
use crate::storage::{
    CredentialSummary, DeadLetterRecord, ExecutionLogRecord, StoredWorkflowRecord, TagRecord,
    DEFAULT_TENANT_ID,
};
use crate::workflow::Workflow;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Default page size for n8n Public REST API v1 cursor pagination.
pub const DEFAULT_API_V1_LIMIT: usize = 100;
/// Maximum allowed page size for n8n Public REST API v1 cursor pagination.
pub const MAX_API_V1_LIMIT: usize = 250;

pub const SCOPE_WORKFLOW_READ: &str = "workflow:read";
pub const SCOPE_WORKFLOW_WRITE: &str = "workflow:write";
pub const SCOPE_EXECUTION_READ: &str = "execution:read";
pub const SCOPE_EXECUTION_WRITE: &str = "execution:write";
pub const SCOPE_CREDENTIAL_READ: &str = "credential:read";
pub const SCOPE_CREDENTIAL_WRITE: &str = "credential:write";
pub const SCOPE_TAG_READ: &str = "tag:read";
pub const SCOPE_TAG_WRITE: &str = "tag:write";
pub const SCOPE_AUDIT_READ: &str = "audit:read";
pub const SCOPE_DLQ_READ: &str = "dlq:read";
pub const SCOPE_DLQ_WRITE: &str = "dlq:write";
pub const SCOPE_USAGE_READ: &str = "usage:read";

/// Scoped API key compatible with `X-N8N-API-KEY` header authentication.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiKeySpec {
    pub key: String,
    #[serde(default = "default_api_tenant")]
    pub tenant_id: String,
    #[serde(default = "default_api_role")]
    pub role: TenantRole,
    #[serde(default = "default_api_subject")]
    pub subject: String,
    /// Optional explicit scope allowlist (e.g. `["workflow:read", "tag:write"]`).
    /// Empty means scopes are inferred from `role`.
    #[serde(default)]
    pub scopes: Vec<String>,
}

fn default_api_tenant() -> String {
    DEFAULT_TENANT_ID.to_string()
}

fn default_api_role() -> TenantRole {
    TenantRole::Admin
}

fn default_api_subject() -> String {
    "n8n-api-key".to_string()
}

/// Checks whether a caller with `role` and optional explicit `scopes` is authorized
/// for `required_scope`.
pub fn authorize_scope(
    role: TenantRole,
    scopes: &BTreeSet<String>,
    required_scope: &str,
) -> Result<(), (u16, String)> {
    let role_ok = match required_scope {
        SCOPE_WORKFLOW_READ
        | SCOPE_EXECUTION_READ
        | SCOPE_CREDENTIAL_READ
        | SCOPE_TAG_READ
        | SCOPE_DLQ_READ
        | SCOPE_USAGE_READ => role.can_read(),
        SCOPE_EXECUTION_WRITE => role.can_execute(),
        SCOPE_AUDIT_READ => role.can_write() || scopes.contains(SCOPE_AUDIT_READ),
        SCOPE_WORKFLOW_WRITE | SCOPE_CREDENTIAL_WRITE | SCOPE_TAG_WRITE | SCOPE_DLQ_WRITE => {
            role.can_write()
        }
        _ => role.is_admin(),
    };
    if !role_ok {
        return Err((
            403,
            format!("Forbidden: role does not allow '{required_scope}'"),
        ));
    }
    if !scopes.is_empty() && !scopes.contains("*") && !scopes.contains(required_scope) {
        return Err((
            403,
            format!("Forbidden: API key missing required scope '{required_scope}'"),
        ));
    }
    Ok(())
}

/// Standard n8n Public REST API v1 paginated collection envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CursorPage<T> {
    pub data: Vec<T>,
    #[serde(rename = "nextCursor")]
    pub next_cursor: Option<String>,
}

/// Encodes a deterministic opaque cursor token (`base64url("v1:<offset>")`).
pub fn encode_cursor(offset: usize) -> String {
    let raw = format!("v1:{offset}");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes())
}

/// Decodes and validates an opaque cursor token.
pub fn decode_cursor(cursor: &str) -> Result<usize, EngineError> {
    let trimmed = cursor.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(EngineError::InvalidInput(
            "invalid pagination cursor".into(),
        ));
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| EngineError::InvalidInput("invalid pagination cursor encoding".into()))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| EngineError::InvalidInput("invalid pagination cursor utf8".into()))?;
    let num_str = text
        .strip_prefix("v1:")
        .ok_or_else(|| EngineError::InvalidInput("invalid pagination cursor version".into()))?;
    num_str
        .parse::<usize>()
        .map_err(|_| EngineError::InvalidInput("invalid pagination cursor offset".into()))
}

/// Applies cursor pagination (`limit`, `cursor`, `nextCursor`) over a deterministically ordered slice.
pub fn paginate_items<T>(
    items: Vec<T>,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> Result<CursorPage<T>, EngineError> {
    if let Some(0) = limit {
        return Err(EngineError::InvalidInput(
            "query parameter 'limit' must be >= 1".into(),
        ));
    }
    let eff_limit = limit
        .unwrap_or(DEFAULT_API_V1_LIMIT)
        .clamp(1, MAX_API_V1_LIMIT);
    let offset = match cursor {
        Some(c) if !c.trim().is_empty() => decode_cursor(c)?,
        _ => 0,
    };
    let total = items.len();
    if offset >= total {
        return Ok(CursorPage {
            data: Vec::new(),
            next_cursor: None,
        });
    }
    let end = offset.saturating_add(eff_limit).min(total);
    let page_items: Vec<T> = items.into_iter().skip(offset).take(end - offset).collect();
    let next_cursor = if end < total {
        Some(encode_cursor(end))
    } else {
        None
    };
    Ok(CursorPage {
        data: page_items,
        next_cursor,
    })
}

/// Parses optional `limit` query parameter, rejecting non-numeric or zero values.
pub fn parse_limit_param(query: &BTreeMap<String, String>) -> Result<Option<usize>, EngineError> {
    let Some(raw) = query.get("limit") else {
        return Ok(None);
    };
    let parsed = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| EngineError::InvalidInput(format!("invalid 'limit' parameter '{raw}'")))?;
    if parsed == 0 {
        return Err(EngineError::InvalidInput(
            "query parameter 'limit' must be >= 1".into(),
        ));
    }
    Ok(Some(parsed))
}

/// Formats a workflow in n8n Public REST API v1 shape while retaining backward-compatible fields.
pub fn format_workflow_v1(
    id: &str,
    wf: &Workflow,
    tags: &[TagRecord],
    webhooks: &[&RegisteredWebhook],
    updated_at: Option<&str>,
) -> Value {
    let ts = updated_at.unwrap_or("");
    json!({
        "id": id,
        "name": wf.name,
        "active": wf.active,
        "nodes": wf.nodes,
        "connections": wf.connections,
        "settings": wf.settings,
        "pinData": wf.pin_data,
        "staticData": wf.static_data,
        "tags": tags,
        "createdAt": ts,
        "updatedAt": ts,
        "nodeCount": wf.nodes.len(),
        "webhooks": webhooks,
    })
}

/// Formats a credential summary in n8n Public REST API v1 shape (strictly secret-free).
pub fn format_credential_summary_v1(summary: &CredentialSummary) -> Value {
    json!({
        "id": summary.id,
        "name": summary.name,
        "type": summary.cred_type,
        "cred_type": summary.cred_type,
        "createdAt": summary.created_at,
        "updatedAt": summary.updated_at,
        "created_at": summary.created_at,
        "updated_at": summary.updated_at,
    })
}

/// Formats an execution log record in n8n Public REST API v1 shape while preserving existing keys.
pub fn format_execution_v1(rec: &ExecutionLogRecord, include_data: bool) -> Value {
    let finished = rec.status == "success" || rec.status == "error" || rec.status == "canceled";
    let mut obj = json!({
        "id": rec.id,
        "workflowId": rec.workflow_id,
        "workflow_id": rec.workflow_id,
        "workflowName": rec.workflow_name,
        "workflow_name": rec.workflow_name,
        "mode": rec.trigger_type,
        "trigger_type": rec.trigger_type,
        "status": rec.status,
        "finished": finished,
        "startedAt": rec.started_at,
        "started_at": rec.started_at,
        "stoppedAt": rec.finished_at,
        "finished_at": rec.finished_at,
        "duration_us": rec.duration_us,
        "retryOf": rec.parent_execution_id,
        "parent_execution_id": rec.parent_execution_id,
        "failed_node": rec.failed_node,
        "error_message": rec.error_message,
    });
    if include_data {
        if let Some(map) = obj.as_object_mut() {
            map.insert("node_outputs".to_string(), rec.node_outputs.clone());
            map.insert("trace".to_string(), rec.trace.clone());
            map.insert("errors".to_string(), rec.errors.clone());
            map.insert(
                "data".to_string(),
                json!({
                    "resultData": {
                        "runData": rec.node_outputs,
                        "error": rec.error_message,
                    }
                }),
            );
        }
    }
    obj
}

// ============================================================================
// Live Security & Risk Audit Report (`POST /api/v1/audit`)
// ============================================================================

/// Options accepted by `POST /api/v1/audit`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditAdditionalOptions {
    #[serde(rename = "daysAbandonedWorkflow", default = "default_abandoned_days")]
    pub days_abandoned_workflow: u64,
    #[serde(default)]
    pub categories: Vec<String>,
}

fn default_abandoned_days() -> u64 {
    90
}

impl Default for AuditAdditionalOptions {
    fn default() -> Self {
        Self {
            days_abandoned_workflow: default_abandoned_days(),
            categories: Vec::new(),
        }
    }
}

/// Request body for `POST /api/v1/audit`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRequest {
    #[serde(rename = "additionalOptions", default)]
    pub additional_options: AuditAdditionalOptions,
}

/// Single deterministic audit finding (never contains secret values).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    pub kind: String,
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub detail: String,
}

/// Grouped findings section matching n8n Public API v1 audit report structure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSection {
    pub title: String,
    pub description: String,
    pub recommendation: String,
    pub location: Vec<AuditFinding>,
}

/// Risk category report matching n8n Public API v1 audit response format.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditCategoryReport {
    pub risk: String,
    pub sections: Vec<AuditSection>,
}

/// Machine-readable summary counts for the live security/risk audit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSummary {
    #[serde(rename = "tenantId")]
    pub tenant_id: String,
    #[serde(rename = "totalFindings")]
    pub total_findings: usize,
    #[serde(rename = "unauthenticatedWebhooks")]
    pub unauthenticated_webhooks: usize,
    #[serde(rename = "unusedCredentials")]
    pub unused_credentials: usize,
    #[serde(rename = "missingCredentials")]
    pub missing_credentials: usize,
    #[serde(rename = "staleExecutions")]
    pub stale_executions: usize,
    #[serde(rename = "failedExecutions")]
    pub failed_executions: usize,
    #[serde(rename = "pendingDlqEntries")]
    pub pending_dlq_entries: usize,
    #[serde(rename = "workflowsWithoutErrorHandler")]
    pub workflows_without_error_handler: usize,
    #[serde(rename = "abandonedWorkflows")]
    pub abandoned_workflows: usize,
    #[serde(rename = "encryptionConfigured")]
    pub encryption_configured: bool,
}

/// Builds a live, tenant-scoped n8n Public API v1 security/risk audit JSON report.
/// Strictly operates on non-secret metadata (never reads or emits credential plaintext).
#[allow(clippy::too_many_arguments)]
pub fn build_live_audit_report(
    tenant_id: &str,
    workflows: &BTreeMap<String, Workflow>,
    stored_workflows: &[StoredWorkflowRecord],
    credential_summaries: &[CredentialSummary],
    executions: &[ExecutionLogRecord],
    dlq_entries: &[DeadLetterRecord],
    has_encryption_key: bool,
    options: &AuditAdditionalOptions,
    now_utc: DateTime<Utc>,
) -> Value {
    let filter_cats: BTreeSet<String> = options
        .categories
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    let include_cat = |cat: &str| filter_cats.is_empty() || filter_cats.contains(cat);

    // Index known credentials by id and name (non-secret metadata only)
    let known_cred_ids: BTreeSet<&str> =
        credential_summaries.iter().map(|c| c.id.as_str()).collect();
    let known_cred_names: BTreeSet<&str> = credential_summaries
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    let mut referenced_creds: BTreeSet<String> = BTreeSet::new();

    let mut unauth_webhooks: Vec<AuditFinding> = Vec::new();
    let mut missing_creds: Vec<AuditFinding> = Vec::new();
    let mut no_error_handler: Vec<AuditFinding> = Vec::new();
    let mut abandoned_workflows: Vec<AuditFinding> = Vec::new();

    let updated_by_id: BTreeMap<&str, &str> = stored_workflows
        .iter()
        .map(|r| (r.id.as_str(), r.updated_at.as_str()))
        .collect();
    let abandon_cutoff =
        now_utc - Duration::days(options.days_abandoned_workflow.min(36_500) as i64);

    for (wf_id, wf) in workflows {
        let mut has_error_workflow = wf
            .settings
            .error_workflow
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);

        for node in &wf.nodes {
            if node.node_type == "n8n-nodes-base.errorTrigger" {
                has_error_workflow = true;
            }
            if node.node_type == "n8n-nodes-base.webhook" && !node.disabled {
                let auth = node
                    .parameters
                    .get("authentication")
                    .and_then(Value::as_str)
                    .unwrap_or("none")
                    .trim()
                    .to_ascii_lowercase();
                if auth.is_empty() || auth == "none" {
                    let path = node
                        .parameters
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or(&node.name);
                    unauth_webhooks.push(AuditFinding {
                        kind: "node".to_string(),
                        id: wf_id.clone(),
                        name: wf.name.clone(),
                        node: Some(node.name.clone()),
                        detail: format!(
                            "Webhook node '{}' on path '/webhook/{}' has authentication='none'",
                            node.name,
                            path.trim_matches('/')
                        ),
                    });
                }
            }

            if let Some(creds_obj) = node.credentials.as_ref().and_then(Value::as_object) {
                for (_cred_type, ref_val) in creds_obj {
                    let ref_id = ref_val
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let ref_name = ref_val
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(id) = ref_id {
                        referenced_creds.insert(id.to_string());
                    }
                    if let Some(nm) = ref_name {
                        referenced_creds.insert(nm.to_string());
                    }
                    let id_found = ref_id
                        .map(|id| known_cred_ids.contains(id))
                        .unwrap_or(false);
                    let name_found = ref_name
                        .map(|nm| known_cred_names.contains(nm))
                        .unwrap_or(false);
                    if (ref_id.is_some() || ref_name.is_some()) && !id_found && !name_found {
                        let label = ref_id.or(ref_name).unwrap_or("unknown");
                        missing_creds.push(AuditFinding {
                            kind: "credential_ref".to_string(),
                            id: wf_id.clone(),
                            name: wf.name.clone(),
                            node: Some(node.name.clone()),
                            detail: format!(
                                "Node '{}' references missing credential '{}'",
                                node.name, label
                            ),
                        });
                    }
                }
            }
        }

        if !has_error_workflow && wf.active {
            no_error_handler.push(AuditFinding {
                kind: "workflow".to_string(),
                id: wf_id.clone(),
                name: wf.name.clone(),
                node: None,
                detail: "Active workflow does not configure settings.errorWorkflow".to_string(),
            });
        }

        if !wf.active {
            let stale_ts = updated_by_id
                .get(wf_id.as_str())
                .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                .map(|dt| dt.with_timezone(&Utc) <= abandon_cutoff)
                .unwrap_or(false);
            if stale_ts || options.days_abandoned_workflow == 0 {
                abandoned_workflows.push(AuditFinding {
                    kind: "workflow".to_string(),
                    id: wf_id.clone(),
                    name: wf.name.clone(),
                    node: None,
                    detail: "Inactive workflow exceeds abandoned workflow window".to_string(),
                });
            }
        }
    }

    let mut unused_creds: Vec<AuditFinding> = Vec::new();
    for cred in credential_summaries {
        if !referenced_creds.contains(&cred.id) && !referenced_creds.contains(&cred.name) {
            unused_creds.push(AuditFinding {
                kind: "credential".to_string(),
                id: cred.id.clone(),
                name: cred.name.clone(),
                node: None,
                detail: format!(
                    "Credential '{}' (type '{}') is not referenced by any workflow",
                    cred.name, cred.cred_type
                ),
            });
        }
    }

    let stale_cutoff = now_utc - Duration::hours(1);
    let mut stale_execs: Vec<AuditFinding> = Vec::new();
    let mut failed_execs: Vec<AuditFinding> = Vec::new();
    for exec in executions {
        if exec.status == "error" {
            failed_execs.push(AuditFinding {
                kind: "execution".to_string(),
                id: exec.id.clone(),
                name: exec.workflow_name.clone(),
                node: exec.failed_node.clone(),
                detail: format!(
                    "Execution failed in workflow '{}' (status={})",
                    exec.workflow_id, exec.status
                ),
            });
        } else if exec.status == "running" || exec.status == "waiting" || exec.status == "queued" {
            let is_old = DateTime::parse_from_rfc3339(&exec.started_at)
                .map(|dt| dt.with_timezone(&Utc) <= stale_cutoff)
                .unwrap_or(true);
            if is_old || exec.status == "waiting" {
                stale_execs.push(AuditFinding {
                    kind: "execution".to_string(),
                    id: exec.id.clone(),
                    name: exec.workflow_name.clone(),
                    node: exec.failed_node.clone(),
                    detail: format!(
                        "Execution '{}' remains in '{}' state since {}",
                        exec.id, exec.status, exec.started_at
                    ),
                });
            }
        }
    }

    let mut pending_dlq: Vec<AuditFinding> = Vec::new();
    for entry in dlq_entries {
        if entry.status == "pending" || entry.status == "replay_failed" {
            pending_dlq.push(AuditFinding {
                kind: "dlq".to_string(),
                id: entry.id.clone(),
                name: entry.workflow_name.clone(),
                node: entry.failed_node.clone(),
                detail: format!(
                    "Unresolved DLQ entry (status='{}', replay_count={})",
                    entry.status, entry.replay_count
                ),
            });
        }
    }

    let mut cred_sections = Vec::new();
    if !unused_creds.is_empty() {
        cred_sections.push(AuditSection {
            title: "Credentials not used in a workflow".to_string(),
            description: "Stored credentials not referenced by any workflow in this tenant."
                .to_string(),
            recommendation: "Review and delete unused credentials to minimize blast radius."
                .to_string(),
            location: unused_creds.clone(),
        });
    }
    if !missing_creds.is_empty() {
        cred_sections.push(AuditSection {
            title: "Missing credentials referenced by workflows".to_string(),
            description:
                "Workflow nodes reference credential IDs/names not found in encrypted storage."
                    .to_string(),
            recommendation: "Create the missing credentials or update node credential bindings."
                .to_string(),
            location: missing_creds.clone(),
        });
    }

    let mut node_sections = Vec::new();
    if !unauth_webhooks.is_empty() {
        node_sections.push(AuditSection {
            title: "Unauthenticated webhook triggers".to_string(),
            description:
                "Webhook nodes accept unauthenticated HTTP traffic (authentication='none')."
                    .to_string(),
            recommendation:
                "Enable hmacAuth, headerAuth, basicAuth, or provider signature verification."
                    .to_string(),
            location: unauth_webhooks.clone(),
        });
    }

    let mut instance_sections = Vec::new();
    if !has_encryption_key {
        instance_sections.push(AuditSection {
            title: "Encryption key not configured".to_string(),
            description: "Server is running without an explicit N8N_ENCRYPTION_KEY.".to_string(),
            recommendation:
                "Configure N8N_ENCRYPTION_KEY to enable AES-256-GCM encrypted credentials."
                    .to_string(),
            location: vec![AuditFinding {
                kind: "instance".to_string(),
                id: tenant_id.to_string(),
                name: "server".to_string(),
                node: None,
                detail: "Missing N8N_ENCRYPTION_KEY".to_string(),
            }],
        });
    }
    if !no_error_handler.is_empty() {
        instance_sections.push(AuditSection {
            title: "Active workflows without errorWorkflow".to_string(),
            description: "Active workflows have no configured settings.errorWorkflow handler."
                .to_string(),
            recommendation: "Attach a dedicated errorWorkflow or monitor the Dead-Letter Queue."
                .to_string(),
            location: no_error_handler.clone(),
        });
    }
    if !abandoned_workflows.is_empty() {
        instance_sections.push(AuditSection {
            title: "Abandoned inactive workflows".to_string(),
            description:
                "Inactive workflows have not been updated within the audit retention window."
                    .to_string(),
            recommendation: "Archive or remove obsolete workflows.".to_string(),
            location: abandoned_workflows.clone(),
        });
    }

    let mut db_sections = Vec::new();
    if !stale_execs.is_empty() {
        db_sections.push(AuditSection {
            title: "Stale in-flight or waiting executions".to_string(),
            description: "Executions remain in running/waiting/queued state.".to_string(),
            recommendation: "Inspect, cancel, or resume stale executions.".to_string(),
            location: stale_execs.clone(),
        });
    }
    if !failed_execs.is_empty() {
        db_sections.push(AuditSection {
            title: "Failed executions".to_string(),
            description: "Recent executions ended with error status.".to_string(),
            recommendation:
                "Review failure diagnostics and retry via POST /api/v1/executions/{id}/retry."
                    .to_string(),
            location: failed_execs.clone(),
        });
    }
    if !pending_dlq.is_empty() {
        db_sections.push(AuditSection {
            title: "Unresolved Dead-Letter Queue entries".to_string(),
            description: "Failed items are waiting in the persistent SQLite Dead-Letter Queue."
                .to_string(),
            recommendation:
                "Inspect with `n8n-rs dlq inspect` and replay once downstream is healthy."
                    .to_string(),
            location: pending_dlq.clone(),
        });
    }

    let total_findings = unused_creds.len()
        + missing_creds.len()
        + unauth_webhooks.len()
        + stale_execs.len()
        + failed_execs.len()
        + pending_dlq.len()
        + no_error_handler.len()
        + abandoned_workflows.len()
        + usize::from(!has_encryption_key);

    let summary = AuditSummary {
        tenant_id: tenant_id.to_string(),
        total_findings,
        unauthenticated_webhooks: unauth_webhooks.len(),
        unused_credentials: unused_creds.len(),
        missing_credentials: missing_creds.len(),
        stale_executions: stale_execs.len(),
        failed_executions: failed_execs.len(),
        pending_dlq_entries: pending_dlq.len(),
        workflows_without_error_handler: no_error_handler.len(),
        abandoned_workflows: abandoned_workflows.len(),
        encryption_configured: has_encryption_key,
    };

    let mut root = serde_json::Map::new();
    if include_cat("credentials") {
        root.insert(
            "Credentials Risk Report".to_string(),
            serde_json::to_value(AuditCategoryReport {
                risk: "credentials".to_string(),
                sections: cred_sections,
            })
            .unwrap_or(Value::Null),
        );
    }
    if include_cat("nodes") {
        root.insert(
            "Nodes Risk Report".to_string(),
            serde_json::to_value(AuditCategoryReport {
                risk: "nodes".to_string(),
                sections: node_sections,
            })
            .unwrap_or(Value::Null),
        );
    }
    if include_cat("instance") {
        root.insert(
            "Instance Risk Report".to_string(),
            serde_json::to_value(AuditCategoryReport {
                risk: "instance".to_string(),
                sections: instance_sections,
            })
            .unwrap_or(Value::Null),
        );
    }
    if include_cat("database") {
        root.insert(
            "Database Risk Report".to_string(),
            serde_json::to_value(AuditCategoryReport {
                risk: "database".to_string(),
                sections: db_sections,
            })
            .unwrap_or(Value::Null),
        );
    }
    root.insert(
        "summary".to_string(),
        serde_json::to_value(summary).unwrap_or(Value::Null),
    );
    Value::Object(root)
}
