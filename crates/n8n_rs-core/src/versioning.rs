use crate::error::EngineError;
use crate::nodes_ext::extract_schedule_cron;
use crate::workflow::{Workflow, WorkflowNode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Immutable persisted workflow revision stored in SQLite WAL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowRevisionRecord {
    pub id: i64,
    pub tenant_id: String,
    pub workflow_id: String,
    pub version: u64,
    pub sha256: String,
    pub workflow_name: String,
    pub active: bool,
    pub json: String,
    pub author: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_version: Option<u64>,
    pub is_rollback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_from_version: Option<u64>,
    pub created_at: String,
}

/// Immutable audit log entry recording every workflow save, deploy, or rollback.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkflowAuditRecord {
    pub id: i64,
    pub tenant_id: String,
    pub workflow_id: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_version: Option<u64>,
    pub to_version: u64,
    pub actor: String,
    pub reason: String,
    #[serde(default)]
    pub breaking_changes: Vec<BreakingChange>,
    pub created_at: String,
}

/// Category of breaking change flagged during semantic workflow diffing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BreakingChangeKind {
    TriggerRemoved,
    TriggerTypeChanged,
    TriggerDisabled,
    TriggerScheduleChanged,
    WebhookRemoved,
    WebhookPathChanged,
    WebhookMethodChanged,
    WebhookAuthChanged,
    CredentialRemoved,
    CredentialChanged,
}

/// A flagged breaking change between two workflow revisions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BreakingChange {
    pub kind: BreakingChangeKind,
    pub node_name: String,
    pub field: String,
    pub before: Value,
    pub after: Value,
    pub description: String,
}

/// Compact summary of an added or removed node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeSummary {
    pub name: String,
    pub node_type: String,
    pub disabled: bool,
}

/// Parameter or setting change along a dot-delimited JSON path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParamChange {
    pub path: String,
    pub before: Value,
    pub after: Value,
}

/// Credential binding change on a node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CredentialChange {
    pub cred_type: String,
    pub before: Value,
    pub after: Value,
}

/// Semantic diff for a node that exists in both revisions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeDiff {
    pub node_name: String,
    pub old_type: String,
    pub new_type: String,
    pub type_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_changed: Option<(bool, bool)>,
    #[serde(default)]
    pub parameter_changes: Vec<ParamChange>,
    #[serde(default)]
    pub credential_changes: Vec<CredentialChange>,
}

/// Deterministic edge representation in the workflow connection graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct EdgeSpec {
    pub from_node: String,
    pub branch_index: usize,
    pub to_node: String,
    pub input_index: usize,
}

/// Full deterministic semantic diff between two [`Workflow`] revisions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkflowDiff {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_name_changed: Option<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_changed: Option<(bool, bool)>,
    pub nodes_added: Vec<NodeSummary>,
    pub nodes_removed: Vec<NodeSummary>,
    pub nodes_modified: Vec<NodeDiff>,
    pub edges_added: Vec<EdgeSpec>,
    pub edges_removed: Vec<EdgeSpec>,
    pub settings_changes: Vec<ParamChange>,
    pub breaking_changes: Vec<BreakingChange>,
    pub has_breaking_changes: bool,
    pub is_empty: bool,
    pub summary: String,
}

/// Outcome returned by rolling back a workflow to an earlier immutable revision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkflowRollbackOutcome {
    pub tenant_id: String,
    pub workflow_id: String,
    pub previous_version: u64,
    pub target_version: u64,
    pub new_version: u64,
    pub sha256: String,
    pub actor: String,
    pub reason: String,
    pub diff: WorkflowDiff,
    pub created_at: String,
}

/// Canonicalizes a JSON value with lexicographically sorted object keys for deterministic hashing.
pub fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Computes a deterministic SHA-256 hex digest of a workflow's canonical JSON representation.
pub fn canonical_workflow_sha256(wf: &Workflow) -> Result<String, EngineError> {
    let val = serde_json::to_value(wf)
        .map_err(|e| EngineError::Storage(format!("failed converting workflow to JSON: {e}")))?;
    let canon = canonicalize_json(&val);
    let raw = serde_json::to_vec(&canon)
        .map_err(|e| EngineError::Storage(format!("failed serializing canonical workflow: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(&raw);
    Ok(hex::encode(hasher.finalize()))
}

/// Computes a deterministic semantic diff between `old_wf` and `new_wf`, explicitly flagging
/// credential, webhook, and trigger breaking changes.
pub fn compute_workflow_diff(old_wf: &Workflow, new_wf: &Workflow) -> WorkflowDiff {
    let workflow_name_changed = if old_wf.name != new_wf.name {
        Some((old_wf.name.clone(), new_wf.name.clone()))
    } else {
        None
    };
    let active_changed = if old_wf.active != new_wf.active {
        Some((old_wf.active, new_wf.active))
    } else {
        None
    };

    let old_nodes: BTreeMap<&str, &WorkflowNode> =
        old_wf.nodes.iter().map(|n| (n.name.as_str(), n)).collect();
    let new_nodes: BTreeMap<&str, &WorkflowNode> =
        new_wf.nodes.iter().map(|n| (n.name.as_str(), n)).collect();

    let mut nodes_added = Vec::new();
    let mut nodes_removed = Vec::new();
    let mut nodes_modified = Vec::new();
    let mut breaking_changes = Vec::new();

    for (name, new_n) in &new_nodes {
        if !old_nodes.contains_key(name) {
            nodes_added.push(NodeSummary {
                name: new_n.name.clone(),
                node_type: new_n.node_type.clone(),
                disabled: new_n.disabled,
            });
        }
    }

    for (name, old_n) in &old_nodes {
        if !new_nodes.contains_key(name) {
            nodes_removed.push(NodeSummary {
                name: old_n.name.clone(),
                node_type: old_n.node_type.clone(),
                disabled: old_n.disabled,
            });
            if old_n.node_type == "n8n-nodes-base.webhook" {
                let path = webhook_path_of(old_n);
                let method = webhook_method_of(old_n);
                breaking_changes.push(BreakingChange {
                    kind: BreakingChangeKind::WebhookRemoved,
                    node_name: old_n.name.clone(),
                    field: "node".to_string(),
                    before: Value::String(format!("{method} /webhook/{path}")),
                    after: Value::Null,
                    description: format!(
                        "webhook trigger '{}' ({method} /webhook/{path}) was removed",
                        old_n.name
                    ),
                });
            } else if old_n.is_trigger() {
                breaking_changes.push(BreakingChange {
                    kind: BreakingChangeKind::TriggerRemoved,
                    node_name: old_n.name.clone(),
                    field: "node".to_string(),
                    before: Value::String(old_n.node_type.clone()),
                    after: Value::Null,
                    description: format!(
                        "trigger node '{}' ({}) was removed",
                        old_n.name, old_n.node_type
                    ),
                });
            }
            if let Some(creds) = old_n.credentials.as_ref().and_then(Value::as_object) {
                for (ctype, cval) in creds {
                    breaking_changes.push(BreakingChange {
                        kind: BreakingChangeKind::CredentialRemoved,
                        node_name: old_n.name.clone(),
                        field: format!("credentials.{ctype}"),
                        before: canonicalize_json(cval),
                        after: Value::Null,
                        description: format!(
                            "credential binding '{ctype}' on removed node '{}' was removed",
                            old_n.name
                        ),
                    });
                }
            }
        }
    }

    for (name, old_n) in &old_nodes {
        let Some(new_n) = new_nodes.get(name) else {
            continue;
        };

        let type_changed = old_n.node_type != new_n.node_type;
        let disabled_changed = if old_n.disabled != new_n.disabled {
            Some((old_n.disabled, new_n.disabled))
        } else {
            None
        };

        let mut parameter_changes = Vec::new();
        diff_json_values(
            "",
            &old_n.parameters,
            &new_n.parameters,
            &mut parameter_changes,
        );

        let credential_changes =
            diff_credentials(old_n.credentials.as_ref(), new_n.credentials.as_ref());

        // Breaking change checks for modified nodes
        if type_changed && (old_n.is_trigger() || new_n.is_trigger()) {
            breaking_changes.push(BreakingChange {
                kind: BreakingChangeKind::TriggerTypeChanged,
                node_name: old_n.name.clone(),
                field: "type".to_string(),
                before: Value::String(old_n.node_type.clone()),
                after: Value::String(new_n.node_type.clone()),
                description: format!(
                    "trigger node '{}' changed type from '{}' to '{}'",
                    old_n.name, old_n.node_type, new_n.node_type
                ),
            });
        }

        if !old_n.disabled && new_n.disabled && old_n.is_trigger() {
            breaking_changes.push(BreakingChange {
                kind: BreakingChangeKind::TriggerDisabled,
                node_name: old_n.name.clone(),
                field: "disabled".to_string(),
                before: Value::Bool(false),
                after: Value::Bool(true),
                description: format!("trigger node '{}' was disabled", old_n.name),
            });
        }

        if old_n.node_type == "n8n-nodes-base.webhook"
            && new_n.node_type == "n8n-nodes-base.webhook"
        {
            let old_path = webhook_path_of(old_n);
            let new_path = webhook_path_of(new_n);
            if old_path != new_path {
                breaking_changes.push(BreakingChange {
                    kind: BreakingChangeKind::WebhookPathChanged,
                    node_name: old_n.name.clone(),
                    field: "parameters.path".to_string(),
                    before: Value::String(old_path.clone()),
                    after: Value::String(new_path.clone()),
                    description: format!(
                        "webhook '{}' path changed from '/webhook/{old_path}' to '/webhook/{new_path}'",
                        old_n.name
                    ),
                });
            }
            let old_method = webhook_method_of(old_n);
            let new_method = webhook_method_of(new_n);
            if old_method != new_method {
                breaking_changes.push(BreakingChange {
                    kind: BreakingChangeKind::WebhookMethodChanged,
                    node_name: old_n.name.clone(),
                    field: "parameters.httpMethod".to_string(),
                    before: Value::String(old_method.clone()),
                    after: Value::String(new_method.clone()),
                    description: format!(
                        "webhook '{}' HTTP method changed from '{old_method}' to '{new_method}'",
                        old_n.name
                    ),
                });
            }
            let old_auth = webhook_auth_of(old_n);
            let new_auth = webhook_auth_of(new_n);
            if old_auth != new_auth {
                breaking_changes.push(BreakingChange {
                    kind: BreakingChangeKind::WebhookAuthChanged,
                    node_name: old_n.name.clone(),
                    field: "parameters.authentication".to_string(),
                    before: Value::String(old_auth.clone()),
                    after: Value::String(new_auth.clone()),
                    description: format!(
                        "webhook '{}' authentication mode changed from '{old_auth}' to '{new_auth}'",
                        old_n.name
                    ),
                });
            }
        }

        if old_n.node_type == "n8n-nodes-base.scheduleTrigger"
            && new_n.node_type == "n8n-nodes-base.scheduleTrigger"
        {
            let old_cron = extract_schedule_cron(&old_n.parameters);
            let new_cron = extract_schedule_cron(&new_n.parameters);
            if old_cron != new_cron {
                breaking_changes.push(BreakingChange {
                    kind: BreakingChangeKind::TriggerScheduleChanged,
                    node_name: old_n.name.clone(),
                    field: "parameters.cronExpression".to_string(),
                    before: old_cron.clone().map(Value::String).unwrap_or(Value::Null),
                    after: new_cron.clone().map(Value::String).unwrap_or(Value::Null),
                    description: format!(
                        "schedule trigger '{}' cron changed from '{}' to '{}'",
                        old_n.name,
                        old_cron.as_deref().unwrap_or("<none>"),
                        new_cron.as_deref().unwrap_or("<none>")
                    ),
                });
            }
        }

        for cc in &credential_changes {
            let (kind, desc) = if cc.after.is_null() {
                (
                    BreakingChangeKind::CredentialRemoved,
                    format!(
                        "credential '{}' removed from node '{}'",
                        cc.cred_type, old_n.name
                    ),
                )
            } else {
                (
                    BreakingChangeKind::CredentialChanged,
                    format!(
                        "credential '{}' changed on node '{}'",
                        cc.cred_type, old_n.name
                    ),
                )
            };
            breaking_changes.push(BreakingChange {
                kind,
                node_name: old_n.name.clone(),
                field: format!("credentials.{}", cc.cred_type),
                before: cc.before.clone(),
                after: cc.after.clone(),
                description: desc,
            });
        }

        if type_changed
            || disabled_changed.is_some()
            || !parameter_changes.is_empty()
            || !credential_changes.is_empty()
        {
            nodes_modified.push(NodeDiff {
                node_name: old_n.name.clone(),
                old_type: old_n.node_type.clone(),
                new_type: new_n.node_type.clone(),
                type_changed,
                disabled_changed,
                parameter_changes,
                credential_changes,
            });
        }
    }

    let old_edges = extract_edges(old_wf);
    let new_edges = extract_edges(new_wf);
    let edges_added: Vec<EdgeSpec> = new_edges.difference(&old_edges).cloned().collect();
    let edges_removed: Vec<EdgeSpec> = old_edges.difference(&new_edges).cloned().collect();

    let mut settings_changes = Vec::new();
    let old_settings = serde_json::to_value(&old_wf.settings).unwrap_or(Value::Null);
    let new_settings = serde_json::to_value(&new_wf.settings).unwrap_or(Value::Null);
    diff_json_values(
        "settings",
        &old_settings,
        &new_settings,
        &mut settings_changes,
    );

    let has_breaking_changes = !breaking_changes.is_empty();
    let is_empty = workflow_name_changed.is_none()
        && active_changed.is_none()
        && nodes_added.is_empty()
        && nodes_removed.is_empty()
        && nodes_modified.is_empty()
        && edges_added.is_empty()
        && edges_removed.is_empty()
        && settings_changes.is_empty();

    let summary = if is_empty {
        "no changes".to_string()
    } else {
        format!(
            "+{} -{} ~{} node(s), +{} -{} edge(s), {} setting change(s), {} breaking change(s)",
            nodes_added.len(),
            nodes_removed.len(),
            nodes_modified.len(),
            edges_added.len(),
            edges_removed.len(),
            settings_changes.len(),
            breaking_changes.len()
        )
    };

    WorkflowDiff {
        from_version: None,
        to_version: None,
        workflow_name_changed,
        active_changed,
        nodes_added,
        nodes_removed,
        nodes_modified,
        edges_added,
        edges_removed,
        settings_changes,
        breaking_changes,
        has_breaking_changes,
        is_empty,
        summary,
    }
}

fn webhook_path_of(node: &WorkflowNode) -> String {
    node.parameters
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or(&node.name)
        .trim()
        .trim_matches('/')
        .to_string()
}

fn webhook_method_of(node: &WorkflowNode) -> String {
    node.parameters
        .get("httpMethod")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .trim()
        .to_ascii_uppercase()
}

fn webhook_auth_of(node: &WorkflowNode) -> String {
    node.parameters
        .get("authentication")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .trim()
        .to_string()
}

fn extract_edges(wf: &Workflow) -> BTreeSet<EdgeSpec> {
    let mut set = BTreeSet::new();
    for (src, conns) in &wf.connections {
        for (branch_idx, targets_opt) in conns.main.iter().enumerate() {
            if let Some(targets) = targets_opt {
                for t in targets {
                    set.insert(EdgeSpec {
                        from_node: src.clone(),
                        branch_index: branch_idx,
                        to_node: t.node.clone(),
                        input_index: t.index,
                    });
                }
            }
        }
    }
    set
}

fn diff_credentials(old_c: Option<&Value>, new_c: Option<&Value>) -> Vec<CredentialChange> {
    let mut old_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut new_map: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(Value::Object(m)) = old_c {
        for (k, v) in m {
            old_map.insert(k.clone(), canonicalize_json(v));
        }
    }
    if let Some(Value::Object(m)) = new_c {
        for (k, v) in m {
            new_map.insert(k.clone(), canonicalize_json(v));
        }
    }
    let mut all_keys: BTreeSet<String> = BTreeSet::new();
    all_keys.extend(old_map.keys().cloned());
    all_keys.extend(new_map.keys().cloned());

    let mut out = Vec::new();
    for k in all_keys {
        let before = old_map.get(&k).cloned().unwrap_or(Value::Null);
        let after = new_map.get(&k).cloned().unwrap_or(Value::Null);
        if before != after {
            out.push(CredentialChange {
                cred_type: k,
                before,
                after,
            });
        }
    }
    out
}

fn diff_json_values(prefix: &str, old_v: &Value, new_v: &Value, out: &mut Vec<ParamChange>) {
    if old_v == new_v {
        return;
    }
    match (old_v, new_v) {
        (Value::Object(om), Value::Object(nm)) => {
            let mut keys: BTreeSet<&str> = BTreeSet::new();
            for k in om.keys() {
                keys.insert(k.as_str());
            }
            for k in nm.keys() {
                keys.insert(k.as_str());
            }
            for k in keys {
                let next_path = if prefix.is_empty() {
                    k.to_string()
                } else {
                    format!("{prefix}.{k}")
                };
                match (om.get(k), nm.get(k)) {
                    (Some(ov), Some(nv)) => diff_json_values(&next_path, ov, nv, out),
                    (Some(ov), None) => out.push(ParamChange {
                        path: next_path,
                        before: canonicalize_json(ov),
                        after: Value::Null,
                    }),
                    (None, Some(nv)) => out.push(ParamChange {
                        path: next_path,
                        before: Value::Null,
                        after: canonicalize_json(nv),
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => {
            let path = if prefix.is_empty() {
                "<root>".to_string()
            } else {
                prefix.to_string()
            };
            out.push(ParamChange {
                path,
                before: canonicalize_json(old_v),
                after: canonicalize_json(new_v),
            });
        }
    }
}
