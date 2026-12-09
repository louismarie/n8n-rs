use crate::error::EngineError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// A single outgoing edge from a node output branch to a target node input index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionTarget {
    pub node: String,
    #[serde(rename = "type", default = "default_connection_type")]
    pub conn_type: String,
    #[serde(default)]
    pub index: usize,
}

fn default_connection_type() -> String {
    "main".to_string()
}

/// Outgoing connections for a single source node.
/// In real n8n workflow JSON, `main` is an array of output branches where individual
/// branch entries can be `null` or an array of `ConnectionTarget`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NodeConnections {
    #[serde(default)]
    pub main: Vec<Option<Vec<ConnectionTarget>>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl NodeConnections {
    /// Returns the targets for the given output branch index, if any.
    pub fn branch_targets(&self, branch_idx: usize) -> &[ConnectionTarget] {
        match self.main.get(branch_idx) {
            Some(Some(targets)) => targets.as_slice(),
            _ => &[],
        }
    }
}

/// Error handling mode on a node (`onError` in n8n v1+).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnErrorMode {
    StopWorkflow,
    ContinueRegularOutput,
    ContinueErrorOutput,
}

/// A single node inside an n8n workflow JSON definition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkflowNode {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(rename = "typeVersion", default)]
    pub type_version: Option<f64>,
    #[serde(default)]
    pub position: Option<[f64; 2]>,
    #[serde(default)]
    pub parameters: Value,
    #[serde(default)]
    pub disabled: bool,
    #[serde(rename = "continueOnFail", default)]
    pub continue_on_fail: bool,
    #[serde(rename = "onError", default)]
    pub on_error: Option<String>,
    #[serde(rename = "retryOnFail", default)]
    pub retry_on_fail: bool,
    #[serde(rename = "maxTries", default)]
    pub max_tries: Option<u32>,
    #[serde(rename = "waitBetweenTries", default)]
    pub wait_between_tries: Option<u64>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub credentials: Option<Value>,
}

impl WorkflowNode {
    /// Resolves effective error handling semantics (`onError` takes precedence over legacy `continueOnFail`).
    pub fn effective_on_error(&self) -> OnErrorMode {
        if let Some(ref mode) = self.on_error {
            match mode.as_str() {
                "continueRegularOutput" => return OnErrorMode::ContinueRegularOutput,
                "continueErrorOutput" => return OnErrorMode::ContinueErrorOutput,
                "stopWorkflow" => return OnErrorMode::StopWorkflow,
                _ => {}
            }
        }
        if self.continue_on_fail {
            OnErrorMode::ContinueRegularOutput
        } else {
            OnErrorMode::StopWorkflow
        }
    }

    /// Returns true if this node is a workflow trigger entry point.
    pub fn is_trigger(&self) -> bool {
        self.node_type == "n8n-nodes-base.webhook"
            || self.node_type.to_ascii_lowercase().contains("trigger")
    }
}

/// Workflow-level settings from n8n JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WorkflowSettings {
    #[serde(rename = "executionOrder", default)]
    pub execution_order: Option<String>,
    #[serde(rename = "errorWorkflow", default)]
    pub error_workflow: Option<String>,
    #[serde(rename = "saveManualExecutions", default)]
    pub save_manual_executions: Option<bool>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Top-level n8n workflow JSON document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Workflow {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub active: bool,
    pub nodes: Vec<WorkflowNode>,
    #[serde(default)]
    pub connections: BTreeMap<String, NodeConnections>,
    #[serde(rename = "pinData", default)]
    pub pin_data: BTreeMap<String, Vec<Value>>,
    #[serde(default)]
    pub settings: WorkflowSettings,
    #[serde(rename = "staticData", default)]
    pub static_data: Option<Value>,
}

/// Parse an n8n workflow JSON string into a [`Workflow`].
pub fn parse_workflow(json: &str) -> Result<Workflow, EngineError> {
    let wf: Workflow = serde_json::from_str(json)?;
    Ok(wf)
}

/// Unwrap n8n item wrapper (`{"json": {...}}`) if present; otherwise return the value directly.
pub fn unwrap_n8n_item(val: &Value) -> Value {
    if let Some(obj) = val.as_object() {
        if let Some(inner) = obj.get("json") {
            let only_item_keys = obj
                .keys()
                .all(|k| k == "json" || k == "binary" || k == "pairedItem");
            if only_item_keys {
                return inner.clone();
            }
        }
    }
    val.clone()
}

/// Result of validating an n8n workflow definition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationReport {
    pub valid: bool,
    pub workflow_name: String,
    pub active: bool,
    pub node_count: usize,
    pub trigger_count: usize,
    pub disabled_count: usize,
    pub connection_count: usize,
    pub pinned_node_count: usize,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// Validate a parsed [`Workflow`] for structural correctness.
pub fn validate_workflow(wf: &Workflow) -> ValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if wf.nodes.is_empty() {
        errors.push("workflow contains no nodes".to_string());
    }

    let mut seen_names: BTreeSet<&str> = BTreeSet::new();
    let mut trigger_count = 0usize;
    let mut disabled_count = 0usize;

    for node in &wf.nodes {
        if node.name.trim().is_empty() {
            errors.push(format!("node with id '{}' has an empty name", node.id));
        }
        if !seen_names.insert(node.name.as_str()) {
            errors.push(format!("duplicate node name '{}'", node.name));
        }
        if node.node_type.trim().is_empty() {
            errors.push(format!("node '{}' has an empty type", node.name));
        }
        if node.is_trigger() {
            trigger_count += 1;
        }
        if node.disabled {
            disabled_count += 1;
        }
    }

    if trigger_count == 0 && !wf.nodes.is_empty() {
        errors.push("workflow has no trigger node".to_string());
    }

    let mut connection_count = 0usize;
    for (source, conns) in &wf.connections {
        if !seen_names.contains(source.as_str()) {
            errors.push(format!(
                "connection source node '{}' does not exist in workflow",
                source
            ));
        }
        for (branch_idx, branch_opt) in conns.main.iter().enumerate() {
            if let Some(targets) = branch_opt {
                for target in targets {
                    connection_count += 1;
                    if !seen_names.contains(target.node.as_str()) {
                        errors.push(format!(
                            "connection from '{}' branch {} points to unknown node '{}'",
                            source, branch_idx, target.node
                        ));
                    }
                }
            }
        }
    }

    for pinned_name in wf.pin_data.keys() {
        if !seen_names.contains(pinned_name.as_str()) {
            warnings.push(format!("pinData references unknown node '{}'", pinned_name));
        }
    }

    ValidationReport {
        valid: errors.is_empty(),
        workflow_name: wf.name.clone(),
        active: wf.active,
        node_count: wf.nodes.len(),
        trigger_count,
        disabled_count,
        connection_count,
        pinned_node_count: wf.pin_data.len(),
        errors,
        warnings,
    }
}
