use crate::chaos::ChaosController;
use crate::code_node::DEFAULT_CODE_MAX_INSTRUCTIONS;
use crate::debugger::DebugCollector;
use crate::error::EngineError;
use crate::event_stream::ExecutionEventBus;
use crate::expr::{evaluate_value, value_to_f64, value_to_string, ExprContext, ExprRuntimeMeta};
use crate::http_client::{HttpSecurityPolicy, RecordedHttpRequest};
use crate::nodes::execute_builtin_node_with_runtime;
use crate::nodes_ai::InMemoryVectorStore;
use crate::nodes_ext::{WaitResumeToken, WebhookResponseSpec};
use crate::nodes_pass3::{RecordedEmail, SqlConnectionPool};
use crate::oauth2::OAuth2RuntimeState;
use crate::resilience::ResilienceController;
use crate::secrets::{redact_string_with_list, redact_value_with_list, SecretsManager};
use crate::storage::{
    redact_credential_secrets, CredentialCipher, CredentialRecord, DEFAULT_TENANT_ID,
};
use crate::telemetry::{
    now_unix_nanos, OtlpAnyValue, OtlpSpan, OtlpSpanKind, OtlpStatusCode, TraceCollector,
    TraceContext,
};
use crate::workflow::{parse_workflow, unwrap_n8n_item, OnErrorMode, Workflow, WorkflowNode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

const MAX_VALUE_DEPTH: usize = 64;

/// Execution guardrails and configuration.
#[derive(Debug, Clone)]
pub struct ExecutionOptions {
    pub max_steps: usize,
    pub max_node_runs: usize,
    pub max_items: usize,
    pub max_value_nodes: usize,
    pub max_code_instructions: usize,
    pub max_subworkflow_depth: usize,
    pub current_subworkflow_depth: usize,
    pub subworkflow_call_stack: Vec<String>,
    pub strict_subworkflow_cycle_guard: bool,
    pub sub_workflows: BTreeMap<String, Workflow>,
    pub error_workflows: BTreeMap<String, Workflow>,
    pub credentials: BTreeMap<String, CredentialRecord>,
    pub env: BTreeMap<String, String>,
    pub vars: BTreeMap<String, Value>,
    pub execution_id: Option<String>,
    pub execution_mode: String,
    pub now_override: Option<DateTime<Utc>>,
    pub sql_db_path: Option<String>,
    pub live_postgres: bool,
    pub http_security_policy: HttpSecurityPolicy,
    pub resume_webhook_token: Option<String>,
    pub resume_webhook_payload: Option<Value>,
    /// Optional SQLite database path for persisting rotated OAuth2 credentials encrypted at rest.
    pub credential_store_path: Option<String>,
    /// Optional AES-256-GCM cipher paired with `credential_store_path` for OAuth2 refresh persistence.
    pub credential_cipher: Option<CredentialCipher>,
    /// Workspace tenant ID used when persisting rotated OAuth2 credentials.
    pub credential_tenant_id: String,
    /// Optional shared Circuit Breaker & Bulkhead resilience controller.
    pub resilience: Option<Arc<ResilienceController>>,
    /// Optional external secrets manager (`{{$secrets.vault.*}}`, `{{$secrets.aws.*}}`, `{{$secrets.env.*}}`).
    pub secrets: Option<Arc<SecretsManager>>,
    /// Optional live SSE execution event bus receiving strictly redacted lifecycle events.
    pub event_bus: Option<Arc<ExecutionEventBus>>,
    /// Optional incoming or parent W3C Trace Context (`traceparent`/`tracestate`) to propagate.
    pub trace_context: Option<TraceContext>,
    /// Optional OpenTelemetry OTLP/JSON span collector recording workflow, node, HTTP/GraphQL, and sub-workflow spans.
    pub trace_collector: Option<Arc<TraceCollector>>,
    /// Optional deterministic chaos fault-injection controller.
    pub chaos: Option<Arc<ChaosController>>,
}

impl Default for ExecutionOptions {
    fn default() -> Self {
        Self {
            max_steps: 10_000,
            max_node_runs: 1_000,
            max_items: 100_000,
            max_value_nodes: 2_000_000,
            max_code_instructions: DEFAULT_CODE_MAX_INSTRUCTIONS,
            max_subworkflow_depth: 10,
            current_subworkflow_depth: 0,
            subworkflow_call_stack: Vec::new(),
            strict_subworkflow_cycle_guard: false,
            sub_workflows: BTreeMap::new(),
            error_workflows: BTreeMap::new(),
            credentials: BTreeMap::new(),
            env: BTreeMap::new(),
            vars: BTreeMap::new(),
            execution_id: None,
            execution_mode: "manual".to_string(),
            now_override: None,
            sql_db_path: None,
            live_postgres: false,
            http_security_policy: HttpSecurityPolicy::default(),
            resume_webhook_token: None,
            resume_webhook_payload: None,
            credential_store_path: None,
            credential_cipher: None,
            credential_tenant_id: DEFAULT_TENANT_ID.to_string(),
            resilience: None,
            secrets: None,
            event_bus: None,
            trace_context: None,
            trace_collector: None,
            chaos: None,
        }
    }
}

#[derive(Debug)]
struct ExecutionBudget {
    max_items: usize,
    max_value_nodes: usize,
    total_items: usize,
    pending_items: usize,
    total_value_nodes: usize,
}

impl ExecutionBudget {
    fn new(options: &ExecutionOptions) -> Self {
        Self {
            max_items: options.max_items,
            max_value_nodes: options.max_value_nodes,
            total_items: 0,
            pending_items: 0,
            total_value_nodes: 0,
        }
    }

    fn check_item_limit(&self, count: usize, node: &str) -> Result<(), EngineError> {
        if count > self.max_items {
            return Err(EngineError::MaxItemsExceeded {
                max_items: self.max_items,
                actual_items: count,
                node: node.to_string(),
            });
        }
        Ok(())
    }

    fn remaining_value_nodes(&self) -> usize {
        self.max_value_nodes.saturating_sub(self.total_value_nodes)
    }

    fn reserve_enqueue(
        &mut self,
        item_count: usize,
        value_nodes: usize,
        node: &str,
    ) -> Result<(), EngineError> {
        let next_total = self.total_items.saturating_add(item_count);
        if next_total > self.max_items {
            return Err(EngineError::MaxItemsExceeded {
                max_items: self.max_items,
                actual_items: next_total,
                node: node.to_string(),
            });
        }
        let next_pending = self.pending_items.saturating_add(item_count);
        if next_pending > self.max_items {
            return Err(EngineError::MaxItemsExceeded {
                max_items: self.max_items,
                actual_items: next_pending,
                node: node.to_string(),
            });
        }
        let next_value_nodes = self.total_value_nodes.saturating_add(value_nodes);
        if next_value_nodes > self.max_value_nodes {
            return Err(EngineError::MaxPayloadExceeded {
                max_value_nodes: self.max_value_nodes,
                node: node.to_string(),
            });
        }
        self.total_items = next_total;
        self.pending_items = next_pending;
        self.total_value_nodes = next_value_nodes;
        Ok(())
    }

    fn release_pending(&mut self, count: usize) {
        self.pending_items = self.pending_items.saturating_sub(count);
    }
}

fn count_value_nodes(val: &Value, depth: usize, budget: &mut usize) -> bool {
    if depth > MAX_VALUE_DEPTH || *budget == 0 {
        return false;
    }
    *budget -= 1;
    match val {
        Value::Array(arr) => {
            for elem in arr {
                if !count_value_nodes(elem, depth + 1, budget) {
                    return false;
                }
            }
            true
        }
        Value::Object(map) => {
            for v in map.values() {
                if !count_value_nodes(v, depth + 1, budget) {
                    return false;
                }
            }
            true
        }
        _ => true,
    }
}

fn count_slice_value_nodes(items: &[Value], max_budget: usize) -> Option<usize> {
    let mut remaining = max_budget;
    for item in items {
        if !count_value_nodes(item, 0, &mut remaining) {
            return None;
        }
    }
    Some(max_budget - remaining)
}

fn is_guard_error(err: &EngineError) -> bool {
    matches!(
        err,
        EngineError::MaxStepsExceeded { .. }
            | EngineError::MaxItemsExceeded { .. }
            | EngineError::MaxPayloadExceeded { .. }
            | EngineError::CycleDetected(_)
            | EngineError::SubworkflowDepthExceeded { .. }
            | EngineError::SubworkflowCycleDetected { .. }
    )
}

fn sanitize_engine_error(
    err: EngineError,
    credentials: &BTreeMap<String, CredentialRecord>,
    secrets: Option<&SecretsManager>,
) -> EngineError {
    let ext_list: Vec<String> = secrets
        .map(SecretsManager::collect_redaction_values)
        .unwrap_or_default();
    if credentials.is_empty() && ext_list.is_empty() {
        return err;
    }
    let scrub = |s: &str| -> String {
        let c = redact_credential_secrets(s, credentials);
        if ext_list.is_empty() {
            c
        } else {
            redact_string_with_list(&c, &ext_list)
        }
    };
    match err {
        EngineError::NodeExecutionFailed { node, message } => EngineError::NodeExecutionFailed {
            node,
            message: scrub(&message),
        },
        EngineError::Http(msg) => EngineError::Http(scrub(&msg)),
        EngineError::SsrfBlocked { url, reason } => EngineError::SsrfBlocked {
            url: scrub(&url),
            reason: scrub(&reason),
        },
        EngineError::Expression(msg) => EngineError::Expression(scrub(&msg)),
        EngineError::Storage(msg) => EngineError::Storage(scrub(&msg)),
        other => other,
    }
}

fn scrub_external_secrets_from_http(
    http_requests: &mut [RecordedHttpRequest],
    secrets: Option<&SecretsManager>,
) {
    let Some(mgr) = secrets else {
        return;
    };
    let list = mgr.collect_redaction_values();
    if list.is_empty() {
        return;
    }
    for req in http_requests {
        req.url = redact_string_with_list(&req.url, &list);
        for v in req.headers.values_mut() {
            *v = redact_string_with_list(v, &list);
        }
        for v in req.query.values_mut() {
            *v = redact_string_with_list(v, &list);
        }
        if let Some(ref mut body) = req.body {
            *body = redact_value_with_list(body, &list);
        }
        if let Some(ref mut resp_body) = req.response_body {
            *resp_body = redact_value_with_list(resp_body, &list);
        }
        if let Some(ref mut err) = req.error {
            *err = redact_string_with_list(err, &list);
        }
    }
}

fn scrub_external_secrets_from_trace_and_errors(
    trace: &mut [NodeExecutionTrace],
    errors: &mut [ExecutionErrorRecord],
    secrets: Option<&SecretsManager>,
) {
    let Some(mgr) = secrets else {
        return;
    };
    let list = mgr.collect_redaction_values();
    if list.is_empty() {
        return;
    }
    for t in trace {
        if let Some(ref mut err) = t.error {
            *err = redact_string_with_list(err, &list);
        }
    }
    for e in errors {
        e.message = redact_string_with_list(&e.message, &list);
    }
}

/// Captured snapshot when a workflow stops on a fatal node error, enabling retry from `failed_node`.
#[derive(Debug)]
pub struct FailedExecutionSnapshot {
    pub error: EngineError,
    pub failed_node: Option<String>,
    pub partial_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    pub trace: Vec<NodeExecutionTrace>,
    pub errors: Vec<ExecutionErrorRecord>,
}

/// Per-node execution trace entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeExecutionTrace {
    pub node_name: String,
    pub node_type: String,
    pub run_index: usize,
    pub duration_us: u64,
    pub input_count: usize,
    pub output_counts: Vec<usize>,
    pub disabled: bool,
    pub pinned: bool,
    pub error: Option<String>,
}

/// Captured error record (for `continueOnFail` / `onError` executions).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionErrorRecord {
    pub node_name: String,
    pub item_index: Option<usize>,
    pub message: String,
    pub continued: bool,
}

/// Complete deterministic result of running an n8n workflow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionResult {
    pub node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    pub trace: Vec<NodeExecutionTrace>,
    pub errors: Vec<ExecutionErrorRecord>,
    pub http_requests: Vec<RecordedHttpRequest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent_emails: Vec<RecordedEmail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_response: Option<WebhookResponseSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_resume: Option<WaitResumeToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_workflow_result: Option<Box<ExecutionResult>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_span_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    pub total_duration_us: u64,
}

#[derive(Debug, Default)]
struct BatchLoopState {
    remaining_batches: VecDeque<Vec<Value>>,
    processed_items: Vec<Value>,
    original_items: Vec<Value>,
    batch_index: usize,
    total_batches: usize,
    active: bool,
}

/// Execute an n8n [`Workflow`] with default [`ExecutionOptions`].
pub fn execute_workflow(
    wf: &Workflow,
    input_items: Vec<Value>,
) -> Result<ExecutionResult, EngineError> {
    execute_workflow_with_options(wf, input_items, &ExecutionOptions::default())
}

/// Execute an n8n [`Workflow`] with explicit [`ExecutionOptions`].
pub fn execute_workflow_with_options(
    wf: &Workflow,
    input_items: Vec<Value>,
    options: &ExecutionOptions,
) -> Result<ExecutionResult, EngineError> {
    execute_workflow_internal(wf, input_items, options, None, BTreeMap::new(), None)
        .map(|(res, _)| res)
        .map_err(|snap| snap.error)
}

/// Internal helper invoked by `debugger::debug_workflow` to run with a [`DebugCollector`].
pub(crate) fn execute_workflow_with_debug(
    wf: &Workflow,
    input_items: Vec<Value>,
    options: &ExecutionOptions,
    debug_collector: Option<&mut DebugCollector>,
) -> Result<(ExecutionResult, BTreeMap<String, CredentialRecord>), EngineError> {
    execute_workflow_internal(
        wf,
        input_items,
        options,
        None,
        BTreeMap::new(),
        debug_collector,
    )
    .map_err(|snap| snap.error)
}

/// Execute an n8n [`Workflow`] and return partial upstream outputs + failing node on fatal error
/// so a production queue can persist and later retry strictly from `failed_node`.
pub fn execute_workflow_capturing_failure(
    wf: &Workflow,
    input_items: Vec<Value>,
    options: &ExecutionOptions,
) -> Result<ExecutionResult, Box<FailedExecutionSnapshot>> {
    execute_workflow_internal(wf, input_items, options, None, BTreeMap::new(), None)
        .map(|(res, _)| res)
}

/// Resume or retry a workflow starting directly at `start_node_name`, reusing `prior_node_outputs`
/// from already-completed upstream nodes without re-executing them.
pub fn execute_workflow_from_node(
    wf: &Workflow,
    start_node_name: &str,
    prior_node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    fallback_items: Vec<Value>,
    options: &ExecutionOptions,
) -> Result<ExecutionResult, EngineError> {
    execute_workflow_internal(
        wf,
        fallback_items,
        options,
        Some(start_node_name),
        prior_node_outputs,
        None,
    )
    .map(|(res, _)| res)
    .map_err(|snap| snap.error)
}

/// Resume/retry variant that also captures partial snapshot if the retry itself fails.
pub fn execute_workflow_from_node_capturing_failure(
    wf: &Workflow,
    start_node_name: &str,
    prior_node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    fallback_items: Vec<Value>,
    options: &ExecutionOptions,
) -> Result<ExecutionResult, Box<FailedExecutionSnapshot>> {
    execute_workflow_internal(
        wf,
        fallback_items,
        options,
        Some(start_node_name),
        prior_node_outputs,
        None,
    )
    .map(|(res, _)| res)
}

fn execute_workflow_internal(
    wf: &Workflow,
    input_items: Vec<Value>,
    options: &ExecutionOptions,
    resume_from_node: Option<&str>,
    prior_node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    mut debug_collector: Option<&mut DebugCollector>,
) -> Result<(ExecutionResult, BTreeMap<String, CredentialRecord>), Box<FailedExecutionSnapshot>> {
    let total_t0 = Instant::now();
    let wf_start_ns = now_unix_nanos();
    let incoming_parent_span_id = options.trace_context.as_ref().map(|t| t.span_id.clone());
    let wf_span_ctx: Option<TraceContext> = if let Some(ref parent_tc) = options.trace_context {
        Some(parent_tc.new_child())
    } else if options.trace_collector.is_some() {
        Some(TraceContext::new_root(true))
    } else {
        None
    };

    let oauth2_state = OAuth2RuntimeState::new(
        &options.credentials,
        options.credential_store_path.clone(),
        options.credential_cipher.clone(),
        &options.credential_tenant_id,
    );
    let exec_id_for_events = options
        .execution_id
        .clone()
        .unwrap_or_else(|| "exec-local".to_string());
    let wf_id_for_events = wf.id.clone().unwrap_or_default();
    let wf_name_for_events = wf.name.clone();
    let emit_event =
        |event_type: &str, data: Value, live_creds: &BTreeMap<String, CredentialRecord>| {
            if let Some(ref bus) = options.event_bus {
                bus.publish(
                    &options.credential_tenant_id,
                    &exec_id_for_events,
                    &wf_id_for_events,
                    &wf_name_for_events,
                    event_type,
                    data,
                    live_creds,
                    options.secrets.as_deref(),
                );
            }
        };

    let record_wf_span =
        |status_code: OtlpStatusCode,
         status_msg: String,
         node_count: usize,
         err_count: usize,
         live_creds: &BTreeMap<String, CredentialRecord>| {
            if let (Some(ref tc), Some(ref wctx)) = (&options.trace_collector, &wf_span_ctx) {
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "n8n.workflow.id".to_string(),
                    OtlpAnyValue::String(wf_id_for_events.clone()),
                );
                attrs.insert(
                    "n8n.workflow.name".to_string(),
                    OtlpAnyValue::String(wf_name_for_events.clone()),
                );
                attrs.insert(
                    "n8n.execution.id".to_string(),
                    OtlpAnyValue::String(exec_id_for_events.clone()),
                );
                attrs.insert(
                    "n8n.execution.mode".to_string(),
                    OtlpAnyValue::String(options.execution_mode.clone()),
                );
                attrs.insert(
                    "n8n.tenant.id".to_string(),
                    OtlpAnyValue::String(options.credential_tenant_id.clone()),
                );
                attrs.insert(
                    "n8n.workflow.node_runs".to_string(),
                    OtlpAnyValue::Int(node_count as i64),
                );
                attrs.insert(
                    "n8n.workflow.error_count".to_string(),
                    OtlpAnyValue::Int(err_count as i64),
                );
                tc.record_span(
                    OtlpSpan {
                        trace_id: wctx.trace_id.clone(),
                        span_id: wctx.span_id.clone(),
                        parent_span_id: incoming_parent_span_id.clone(),
                        name: format!("workflow.execute {}", wf_name_for_events),
                        kind: OtlpSpanKind::Internal,
                        start_time_unix_nano: wf_start_ns,
                        end_time_unix_nano: now_unix_nanos().max(wf_start_ns),
                        attributes: attrs,
                        events: Vec::new(),
                        status_code,
                        status_message: status_msg,
                    },
                    live_creds,
                    options.secrets.as_deref(),
                );
            }
        };

    let record_node_span =
        |node: &WorkflowNode,
         nctx: Option<&TraceContext>,
         start_ns: u64,
         run_index: usize,
         duration_us: u64,
         input_count: usize,
         output_counts: &[usize],
         disabled: bool,
         pinned: bool,
         error_opt: Option<&str>,
         live_creds: &BTreeMap<String, CredentialRecord>| {
            if let (Some(ref tc), Some(wctx), Some(nc)) =
                (&options.trace_collector, &wf_span_ctx, nctx)
            {
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "n8n.node.name".to_string(),
                    OtlpAnyValue::String(node.name.clone()),
                );
                attrs.insert(
                    "n8n.node.type".to_string(),
                    OtlpAnyValue::String(node.node_type.clone()),
                );
                attrs.insert(
                    "n8n.node.run_index".to_string(),
                    OtlpAnyValue::Int(run_index as i64),
                );
                attrs.insert(
                    "n8n.node.duration_us".to_string(),
                    OtlpAnyValue::Int(duration_us as i64),
                );
                attrs.insert(
                    "n8n.node.input_items".to_string(),
                    OtlpAnyValue::Int(input_count as i64),
                );
                let out_total: usize = output_counts
                    .iter()
                    .fold(0usize, |acc, &c| acc.saturating_add(c));
                attrs.insert(
                    "n8n.node.output_items".to_string(),
                    OtlpAnyValue::Int(out_total as i64),
                );
                if disabled {
                    attrs.insert("n8n.node.disabled".to_string(), OtlpAnyValue::Bool(true));
                }
                if pinned {
                    attrs.insert("n8n.node.pinned".to_string(), OtlpAnyValue::Bool(true));
                }
                let (status_code, status_message) = match error_opt {
                    Some(msg) => (OtlpStatusCode::Error, msg.to_string()),
                    None => (OtlpStatusCode::Ok, String::new()),
                };
                tc.record_span(
                    OtlpSpan {
                        trace_id: nc.trace_id.clone(),
                        span_id: nc.span_id.clone(),
                        parent_span_id: Some(wctx.span_id.clone()),
                        name: format!("node.execute {}", node.name),
                        kind: OtlpSpanKind::Internal,
                        start_time_unix_nano: start_ns,
                        end_time_unix_nano: now_unix_nanos().max(start_ns),
                        attributes: attrs,
                        events: Vec::new(),
                        status_code,
                        status_message,
                    },
                    live_creds,
                    options.secrets.as_deref(),
                );
            }
        };

    let fail = |err: EngineError,
                failed_node: Option<String>,
                node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
                mut trace: Vec<NodeExecutionTrace>,
                mut errors: Vec<ExecutionErrorRecord>|
     -> Box<FailedExecutionSnapshot> {
        let live_creds = oauth2_state.snapshot_credentials();
        scrub_external_secrets_from_trace_and_errors(
            &mut trace,
            &mut errors,
            options.secrets.as_deref(),
        );
        let safe_err = sanitize_engine_error(err, &live_creds, options.secrets.as_deref());
        record_wf_span(
            OtlpStatusCode::Error,
            safe_err.to_string(),
            trace.len(),
            errors.len().max(1),
            &live_creds,
        );
        emit_event(
            "execution.error",
            json!({
                "status": "error",
                "durationUs": total_t0.elapsed().as_micros() as u64,
                "failedNode": failed_node,
                "errorMessage": safe_err.to_string(),
            }),
            &live_creds,
        );
        Box::new(FailedExecutionSnapshot {
            error: safe_err,
            failed_node,
            partial_outputs: node_outputs,
            trace,
            errors,
        })
    };

    {
        let init_creds = oauth2_state.snapshot_credentials();
        emit_event(
            "execution.started",
            json!({
                "triggerType": options.execution_mode,
                "status": "running",
            }),
            &init_creds,
        );
    }

    if wf.nodes.is_empty() {
        return Err(fail(
            EngineError::InvalidWorkflow("workflow has no nodes".into()),
            None,
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
        ));
    }

    let nodes_by_name: BTreeMap<&str, &WorkflowNode> =
        wf.nodes.iter().map(|n| (n.name.as_str(), n)).collect();

    let triggers: Vec<&WorkflowNode> = wf.nodes.iter().filter(|n| n.is_trigger()).collect();
    if triggers.is_empty() && resume_from_node.is_none() {
        return Err(fail(
            EngineError::InvalidWorkflow("no trigger node".into()),
            None,
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
        ));
    }

    let mut node_outputs: BTreeMap<String, Vec<Vec<Value>>> = prior_node_outputs;
    let mut trace: Vec<NodeExecutionTrace> = Vec::new();
    let mut errors: Vec<ExecutionErrorRecord> = Vec::new();
    let mut http_requests: Vec<RecordedHttpRequest> = Vec::new();
    let mut sent_emails: Vec<RecordedEmail> = Vec::new();
    let mut webhook_response: Option<WebhookResponseSpec> = None;
    let mut pending_resume: Option<WaitResumeToken> = None;

    let mut runtime_meta = ExprRuntimeMeta {
        execution_id: options
            .execution_id
            .clone()
            .unwrap_or_else(|| "exec-local".to_string()),
        execution_mode: options.execution_mode.clone(),
        workflow_id: wf.id.clone().unwrap_or_default(),
        workflow_name: wf.name.clone(),
        workflow_active: wf.active,
        run_index: 0,
        env: options.env.clone(),
        vars: options.vars.clone(),
        now_override: options.now_override,
        secrets: options.secrets.clone(),
    };
    let sql_pool = SqlConnectionPool::new();
    let vector_store = InMemoryVectorStore::new();
    let local_resilience = ResilienceController::new();
    let active_resilience: &ResilienceController =
        options.resilience.as_deref().unwrap_or(&local_resilience);

    let mut pending_inputs: BTreeMap<String, BTreeMap<usize, Vec<Value>>> = BTreeMap::new();
    let mut ready_queue: VecDeque<String> = VecDeque::new();
    let mut queued_set: BTreeSet<String> = BTreeSet::new();
    let mut deferred_merges: BTreeSet<String> = BTreeSet::new();
    let mut batch_states: BTreeMap<String, BatchLoopState> = BTreeMap::new();
    let mut run_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut budget = ExecutionBudget::new(options);

    if let Some(start_name) = resume_from_node {
        if !nodes_by_name.contains_key(start_name) {
            return Err(fail(
                EngineError::InvalidWorkflow(format!(
                    "resume/retry node '{start_name}' not found in workflow"
                )),
                Some(start_name.to_string()),
                node_outputs,
                trace,
                errors,
            ));
        }
        // Reconstruct inputs for `start_name` from upstream `prior_node_outputs`, or fallback to `input_items`
        let mut reconstructed: BTreeMap<usize, Vec<Value>> = BTreeMap::new();
        for (src_name, conns) in &wf.connections {
            let Some(src_branches) = node_outputs.get(src_name) else {
                continue;
            };
            for (branch_idx, targets_opt) in conns.main.iter().enumerate() {
                let Some(targets) = targets_opt else {
                    continue;
                };
                let branch_items = src_branches
                    .get(branch_idx)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                for t in targets {
                    if t.node == start_name {
                        reconstructed
                            .entry(t.index)
                            .or_default()
                            .extend(branch_items.iter().cloned());
                    }
                }
            }
        }
        if reconstructed.is_empty() && !input_items.is_empty() {
            reconstructed.insert(0, input_items.clone());
        }
        let total_seed_items: usize = reconstructed.values().map(Vec::len).sum();
        let all_seed_slice: Vec<Value> = reconstructed.values().flatten().cloned().collect();
        let seed_value_nodes =
            match count_slice_value_nodes(&all_seed_slice, budget.remaining_value_nodes()) {
                Some(n) => n,
                None => {
                    return Err(fail(
                        EngineError::MaxPayloadExceeded {
                            max_value_nodes: options.max_value_nodes,
                            node: start_name.to_string(),
                        },
                        Some(start_name.to_string()),
                        node_outputs,
                        trace,
                        errors,
                    ));
                }
            };
        if let Err(e) = budget.reserve_enqueue(total_seed_items, seed_value_nodes, start_name) {
            return Err(fail(
                e,
                Some(start_name.to_string()),
                node_outputs,
                trace,
                errors,
            ));
        }
        pending_inputs.insert(start_name.to_string(), reconstructed);
        queued_set.insert(start_name.to_string());
        ready_queue.push_back(start_name.to_string());
    } else {
        // Seed all trigger nodes in deterministic order
        let initial_value_nodes =
            match count_slice_value_nodes(&input_items, budget.remaining_value_nodes()) {
                Some(n) => n,
                None => {
                    return Err(fail(
                        EngineError::MaxPayloadExceeded {
                            max_value_nodes: options.max_value_nodes,
                            node: triggers.first().map(|t| t.name.clone()).unwrap_or_default(),
                        },
                        triggers.first().map(|t| t.name.clone()),
                        node_outputs,
                        trace,
                        errors,
                    ));
                }
            };
        for trigger in triggers {
            if let Err(e) =
                budget.reserve_enqueue(input_items.len(), initial_value_nodes, &trigger.name)
            {
                return Err(fail(
                    e,
                    Some(trigger.name.clone()),
                    node_outputs,
                    trace,
                    errors,
                ));
            }
            let slots = pending_inputs.entry(trigger.name.clone()).or_default();
            slots
                .entry(0)
                .or_default()
                .extend(input_items.iter().cloned());
            if queued_set.insert(trigger.name.clone()) {
                ready_queue.push_back(trigger.name.clone());
            }
        }
    }

    let mut total_steps = 0usize;

    loop {
        // Select next node:
        // 1. Ready non-merge nodes first (FIFO)
        // 2. When ready queue is empty, pop an eligible deferred Merge node
        // 3. When both are empty, check if any active SplitInBatches loop needs to resume
        let next_name = if let Some(name) = ready_queue.pop_front() {
            queued_set.remove(&name);
            name
        } else if !deferred_merges.is_empty() {
            let chosen = select_next_merge(&deferred_merges, wf);
            deferred_merges.remove(&chosen);
            chosen
        } else if let Some(batch_node) = batch_states
            .iter()
            .find(|(_, st)| st.active)
            .map(|(k, _)| k.clone())
        {
            batch_node
        } else {
            break;
        };

        total_steps += 1;
        if total_steps > options.max_steps {
            return Err(fail(
                EngineError::MaxStepsExceeded {
                    max_steps: options.max_steps,
                    last_node: next_name.clone(),
                },
                Some(next_name),
                node_outputs,
                trace,
                errors,
            ));
        }

        let Some(node) = nodes_by_name.get(next_name.as_str()).copied() else {
            continue;
        };

        let run_index = {
            let cnt = run_counts.entry(node.name.clone()).or_insert(0);
            let idx = *cnt;
            *cnt += 1;
            idx
        };
        if run_index >= options.max_node_runs {
            return Err(fail(
                EngineError::CycleDetected(node.name.clone()),
                Some(node.name.clone()),
                node_outputs,
                trace,
                errors,
            ));
        }
        runtime_meta.run_index = run_index;

        let inputs = pending_inputs.remove(&node.name).unwrap_or_default();
        let input_count: usize = inputs
            .values()
            .fold(0usize, |acc, v| acc.saturating_add(v.len()));
        budget.release_pending(input_count);
        if let Err(e) = budget.check_item_limit(input_count, &node.name) {
            return Err(fail(
                e,
                Some(node.name.clone()),
                node_outputs,
                trace,
                errors,
            ));
        }
        let node_t0 = Instant::now();
        let node_start_ns = now_unix_nanos();
        let node_span_ctx = wf_span_ctx.as_ref().map(TraceContext::new_child);
        if options.event_bus.is_some() {
            let start_creds = oauth2_state.snapshot_credentials();
            emit_event(
                "node.started",
                json!({
                    "nodeName": node.name,
                    "nodeType": node.node_type,
                    "runIndex": run_index,
                    "inputCount": input_count,
                }),
                &start_creds,
            );
        }

        // 1. Check pinData override
        if let Some(pinned_raw) = wf.pin_data.get(&node.name) {
            if let Err(e) = budget.check_item_limit(pinned_raw.len(), &node.name) {
                return Err(fail(
                    e,
                    Some(node.name.clone()),
                    node_outputs,
                    trace,
                    errors,
                ));
            }
            let pinned_items: Vec<Value> = pinned_raw.iter().map(unwrap_n8n_item).collect();
            let produced = vec![pinned_items];
            let duration_us = node_t0.elapsed().as_micros() as u64;
            let output_counts: Vec<usize> = produced.iter().map(Vec::len).collect();
            if options.trace_collector.is_some() {
                let lc = oauth2_state.snapshot_credentials();
                record_node_span(
                    node,
                    node_span_ctx.as_ref(),
                    node_start_ns,
                    run_index,
                    duration_us,
                    input_count,
                    &output_counts,
                    node.disabled,
                    true,
                    None,
                    &lc,
                );
            }
            if options.event_bus.is_some() {
                let lc = oauth2_state.snapshot_credentials();
                emit_event(
                    "node.finished",
                    json!({
                        "nodeName": node.name,
                        "nodeType": node.node_type,
                        "runIndex": run_index,
                        "durationUs": duration_us,
                        "outputCounts": output_counts,
                        "pinned": true,
                        "disabled": node.disabled,
                        "error": Value::Null,
                    }),
                    &lc,
                );
            }
            trace.push(NodeExecutionTrace {
                node_name: node.name.clone(),
                node_type: node.node_type.clone(),
                run_index,
                duration_us,
                input_count,
                output_counts,
                disabled: node.disabled,
                pinned: true,
                error: None,
            });
            node_outputs.insert(node.name.clone(), produced.clone());
            if let Some(dbg) = debug_collector.as_deref_mut() {
                let live_creds = oauth2_state.snapshot_credentials();
                if dbg.record_step(
                    wf,
                    node,
                    run_index,
                    duration_us,
                    &inputs,
                    &produced,
                    &node_outputs,
                    Some(&runtime_meta),
                    &live_creds,
                    node.disabled,
                    true,
                    None,
                ) {
                    break;
                }
            }
            if let Err(e) = enqueue_downstream(
                wf,
                &nodes_by_name,
                &node.name,
                &produced,
                &mut pending_inputs,
                &mut ready_queue,
                &mut queued_set,
                &mut deferred_merges,
                &mut budget,
            ) {
                return Err(fail(
                    e,
                    Some(node.name.clone()),
                    node_outputs,
                    trace,
                    errors,
                ));
            }
            continue;
        }

        // 2. Disabled node passthrough
        if node.disabled {
            let primary = inputs.get(&0).cloned().unwrap_or_default();
            let produced = vec![primary];
            let duration_us = node_t0.elapsed().as_micros() as u64;
            let output_counts: Vec<usize> = produced.iter().map(Vec::len).collect();
            if options.trace_collector.is_some() {
                let lc = oauth2_state.snapshot_credentials();
                record_node_span(
                    node,
                    node_span_ctx.as_ref(),
                    node_start_ns,
                    run_index,
                    duration_us,
                    input_count,
                    &output_counts,
                    true,
                    false,
                    None,
                    &lc,
                );
            }
            if options.event_bus.is_some() {
                let lc = oauth2_state.snapshot_credentials();
                emit_event(
                    "node.finished",
                    json!({
                        "nodeName": node.name,
                        "nodeType": node.node_type,
                        "runIndex": run_index,
                        "durationUs": duration_us,
                        "outputCounts": output_counts,
                        "disabled": true,
                        "pinned": false,
                        "error": Value::Null,
                    }),
                    &lc,
                );
            }
            trace.push(NodeExecutionTrace {
                node_name: node.name.clone(),
                node_type: node.node_type.clone(),
                run_index,
                duration_us,
                input_count,
                output_counts,
                disabled: true,
                pinned: false,
                error: None,
            });
            node_outputs.insert(node.name.clone(), produced.clone());
            if let Some(dbg) = debug_collector.as_deref_mut() {
                let live_creds = oauth2_state.snapshot_credentials();
                if dbg.record_step(
                    wf,
                    node,
                    run_index,
                    duration_us,
                    &inputs,
                    &produced,
                    &node_outputs,
                    Some(&runtime_meta),
                    &live_creds,
                    true,
                    false,
                    None,
                ) {
                    break;
                }
            }
            if let Err(e) = enqueue_downstream(
                wf,
                &nodes_by_name,
                &node.name,
                &produced,
                &mut pending_inputs,
                &mut ready_queue,
                &mut queued_set,
                &mut deferred_merges,
                &mut budget,
            ) {
                return Err(fail(
                    e,
                    Some(node.name.clone()),
                    node_outputs,
                    trace,
                    errors,
                ));
            }
            continue;
        }

        // 3. SplitInBatches / LoopOverItems v3 loop state machine
        if matches!(
            node.node_type.as_str(),
            "n8n-nodes-base.splitInBatches" | "n8n-nodes-base.loopOverItems"
        ) {
            let primary = inputs.get(&0).cloned().unwrap_or_default();
            let has_loop = has_loop_back_from_branch(wf, &node.name, 1);
            let produced = match exec_split_in_batches_step(
                node,
                primary,
                has_loop,
                &node_outputs,
                Some(&runtime_meta),
                batch_states.entry(node.name.clone()).or_default(),
                options.max_items,
            ) {
                Ok(p) => p,
                Err(e) => {
                    return Err(fail(
                        e,
                        Some(node.name.clone()),
                        node_outputs,
                        trace,
                        errors,
                    ));
                }
            };
            let produced_items: usize = produced
                .iter()
                .fold(0usize, |acc, v| acc.saturating_add(v.len()));
            if let Err(e) = budget.check_item_limit(produced_items, &node.name) {
                return Err(fail(
                    e,
                    Some(node.name.clone()),
                    node_outputs,
                    trace,
                    errors,
                ));
            }
            let duration_us = node_t0.elapsed().as_micros() as u64;
            let output_counts: Vec<usize> = produced.iter().map(Vec::len).collect();
            if options.trace_collector.is_some() {
                let lc = oauth2_state.snapshot_credentials();
                record_node_span(
                    node,
                    node_span_ctx.as_ref(),
                    node_start_ns,
                    run_index,
                    duration_us,
                    input_count,
                    &output_counts,
                    false,
                    false,
                    None,
                    &lc,
                );
            }
            trace.push(NodeExecutionTrace {
                node_name: node.name.clone(),
                node_type: node.node_type.clone(),
                run_index,
                duration_us,
                input_count,
                output_counts,
                disabled: false,
                pinned: false,
                error: None,
            });
            if let Some(dbg) = debug_collector.as_deref_mut() {
                let live_creds = oauth2_state.snapshot_credentials();
                if dbg.record_step(
                    wf,
                    node,
                    run_index,
                    duration_us,
                    &inputs,
                    &produced,
                    &node_outputs,
                    Some(&runtime_meta),
                    &live_creds,
                    false,
                    false,
                    None,
                ) {
                    node_outputs.insert(node.name.clone(), produced.clone());
                    break;
                }
            }
            node_outputs.insert(node.name.clone(), produced.clone());
            if let Err(e) = enqueue_downstream(
                wf,
                &nodes_by_name,
                &node.name,
                &produced,
                &mut pending_inputs,
                &mut ready_queue,
                &mut queued_set,
                &mut deferred_merges,
                &mut budget,
            ) {
                return Err(fail(
                    e,
                    Some(node.name.clone()),
                    node_outputs,
                    trace,
                    errors,
                ));
            }
            continue;
        }

        // 4. Execute sub-workflow node (`n8n-nodes-base.executeWorkflow`) with cycle & depth guards
        if node.node_type == "n8n-nodes-base.executeWorkflow" {
            let primary = inputs.get(&0).cloned().unwrap_or_default();
            let sub_res = exec_subworkflow_node(
                wf,
                node,
                &primary,
                &node_outputs,
                Some(&runtime_meta),
                options,
                node_span_ctx.as_ref(),
            );
            let duration_us = node_t0.elapsed().as_micros() as u64;
            match sub_res {
                Ok((produced_items, sub_http, sub_emails, sub_errs)) => {
                    if let Err(e) = budget.check_item_limit(produced_items.len(), &node.name) {
                        return Err(fail(
                            e,
                            Some(node.name.clone()),
                            node_outputs,
                            trace,
                            errors,
                        ));
                    }
                    http_requests.extend(sub_http);
                    sent_emails.extend(sub_emails);
                    errors.extend(sub_errs);
                    let produced = vec![produced_items];
                    let output_counts: Vec<usize> = produced.iter().map(Vec::len).collect();
                    if options.trace_collector.is_some() {
                        let lc = oauth2_state.snapshot_credentials();
                        record_node_span(
                            node,
                            node_span_ctx.as_ref(),
                            node_start_ns,
                            run_index,
                            duration_us,
                            input_count,
                            &output_counts,
                            false,
                            false,
                            None,
                            &lc,
                        );
                    }
                    trace.push(NodeExecutionTrace {
                        node_name: node.name.clone(),
                        node_type: node.node_type.clone(),
                        run_index,
                        duration_us,
                        input_count,
                        output_counts,
                        disabled: false,
                        pinned: false,
                        error: None,
                    });
                    node_outputs.insert(node.name.clone(), produced.clone());
                    if let Err(e) = enqueue_downstream(
                        wf,
                        &nodes_by_name,
                        &node.name,
                        &produced,
                        &mut pending_inputs,
                        &mut ready_queue,
                        &mut queued_set,
                        &mut deferred_merges,
                        &mut budget,
                    ) {
                        return Err(fail(
                            e,
                            Some(node.name.clone()),
                            node_outputs,
                            trace,
                            errors,
                        ));
                    }
                    continue;
                }
                Err(err) if is_guard_error(&err) => {
                    return Err(fail(
                        err,
                        Some(node.name.clone()),
                        node_outputs,
                        trace,
                        errors,
                    ));
                }
                Err(err) => {
                    let msg = redact_credential_secrets(&err.to_string(), &options.credentials);
                    match node.effective_on_error() {
                        OnErrorMode::StopWorkflow => {
                            return Err(fail(
                                err,
                                Some(node.name.clone()),
                                node_outputs,
                                trace,
                                errors,
                            ));
                        }
                        OnErrorMode::ContinueRegularOutput => {
                            let mut m = Map::new();
                            m.insert("error".to_string(), Value::String(msg.clone()));
                            let produced = vec![vec![Value::Object(m)]];
                            errors.push(ExecutionErrorRecord {
                                node_name: node.name.clone(),
                                item_index: None,
                                message: msg.clone(),
                                continued: true,
                            });
                            trace.push(NodeExecutionTrace {
                                node_name: node.name.clone(),
                                node_type: node.node_type.clone(),
                                run_index,
                                duration_us,
                                input_count,
                                output_counts: vec![1],
                                disabled: false,
                                pinned: false,
                                error: Some(msg),
                            });
                            node_outputs.insert(node.name.clone(), produced.clone());
                            if let Err(e) = enqueue_downstream(
                                wf,
                                &nodes_by_name,
                                &node.name,
                                &produced,
                                &mut pending_inputs,
                                &mut ready_queue,
                                &mut queued_set,
                                &mut deferred_merges,
                                &mut budget,
                            ) {
                                return Err(fail(
                                    e,
                                    Some(node.name.clone()),
                                    node_outputs,
                                    trace,
                                    errors,
                                ));
                            }
                            continue;
                        }
                        OnErrorMode::ContinueErrorOutput => {
                            let mut m = Map::new();
                            m.insert("error".to_string(), Value::String(msg.clone()));
                            let produced = vec![Vec::new(), vec![Value::Object(m)]];
                            errors.push(ExecutionErrorRecord {
                                node_name: node.name.clone(),
                                item_index: None,
                                message: msg.clone(),
                                continued: true,
                            });
                            trace.push(NodeExecutionTrace {
                                node_name: node.name.clone(),
                                node_type: node.node_type.clone(),
                                run_index,
                                duration_us,
                                input_count,
                                output_counts: vec![0, 1],
                                disabled: false,
                                pinned: false,
                                error: Some(msg),
                            });
                            node_outputs.insert(node.name.clone(), produced.clone());
                            if let Err(e) = enqueue_downstream(
                                wf,
                                &nodes_by_name,
                                &node.name,
                                &produced,
                                &mut pending_inputs,
                                &mut ready_queue,
                                &mut queued_set,
                                &mut deferred_merges,
                                &mut budget,
                            ) {
                                return Err(fail(
                                    e,
                                    Some(node.name.clone()),
                                    node_outputs,
                                    trace,
                                    errors,
                                ));
                            }
                            continue;
                        }
                    }
                }
            }
        }

        // 5. Execute built-in node (with optional Bulkhead + Circuit Breaker + node-level retry/backoff)
        let bh_cfg = active_resilience.effective_bulkhead(node);
        let cb_cfg = active_resilience.effective_circuit_breaker(node);
        let now_ms_for_cb = active_resilience.now_ms(
            options
                .now_override
                .map(|dt| dt.timestamp_millis().max(0) as u64),
        );

        let bh_guard_res = match bh_cfg {
            Some(ref cfg) => {
                let key = cfg.key.as_deref().unwrap_or(&node.name);
                active_resilience
                    .bulkheads
                    .acquire(key, &node.name, cfg)
                    .map(Some)
            }
            None => Ok(None),
        };

        let exec_res = match bh_guard_res {
            Err(bh_err) => Err(bh_err),
            Ok(_bh_guard) => {
                let cb_admitted = match cb_cfg {
                    Some(ref cfg) => {
                        let key = cfg.key.as_deref().unwrap_or(&node.name);
                        active_resilience
                            .circuits
                            .allow(key, &node.name, cfg, now_ms_for_cb)
                            .map(|_| Some(key.to_string()))
                    }
                    None => Ok(None),
                };

                match cb_admitted {
                    Err(cb_err) => Err(cb_err),
                    Ok(cb_key_opt) => {
                        let handles_http_internally = matches!(
                            node.node_type.as_str(),
                            "n8n-nodes-base.httpRequest"
                                | "n8n-nodes-base.graphql"
                                | "n8n-nodes-base.graphQl"
                        );
                        let max_node_tries = if node.retry_on_fail && !handles_http_internally {
                            node.max_tries.unwrap_or(3).clamp(1, 10)
                        } else {
                            1
                        };
                        let node_base_wait = node.wait_between_tries.unwrap_or(1000).min(10_000);
                        let invoke_once = || {
                            if !handles_http_internally {
                                if let Some(ref chaos) = options.chaos {
                                    if let Some(err) = chaos
                                        .maybe_inject_non_http_node(&node.name, &node.node_type)
                                    {
                                        return Err(err);
                                    }
                                }
                            }
                            execute_builtin_node_with_runtime(
                                node,
                                &inputs,
                                &node_outputs,
                                options,
                                Some(&runtime_meta),
                                &sql_pool,
                                &vector_store,
                                Some(&oauth2_state),
                                node_span_ctx.as_ref(),
                            )
                        };
                        let mut attempt_res = invoke_once();
                        for attempt in 1..max_node_tries {
                            match &attempt_res {
                                Ok(_) => break,
                                Err(e) if is_guard_error(e) => break,
                                Err(_) => {
                                    let delay_ms = node_base_wait
                                        .saturating_mul(1u64 << (attempt - 1).min(10))
                                        .min(30_000);
                                    if delay_ms > 0 {
                                        std::thread::sleep(std::time::Duration::from_millis(
                                            delay_ms,
                                        ));
                                    }
                                    attempt_res = invoke_once();
                                }
                            }
                        }

                        if let (Some(ref cfg), Some(ref cb_key)) = (&cb_cfg, &cb_key_opt) {
                            let failed_call = match &attempt_res {
                                Err(_) => true,
                                Ok(outcome) => !outcome.errors.is_empty(),
                            };
                            if failed_call {
                                active_resilience.circuits.record_failure(
                                    cb_key,
                                    cfg,
                                    now_ms_for_cb,
                                );
                            } else {
                                active_resilience.circuits.record_success(
                                    cb_key,
                                    cfg,
                                    now_ms_for_cb,
                                );
                            }
                        }
                        attempt_res
                    }
                }
            }
        };
        let duration_us = node_t0.elapsed().as_micros() as u64;

        match exec_res {
            Ok(outcome) => {
                let produced_items: usize = outcome
                    .outputs
                    .iter()
                    .fold(0usize, |acc, v| acc.saturating_add(v.len()));
                if let Err(e) = budget.check_item_limit(produced_items, &node.name) {
                    return Err(fail(
                        e,
                        Some(node.name.clone()),
                        node_outputs,
                        trace,
                        errors,
                    ));
                }

                let live_creds = oauth2_state.snapshot_credentials();
                let first_err = outcome
                    .errors
                    .first()
                    .map(|(_, msg)| redact_credential_secrets(msg, &live_creds));
                for (item_idx, msg) in outcome.errors {
                    let safe_msg = redact_credential_secrets(&msg, &live_creds);
                    errors.push(ExecutionErrorRecord {
                        node_name: node.name.clone(),
                        item_index: item_idx,
                        message: safe_msg,
                        continued: true,
                    });
                }
                http_requests.extend(outcome.http_requests);
                sent_emails.extend(outcome.sent_emails);
                if outcome.webhook_response.is_some() {
                    webhook_response = outcome.webhook_response;
                }

                let output_counts: Vec<usize> = outcome.outputs.iter().map(Vec::len).collect();
                if options.trace_collector.is_some() {
                    record_node_span(
                        node,
                        node_span_ctx.as_ref(),
                        node_start_ns,
                        run_index,
                        duration_us,
                        input_count,
                        &output_counts,
                        false,
                        false,
                        first_err.as_deref(),
                        &live_creds,
                    );
                }
                if options.event_bus.is_some() {
                    emit_event(
                        "node.finished",
                        json!({
                            "nodeName": node.name,
                            "nodeType": node.node_type,
                            "runIndex": run_index,
                            "durationUs": duration_us,
                            "outputCounts": output_counts,
                            "error": first_err,
                        }),
                        &live_creds,
                    );
                }
                trace.push(NodeExecutionTrace {
                    node_name: node.name.clone(),
                    node_type: node.node_type.clone(),
                    run_index,
                    duration_us,
                    input_count,
                    output_counts,
                    disabled: false,
                    pinned: false,
                    error: first_err.clone(),
                });
                if let Some(dbg) = debug_collector.as_deref_mut() {
                    if dbg.record_step(
                        wf,
                        node,
                        run_index,
                        duration_us,
                        &inputs,
                        &outcome.outputs,
                        &node_outputs,
                        Some(&runtime_meta),
                        &live_creds,
                        false,
                        false,
                        first_err,
                    ) {
                        node_outputs.insert(node.name.clone(), outcome.outputs.clone());
                        break;
                    }
                }
                node_outputs.insert(node.name.clone(), outcome.outputs.clone());

                // If a Wait node paused in webhook mode, halt downstream propagation cleanly
                if let Some(resume_tok) = outcome.pending_resume {
                    pending_resume = Some(resume_tok);
                    break;
                }

                if let Err(e) = enqueue_downstream(
                    wf,
                    &nodes_by_name,
                    &node.name,
                    &outcome.outputs,
                    &mut pending_inputs,
                    &mut ready_queue,
                    &mut queued_set,
                    &mut deferred_merges,
                    &mut budget,
                ) {
                    return Err(fail(
                        e,
                        Some(node.name.clone()),
                        node_outputs,
                        trace,
                        errors,
                    ));
                }
            }
            Err(err) if is_guard_error(&err) => {
                return Err(fail(
                    err,
                    Some(node.name.clone()),
                    node_outputs,
                    trace,
                    errors,
                ));
            }
            Err(err) => {
                let live_creds_err = oauth2_state.snapshot_credentials();
                let msg = redact_credential_secrets(&err.to_string(), &live_creds_err);
                match node.effective_on_error() {
                    OnErrorMode::StopWorkflow => {
                        if options.trace_collector.is_some() {
                            record_node_span(
                                node,
                                node_span_ctx.as_ref(),
                                node_start_ns,
                                run_index,
                                duration_us,
                                input_count,
                                &[0],
                                false,
                                false,
                                Some(&msg),
                                &live_creds_err,
                            );
                        }
                        let err_wf_opt = match maybe_dispatch_error_workflow(
                            wf,
                            &node.name,
                            &msg,
                            &runtime_meta,
                            options,
                            node_span_ctx.as_ref(),
                        ) {
                            Ok(opt) => opt,
                            Err(e) => {
                                return Err(fail(
                                    e,
                                    Some(node.name.clone()),
                                    node_outputs,
                                    trace,
                                    errors,
                                ));
                            }
                        };
                        if let Some(err_wf_res) = err_wf_opt {
                            errors.push(ExecutionErrorRecord {
                                node_name: node.name.clone(),
                                item_index: None,
                                message: msg.clone(),
                                continued: false,
                            });
                            trace.push(NodeExecutionTrace {
                                node_name: node.name.clone(),
                                node_type: node.node_type.clone(),
                                run_index,
                                duration_us,
                                input_count,
                                output_counts: vec![0],
                                disabled: false,
                                pinned: false,
                                error: Some(msg.clone()),
                            });
                            record_wf_span(
                                OtlpStatusCode::Error,
                                msg,
                                trace.len(),
                                errors.len(),
                                &live_creds_err,
                            );
                            sent_emails.extend(err_wf_res.sent_emails.clone());
                            return Ok((
                                ExecutionResult {
                                    node_outputs,
                                    trace,
                                    errors,
                                    http_requests,
                                    sent_emails,
                                    webhook_response,
                                    pending_resume: None,
                                    error_workflow_result: Some(Box::new(err_wf_res)),
                                    trace_id: wf_span_ctx.as_ref().map(|c| c.trace_id.clone()),
                                    root_span_id: wf_span_ctx.as_ref().map(|c| c.span_id.clone()),
                                    traceparent: wf_span_ctx
                                        .as_ref()
                                        .map(TraceContext::to_traceparent),
                                    total_duration_us: total_t0.elapsed().as_micros() as u64,
                                },
                                live_creds_err,
                            ));
                        }
                        errors.push(ExecutionErrorRecord {
                            node_name: node.name.clone(),
                            item_index: None,
                            message: msg.clone(),
                            continued: false,
                        });
                        trace.push(NodeExecutionTrace {
                            node_name: node.name.clone(),
                            node_type: node.node_type.clone(),
                            run_index,
                            duration_us,
                            input_count,
                            output_counts: vec![0],
                            disabled: false,
                            pinned: false,
                            error: Some(msg.clone()),
                        });
                        if options.event_bus.is_some() {
                            emit_event(
                                "node.finished",
                                json!({
                                    "nodeName": node.name,
                                    "nodeType": node.node_type,
                                    "runIndex": run_index,
                                    "durationUs": duration_us,
                                    "outputCounts": [0],
                                    "error": msg,
                                }),
                                &live_creds_err,
                            );
                        }
                        return Err(fail(
                            err,
                            Some(node.name.clone()),
                            node_outputs,
                            trace,
                            errors,
                        ));
                    }
                    OnErrorMode::ContinueRegularOutput => {
                        if options.trace_collector.is_some() {
                            record_node_span(
                                node,
                                node_span_ctx.as_ref(),
                                node_start_ns,
                                run_index,
                                duration_us,
                                input_count,
                                &[1],
                                false,
                                false,
                                Some(&msg),
                                &live_creds_err,
                            );
                        }
                        let mut m = Map::new();
                        m.insert("error".to_string(), Value::String(msg.clone()));
                        let produced = vec![vec![Value::Object(m)]];
                        errors.push(ExecutionErrorRecord {
                            node_name: node.name.clone(),
                            item_index: None,
                            message: msg.clone(),
                            continued: true,
                        });
                        trace.push(NodeExecutionTrace {
                            node_name: node.name.clone(),
                            node_type: node.node_type.clone(),
                            run_index,
                            duration_us,
                            input_count,
                            output_counts: vec![1],
                            disabled: false,
                            pinned: false,
                            error: Some(msg.clone()),
                        });
                        if let Some(dbg) = debug_collector.as_deref_mut() {
                            if dbg.record_step(
                                wf,
                                node,
                                run_index,
                                duration_us,
                                &inputs,
                                &produced,
                                &node_outputs,
                                Some(&runtime_meta),
                                &live_creds_err,
                                false,
                                false,
                                Some(msg),
                            ) {
                                node_outputs.insert(node.name.clone(), produced.clone());
                                break;
                            }
                        }
                        node_outputs.insert(node.name.clone(), produced.clone());
                        if let Err(e) = enqueue_downstream(
                            wf,
                            &nodes_by_name,
                            &node.name,
                            &produced,
                            &mut pending_inputs,
                            &mut ready_queue,
                            &mut queued_set,
                            &mut deferred_merges,
                            &mut budget,
                        ) {
                            return Err(fail(
                                e,
                                Some(node.name.clone()),
                                node_outputs,
                                trace,
                                errors,
                            ));
                        }
                    }
                    OnErrorMode::ContinueErrorOutput => {
                        if options.trace_collector.is_some() {
                            record_node_span(
                                node,
                                node_span_ctx.as_ref(),
                                node_start_ns,
                                run_index,
                                duration_us,
                                input_count,
                                &[0, 1],
                                false,
                                false,
                                Some(&msg),
                                &live_creds_err,
                            );
                        }
                        let mut m = Map::new();
                        m.insert("error".to_string(), Value::String(msg.clone()));
                        let produced = vec![Vec::new(), vec![Value::Object(m)]];
                        errors.push(ExecutionErrorRecord {
                            node_name: node.name.clone(),
                            item_index: None,
                            message: msg.clone(),
                            continued: true,
                        });
                        trace.push(NodeExecutionTrace {
                            node_name: node.name.clone(),
                            node_type: node.node_type.clone(),
                            run_index,
                            duration_us,
                            input_count,
                            output_counts: vec![0, 1],
                            disabled: false,
                            pinned: false,
                            error: Some(msg.clone()),
                        });
                        if let Some(dbg) = debug_collector.as_deref_mut() {
                            if dbg.record_step(
                                wf,
                                node,
                                run_index,
                                duration_us,
                                &inputs,
                                &produced,
                                &node_outputs,
                                Some(&runtime_meta),
                                &live_creds_err,
                                false,
                                false,
                                Some(msg),
                            ) {
                                node_outputs.insert(node.name.clone(), produced.clone());
                                break;
                            }
                        }
                        node_outputs.insert(node.name.clone(), produced.clone());
                        if let Err(e) = enqueue_downstream(
                            wf,
                            &nodes_by_name,
                            &node.name,
                            &produced,
                            &mut pending_inputs,
                            &mut ready_queue,
                            &mut queued_set,
                            &mut deferred_merges,
                            &mut budget,
                        ) {
                            return Err(fail(
                                e,
                                Some(node.name.clone()),
                                node_outputs,
                                trace,
                                errors,
                            ));
                        }
                    }
                }
            }
        }
    }

    let live_creds = oauth2_state.snapshot_credentials();
    scrub_external_secrets_from_http(&mut http_requests, options.secrets.as_deref());
    scrub_external_secrets_from_trace_and_errors(
        &mut trace,
        &mut errors,
        options.secrets.as_deref(),
    );
    let total_duration_us = total_t0.elapsed().as_micros() as u64;
    let final_status = if pending_resume.is_some() {
        "waiting"
    } else {
        "success"
    };
    let wf_otlp_status = if errors.is_empty() {
        (OtlpStatusCode::Ok, String::new())
    } else {
        (
            OtlpStatusCode::Error,
            errors
                .first()
                .map(|e| e.message.clone())
                .unwrap_or_default(),
        )
    };
    record_wf_span(
        wf_otlp_status.0,
        wf_otlp_status.1,
        trace.len(),
        errors.len(),
        &live_creds,
    );
    emit_event(
        "execution.finished",
        json!({
            "status": final_status,
            "durationUs": total_duration_us,
            "nodeCount": trace.len(),
            "errorCount": errors.len(),
        }),
        &live_creds,
    );
    Ok((
        ExecutionResult {
            node_outputs,
            trace,
            errors,
            http_requests,
            sent_emails,
            webhook_response,
            pending_resume,
            error_workflow_result: None,
            trace_id: wf_span_ctx.as_ref().map(|c| c.trace_id.clone()),
            root_span_id: wf_span_ctx.as_ref().map(|c| c.span_id.clone()),
            traceparent: wf_span_ctx.as_ref().map(TraceContext::to_traceparent),
            total_duration_us,
        },
        live_creds,
    ))
}

fn maybe_dispatch_error_workflow(
    wf: &Workflow,
    failing_node: &str,
    error_message: &str,
    meta: &ExprRuntimeMeta,
    options: &ExecutionOptions,
    parent_span_ctx: Option<&TraceContext>,
) -> Result<Option<ExecutionResult>, EngineError> {
    let Some(ref err_wf_id) = wf.settings.error_workflow else {
        return Ok(None);
    };
    if err_wf_id.trim().is_empty() {
        return Ok(None);
    }
    let Some(err_wf) = options
        .error_workflows
        .get(err_wf_id)
        .or_else(|| options.sub_workflows.get(err_wf_id))
        .cloned()
    else {
        return Ok(None);
    };

    if options.current_subworkflow_depth >= options.max_subworkflow_depth {
        return Err(EngineError::SubworkflowDepthExceeded {
            node: failing_node.to_string(),
            max_depth: options.max_subworkflow_depth,
        });
    }

    let payload = json!({
        "execution": {
            "id": meta.execution_id,
            "url": "",
            "error": {
                "message": error_message,
                "node": failing_node,
            },
            "lastNodeExecuted": failing_node,
            "mode": meta.execution_mode,
        },
        "workflow": {
            "id": meta.workflow_id,
            "name": meta.workflow_name,
        }
    });

    let mut child_opts = options.clone();
    child_opts.current_subworkflow_depth = options.current_subworkflow_depth.saturating_add(1);
    child_opts.event_bus = None;
    child_opts.chaos = None;
    if let Some(pctx) = parent_span_ctx {
        child_opts.trace_context = Some(pctx.clone());
    }
    let mut safe_err_wf = err_wf;
    // Prevent self-looping error workflows unless explicitly chained to another workflow
    if safe_err_wf.settings.error_workflow.as_deref() == Some(err_wf_id.as_str()) {
        safe_err_wf.settings.error_workflow = None;
    }
    let res = execute_workflow_with_options(&safe_err_wf, vec![payload], &child_opts)?;
    Ok(Some(res))
}

type SubworkflowOutcome = (
    Vec<Value>,
    Vec<RecordedHttpRequest>,
    Vec<RecordedEmail>,
    Vec<ExecutionErrorRecord>,
);

fn exec_subworkflow_node(
    parent_wf: &Workflow,
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    options: &ExecutionOptions,
    parent_span_ctx: Option<&TraceContext>,
) -> Result<SubworkflowOutcome, EngineError> {
    if options.current_subworkflow_depth >= options.max_subworkflow_depth {
        return Err(EngineError::SubworkflowDepthExceeded {
            node: node.name.clone(),
            max_depth: options.max_subworkflow_depth,
        });
    }

    let params = &node.parameters;
    let empty = Value::Null;
    let ctx = ExprContext::new(
        items.first().unwrap_or(&empty),
        items,
        0,
        node_outputs,
        meta,
    );

    // Build active call stack first so cycle detection triggers even when the root workflow
    // is not duplicated inside `options.sub_workflows`.
    let mut next_stack = options.subworkflow_call_stack.clone();
    if next_stack.is_empty() {
        let parent_key = parent_wf
            .id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| parent_wf.name.clone());
        if !parent_key.is_empty() {
            next_stack.push(parent_key);
        }
    }

    let check_cycle = |tk: &str, stack: &[String]| -> Result<(), EngineError> {
        if let Some(first_pos) = stack.iter().position(|entry| entry == tk) {
            let is_direct_self = stack.last().is_some_and(|last| last == tk);
            if options.strict_subworkflow_cycle_guard || !is_direct_self {
                let mut cycle_chain: Vec<&str> = stack
                    .get(first_pos..)
                    .unwrap_or(&[])
                    .iter()
                    .map(String::as_str)
                    .collect();
                cycle_chain.push(tk);
                return Err(EngineError::SubworkflowCycleDetected {
                    node: node.name.clone(),
                    cycle: cycle_chain.join(" -> "),
                });
            }
        }
        Ok(())
    };

    let (sub_wf, target_key): (Workflow, Option<String>) = if let Some(inline) =
        params.get("workflowJson")
    {
        let w: Workflow = match inline {
            Value::String(s) => parse_workflow(s)?,
            other => serde_json::from_value(other.clone())?,
        };
        let key =
            w.id.clone()
                .filter(|s| !s.is_empty())
                .or_else(|| (!w.name.is_empty()).then(|| w.name.clone()));
        if let Some(ref tk) = key {
            check_cycle(tk, &next_stack)?;
        }
        (w, key)
    } else if let Some(path_val) = params.get("workflowPath") {
        let path_str = value_to_string(&evaluate_value(path_val, &ctx)?);
        check_cycle(&path_str, &next_stack)?;
        let raw =
            std::fs::read_to_string(&path_str).map_err(|e| EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("failed reading sub-workflow file '{path_str}': {e}"),
            })?;
        let w = parse_workflow(&raw)?;
        (w, Some(path_str))
    } else {
        let raw_id = params
            .get("workflowId")
            .and_then(|v| v.get("value").or(Some(v)))
            .unwrap_or(&Value::Null);
        let wf_id = value_to_string(&evaluate_value(raw_id, &ctx)?);
        check_cycle(&wf_id, &next_stack)?;
        let w = options.sub_workflows.get(&wf_id).cloned().ok_or_else(|| {
            EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("sub-workflow '{wf_id}' not found in registry"),
            }
        })?;
        (w, Some(wf_id))
    };

    if let Some(tk) = target_key {
        next_stack.push(tk);
    }

    let mut child_opts = options.clone();
    child_opts.current_subworkflow_depth = options.current_subworkflow_depth.saturating_add(1);
    child_opts.subworkflow_call_stack = next_stack;
    child_opts.resume_webhook_token = None;
    child_opts.resume_webhook_payload = None;
    child_opts.event_bus = None;
    if let Some(pctx) = parent_span_ctx {
        child_opts.trace_context = Some(pctx.clone());
    }

    let mode = params.get("mode").and_then(Value::as_str).unwrap_or("once");
    let mut all_out = Vec::new();
    let mut all_http = Vec::new();
    let mut all_emails = Vec::new();
    let mut all_errs = Vec::new();

    if mode == "each" {
        for item in items {
            let child_res =
                execute_workflow_with_options(&sub_wf, vec![item.clone()], &child_opts)?;
            all_http.extend(child_res.http_requests.clone());
            all_emails.extend(child_res.sent_emails.clone());
            all_errs.extend(child_res.errors.clone());
            all_out.extend(extract_terminal_output(&child_res));
        }
    } else {
        let child_res = execute_workflow_with_options(&sub_wf, items.to_vec(), &child_opts)?;
        all_http.extend(child_res.http_requests.clone());
        all_emails.extend(child_res.sent_emails.clone());
        all_errs.extend(child_res.errors.clone());
        all_out.extend(extract_terminal_output(&child_res));
    }

    Ok((all_out, all_http, all_emails, all_errs))
}

fn extract_terminal_output(res: &ExecutionResult) -> Vec<Value> {
    for step in res.trace.iter().rev() {
        if let Some(branches) = res.node_outputs.get(&step.node_name) {
            if let Some(first_branch) = branches.first() {
                if !first_branch.is_empty() {
                    return first_branch.clone();
                }
            }
        }
    }
    Vec::new()
}

fn exec_split_in_batches_step(
    node: &WorkflowNode,
    primary_items: Vec<Value>,
    has_loop: bool,
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    state: &mut BatchLoopState,
    max_items: usize,
) -> Result<Vec<Vec<Value>>, EngineError> {
    // Support n8n v3 `options.reset` (boolean or expression) to restart the loop cleanly
    let reset_requested = if state.active {
        if let Some(reset_param) = node
            .parameters
            .get("options")
            .and_then(|o| o.get("reset"))
            .or_else(|| node.parameters.get("reset"))
        {
            let empty = Value::Null;
            let ctx = ExprContext::new(
                primary_items.first().unwrap_or(&empty),
                &primary_items,
                0,
                node_outputs,
                meta,
            );
            let evaluated = evaluate_value(reset_param, &ctx)?;
            match evaluated {
                Value::Bool(b) => b,
                Value::String(ref s) => s.eq_ignore_ascii_case("true"),
                Value::Number(ref n) => n.as_f64().is_some_and(|v| v != 0.0),
                _ => false,
            }
        } else {
            false
        }
    } else {
        false
    };

    if reset_requested {
        state.active = false;
        state.remaining_batches.clear();
        state.processed_items.clear();
        state.original_items.clear();
        state.batch_index = 0;
        state.total_batches = 0;
    }

    let attach_batch_meta = node
        .parameters
        .get("options")
        .and_then(|o| o.get("includeBatchMeta"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if !state.active {
        let empty = Value::Null;
        let ctx = ExprContext::new(
            primary_items.first().unwrap_or(&empty),
            &primary_items,
            0,
            node_outputs,
            meta,
        );
        let batch_size = match node.parameters.get("batchSize") {
            Some(v) => {
                let ev = evaluate_value(v, &ctx)?;
                (value_to_f64(&ev) as usize).max(1)
            }
            None => 1,
        };

        if primary_items.is_empty() {
            return Ok(vec![Vec::new(), Vec::new()]);
        }

        let mut chunks: VecDeque<Vec<Value>> = primary_items
            .chunks(batch_size)
            .map(|c| c.to_vec())
            .collect();
        let total_batches = chunks.len();
        let mut first_batch = chunks.pop_front().unwrap_or_default();
        if attach_batch_meta {
            tag_batch_items(&mut first_batch, 0, total_batches);
        }

        if has_loop {
            state.remaining_batches = chunks;
            state.processed_items.clear();
            state.original_items = primary_items;
            state.batch_index = 1;
            state.total_batches = total_batches;
            state.active = true;
            // Output 0 (done) is empty while loop runs; Output 1 (loop) carries first batch
            Ok(vec![Vec::new(), first_batch])
        } else {
            // Without a loop-back connection, emit all items on done (0) and first batch on loop (1)
            Ok(vec![primary_items, first_batch])
        }
    } else {
        // Returning from loop body
        let next_len = state
            .processed_items
            .len()
            .saturating_add(primary_items.len());
        if next_len > max_items {
            return Err(EngineError::MaxItemsExceeded {
                max_items,
                actual_items: next_len,
                node: node.name.clone(),
            });
        }
        state.processed_items.extend(primary_items);
        if let Some(mut next_batch) = state.remaining_batches.pop_front() {
            let current_batch_idx = state.batch_index;
            state.batch_index = state.batch_index.saturating_add(1);
            if attach_batch_meta {
                tag_batch_items(&mut next_batch, current_batch_idx, state.total_batches);
            }
            Ok(vec![Vec::new(), next_batch])
        } else {
            state.active = false;
            let done_items = if state.processed_items.is_empty() {
                std::mem::take(&mut state.original_items)
            } else {
                std::mem::take(&mut state.processed_items)
            };
            state.original_items.clear();
            state.batch_index = 0;
            state.total_batches = 0;
            Ok(vec![done_items, Vec::new()])
        }
    }
}

fn tag_batch_items(batch: &mut [Value], batch_index: usize, total_batches: usize) {
    let no_items_left = batch_index.saturating_add(1) >= total_batches;
    for item in batch.iter_mut() {
        if let Some(obj) = item.as_object_mut() {
            obj.insert("_batchIndex".to_string(), Value::from(batch_index));
            obj.insert("_totalBatches".to_string(), Value::from(total_batches));
            obj.insert("_noItemsLeft".to_string(), Value::Bool(no_items_left));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn enqueue_downstream(
    wf: &Workflow,
    nodes_by_name: &BTreeMap<&str, &WorkflowNode>,
    source_name: &str,
    produced: &[Vec<Value>],
    pending_inputs: &mut BTreeMap<String, BTreeMap<usize, Vec<Value>>>,
    ready_queue: &mut VecDeque<String>,
    queued_set: &mut BTreeSet<String>,
    deferred_merges: &mut BTreeSet<String>,
    budget: &mut ExecutionBudget,
) -> Result<(), EngineError> {
    let Some(conns) = wf.connections.get(source_name) else {
        return Ok(());
    };

    for (branch_idx, targets_opt) in conns.main.iter().enumerate() {
        let Some(targets) = targets_opt else {
            continue;
        };
        let branch_items = produced.get(branch_idx).map(Vec::as_slice).unwrap_or(&[]);
        if branch_items.is_empty() {
            continue;
        }
        let branch_value_nodes =
            count_slice_value_nodes(branch_items, budget.remaining_value_nodes()).ok_or_else(
                || EngineError::MaxPayloadExceeded {
                    max_value_nodes: budget.max_value_nodes,
                    node: source_name.to_string(),
                },
            )?;
        for target in targets {
            let Some(target_node) = nodes_by_name.get(target.node.as_str()).copied() else {
                continue;
            };
            budget.reserve_enqueue(branch_items.len(), branch_value_nodes, &target.node)?;
            let slots = pending_inputs.entry(target.node.clone()).or_default();
            slots
                .entry(target.index)
                .or_default()
                .extend(branch_items.iter().cloned());

            if target_node.node_type == "n8n-nodes-base.merge"
                || target_node.node_type == "n8n-nodes-base.compareDatasets"
            {
                deferred_merges.insert(target.node.clone());
            } else if queued_set.insert(target.node.clone()) {
                ready_queue.push_back(target.node.clone());
            }
        }
    }
    Ok(())
}

fn select_next_merge(deferred: &BTreeSet<String>, wf: &Workflow) -> String {
    for candidate in deferred {
        let blocked_by_other = deferred
            .iter()
            .any(|other| other != candidate && can_reach(wf, other, candidate));
        if !blocked_by_other {
            return candidate.clone();
        }
    }
    deferred.iter().next().cloned().unwrap_or_default()
}

fn can_reach(wf: &Workflow, from: &str, goal: &str) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(from);
    visited.insert(from);

    while let Some(curr) = queue.pop_front() {
        let Some(conns) = wf.connections.get(curr) else {
            continue;
        };
        for targets in conns.main.iter().flatten() {
            for t in targets {
                if t.node == goal {
                    return true;
                }
                if visited.insert(t.node.as_str()) {
                    queue.push_back(t.node.as_str());
                }
            }
        }
    }
    false
}

fn has_loop_back_from_branch(wf: &Workflow, node_name: &str, branch_idx: usize) -> bool {
    let Some(conns) = wf.connections.get(node_name) else {
        return false;
    };
    let targets = conns.branch_targets(branch_idx);
    for t in targets {
        if t.node == node_name || can_reach(wf, &t.node, node_name) {
            return true;
        }
    }
    false
}
