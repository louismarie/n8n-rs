use crate::code_node::DEFAULT_CODE_MAX_INSTRUCTIONS;
use crate::error::EngineError;
use crate::expr::{evaluate_value, value_to_f64, value_to_string, ExprContext};
use crate::http_client::RecordedHttpRequest;
use crate::nodes::execute_builtin_node_with_options;
use crate::nodes_ext::WebhookResponseSpec;
use crate::storage::CredentialRecord;
use crate::workflow::{parse_workflow, unwrap_n8n_item, OnErrorMode, Workflow, WorkflowNode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    pub sub_workflows: BTreeMap<String, Workflow>,
    pub credentials: BTreeMap<String, CredentialRecord>,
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
            sub_workflows: BTreeMap::new(),
            credentials: BTreeMap::new(),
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
    )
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_response: Option<WebhookResponseSpec>,
    pub total_duration_us: u64,
}

#[derive(Debug, Default)]
struct BatchLoopState {
    remaining_batches: VecDeque<Vec<Value>>,
    processed_items: Vec<Value>,
    original_items: Vec<Value>,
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
    let total_t0 = Instant::now();

    if wf.nodes.is_empty() {
        return Err(EngineError::InvalidWorkflow("workflow has no nodes".into()));
    }

    let nodes_by_name: BTreeMap<&str, &WorkflowNode> =
        wf.nodes.iter().map(|n| (n.name.as_str(), n)).collect();

    let triggers: Vec<&WorkflowNode> = wf.nodes.iter().filter(|n| n.is_trigger()).collect();
    if triggers.is_empty() {
        return Err(EngineError::InvalidWorkflow("no trigger node".into()));
    }

    let mut node_outputs: BTreeMap<String, Vec<Vec<Value>>> = BTreeMap::new();
    let mut trace: Vec<NodeExecutionTrace> = Vec::new();
    let mut errors: Vec<ExecutionErrorRecord> = Vec::new();
    let mut http_requests: Vec<RecordedHttpRequest> = Vec::new();
    let mut webhook_response: Option<WebhookResponseSpec> = None;

    let mut pending_inputs: BTreeMap<String, BTreeMap<usize, Vec<Value>>> = BTreeMap::new();
    let mut ready_queue: VecDeque<String> = VecDeque::new();
    let mut queued_set: BTreeSet<String> = BTreeSet::new();
    let mut deferred_merges: BTreeSet<String> = BTreeSet::new();
    let mut batch_states: BTreeMap<String, BatchLoopState> = BTreeMap::new();
    let mut run_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut budget = ExecutionBudget::new(options);

    // Seed all trigger nodes in deterministic order
    let initial_value_nodes = count_slice_value_nodes(&input_items, budget.remaining_value_nodes())
        .ok_or_else(|| EngineError::MaxPayloadExceeded {
            max_value_nodes: options.max_value_nodes,
            node: triggers.first().map(|t| t.name.clone()).unwrap_or_default(),
        })?;
    for trigger in triggers {
        budget.reserve_enqueue(input_items.len(), initial_value_nodes, &trigger.name)?;
        let slots = pending_inputs.entry(trigger.name.clone()).or_default();
        slots
            .entry(0)
            .or_default()
            .extend(input_items.iter().cloned());
        if queued_set.insert(trigger.name.clone()) {
            ready_queue.push_back(trigger.name.clone());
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
            return Err(EngineError::MaxStepsExceeded {
                max_steps: options.max_steps,
                last_node: next_name,
            });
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
            return Err(EngineError::CycleDetected(node.name.clone()));
        }

        let inputs = pending_inputs.remove(&node.name).unwrap_or_default();
        let input_count: usize = inputs
            .values()
            .fold(0usize, |acc, v| acc.saturating_add(v.len()));
        budget.release_pending(input_count);
        budget.check_item_limit(input_count, &node.name)?;
        let node_t0 = Instant::now();

        // 1. Check pinData override
        if let Some(pinned_raw) = wf.pin_data.get(&node.name) {
            budget.check_item_limit(pinned_raw.len(), &node.name)?;
            let pinned_items: Vec<Value> = pinned_raw.iter().map(unwrap_n8n_item).collect();
            let produced = vec![pinned_items];
            let duration_us = node_t0.elapsed().as_micros() as u64;
            let output_counts = produced.iter().map(Vec::len).collect();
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
            enqueue_downstream(
                wf,
                &nodes_by_name,
                &node.name,
                &produced,
                &mut pending_inputs,
                &mut ready_queue,
                &mut queued_set,
                &mut deferred_merges,
                &mut budget,
            )?;
            continue;
        }

        // 2. Disabled node passthrough
        if node.disabled {
            let primary = inputs.get(&0).cloned().unwrap_or_default();
            let produced = vec![primary];
            let duration_us = node_t0.elapsed().as_micros() as u64;
            let output_counts = produced.iter().map(Vec::len).collect();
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
            enqueue_downstream(
                wf,
                &nodes_by_name,
                &node.name,
                &produced,
                &mut pending_inputs,
                &mut ready_queue,
                &mut queued_set,
                &mut deferred_merges,
                &mut budget,
            )?;
            continue;
        }

        // 3. SplitInBatches loop state machine
        if node.node_type == "n8n-nodes-base.splitInBatches" {
            let primary = inputs.get(&0).cloned().unwrap_or_default();
            let has_loop = has_loop_back_from_branch(wf, &node.name, 1);
            let produced = exec_split_in_batches_step(
                node,
                primary,
                has_loop,
                &node_outputs,
                batch_states.entry(node.name.clone()).or_default(),
                options.max_items,
            )?;
            let produced_items: usize = produced
                .iter()
                .fold(0usize, |acc, v| acc.saturating_add(v.len()));
            budget.check_item_limit(produced_items, &node.name)?;
            let duration_us = node_t0.elapsed().as_micros() as u64;
            let output_counts = produced.iter().map(Vec::len).collect();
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
            enqueue_downstream(
                wf,
                &nodes_by_name,
                &node.name,
                &produced,
                &mut pending_inputs,
                &mut ready_queue,
                &mut queued_set,
                &mut deferred_merges,
                &mut budget,
            )?;
            continue;
        }

        // 4. Execute sub-workflow node (`n8n-nodes-base.executeWorkflow`) with cycle depth guard
        if node.node_type == "n8n-nodes-base.executeWorkflow" {
            let primary = inputs.get(&0).cloned().unwrap_or_default();
            let sub_res = exec_subworkflow_node(node, &primary, &node_outputs, options);
            let duration_us = node_t0.elapsed().as_micros() as u64;
            match sub_res {
                Ok((produced_items, sub_http, sub_errs)) => {
                    budget.check_item_limit(produced_items.len(), &node.name)?;
                    http_requests.extend(sub_http);
                    errors.extend(sub_errs);
                    let produced = vec![produced_items];
                    let output_counts = produced.iter().map(Vec::len).collect();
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
                    enqueue_downstream(
                        wf,
                        &nodes_by_name,
                        &node.name,
                        &produced,
                        &mut pending_inputs,
                        &mut ready_queue,
                        &mut queued_set,
                        &mut deferred_merges,
                        &mut budget,
                    )?;
                    continue;
                }
                Err(err) if is_guard_error(&err) => return Err(err),
                Err(err) => {
                    let msg = err.to_string();
                    match node.effective_on_error() {
                        OnErrorMode::StopWorkflow => return Err(err),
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
                            enqueue_downstream(
                                wf,
                                &nodes_by_name,
                                &node.name,
                                &produced,
                                &mut pending_inputs,
                                &mut ready_queue,
                                &mut queued_set,
                                &mut deferred_merges,
                                &mut budget,
                            )?;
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
                            enqueue_downstream(
                                wf,
                                &nodes_by_name,
                                &node.name,
                                &produced,
                                &mut pending_inputs,
                                &mut ready_queue,
                                &mut queued_set,
                                &mut deferred_merges,
                                &mut budget,
                            )?;
                            continue;
                        }
                    }
                }
            }
        }

        // 5. Execute built-in node
        let exec_res = execute_builtin_node_with_options(node, &inputs, &node_outputs, options);
        let duration_us = node_t0.elapsed().as_micros() as u64;

        match exec_res {
            Ok(outcome) => {
                let produced_items: usize = outcome
                    .outputs
                    .iter()
                    .fold(0usize, |acc, v| acc.saturating_add(v.len()));
                budget.check_item_limit(produced_items, &node.name)?;

                let first_err = outcome.errors.first().map(|(_, msg)| msg.clone());
                for (item_idx, msg) in outcome.errors {
                    errors.push(ExecutionErrorRecord {
                        node_name: node.name.clone(),
                        item_index: item_idx,
                        message: msg,
                        continued: true,
                    });
                }
                http_requests.extend(outcome.http_requests);
                if outcome.webhook_response.is_some() {
                    webhook_response = outcome.webhook_response;
                }

                let output_counts = outcome.outputs.iter().map(Vec::len).collect();
                trace.push(NodeExecutionTrace {
                    node_name: node.name.clone(),
                    node_type: node.node_type.clone(),
                    run_index,
                    duration_us,
                    input_count,
                    output_counts,
                    disabled: false,
                    pinned: false,
                    error: first_err,
                });
                node_outputs.insert(node.name.clone(), outcome.outputs.clone());
                enqueue_downstream(
                    wf,
                    &nodes_by_name,
                    &node.name,
                    &outcome.outputs,
                    &mut pending_inputs,
                    &mut ready_queue,
                    &mut queued_set,
                    &mut deferred_merges,
                    &mut budget,
                )?;
            }
            Err(err) if is_guard_error(&err) => {
                return Err(err);
            }
            Err(err) => {
                let msg = err.to_string();
                match node.effective_on_error() {
                    OnErrorMode::StopWorkflow => {
                        return Err(err);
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
                        enqueue_downstream(
                            wf,
                            &nodes_by_name,
                            &node.name,
                            &produced,
                            &mut pending_inputs,
                            &mut ready_queue,
                            &mut queued_set,
                            &mut deferred_merges,
                            &mut budget,
                        )?;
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
                        enqueue_downstream(
                            wf,
                            &nodes_by_name,
                            &node.name,
                            &produced,
                            &mut pending_inputs,
                            &mut ready_queue,
                            &mut queued_set,
                            &mut deferred_merges,
                            &mut budget,
                        )?;
                    }
                }
            }
        }
    }

    Ok(ExecutionResult {
        node_outputs,
        trace,
        errors,
        http_requests,
        webhook_response,
        total_duration_us: total_t0.elapsed().as_micros() as u64,
    })
}

type SubworkflowOutcome = (
    Vec<Value>,
    Vec<RecordedHttpRequest>,
    Vec<ExecutionErrorRecord>,
);

fn exec_subworkflow_node(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    options: &ExecutionOptions,
) -> Result<SubworkflowOutcome, EngineError> {
    if options.current_subworkflow_depth >= options.max_subworkflow_depth {
        return Err(EngineError::SubworkflowDepthExceeded {
            node: node.name.clone(),
            max_depth: options.max_subworkflow_depth,
        });
    }

    let params = &node.parameters;
    let empty = Value::Null;
    let ctx = ExprContext {
        item: items.first().unwrap_or(&empty),
        items,
        item_index: 0,
        node_outputs,
    };

    let sub_wf: Workflow = if let Some(inline) = params.get("workflowJson") {
        match inline {
            Value::String(s) => parse_workflow(s)?,
            other => serde_json::from_value(other.clone())?,
        }
    } else if let Some(path_val) = params.get("workflowPath") {
        let path_str = value_to_string(&evaluate_value(path_val, &ctx)?);
        let raw =
            std::fs::read_to_string(&path_str).map_err(|e| EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("failed reading sub-workflow file '{path_str}': {e}"),
            })?;
        parse_workflow(&raw)?
    } else {
        let raw_id = params
            .get("workflowId")
            .and_then(|v| v.get("value").or(Some(v)))
            .unwrap_or(&Value::Null);
        let wf_id = value_to_string(&evaluate_value(raw_id, &ctx)?);
        options.sub_workflows.get(&wf_id).cloned().ok_or_else(|| {
            EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("sub-workflow '{wf_id}' not found in registry"),
            }
        })?
    };

    let mut child_opts = options.clone();
    child_opts.current_subworkflow_depth = options.current_subworkflow_depth.saturating_add(1);

    let mode = params.get("mode").and_then(Value::as_str).unwrap_or("once");
    let mut all_out = Vec::new();
    let mut all_http = Vec::new();
    let mut all_errs = Vec::new();

    if mode == "each" {
        for item in items {
            let child_res =
                execute_workflow_with_options(&sub_wf, vec![item.clone()], &child_opts)?;
            all_http.extend(child_res.http_requests.clone());
            all_errs.extend(child_res.errors.clone());
            all_out.extend(extract_terminal_output(&child_res));
        }
    } else {
        let child_res = execute_workflow_with_options(&sub_wf, items.to_vec(), &child_opts)?;
        all_http.extend(child_res.http_requests.clone());
        all_errs.extend(child_res.errors.clone());
        all_out.extend(extract_terminal_output(&child_res));
    }

    Ok((all_out, all_http, all_errs))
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
    state: &mut BatchLoopState,
    max_items: usize,
) -> Result<Vec<Vec<Value>>, EngineError> {
    if !state.active {
        let empty = Value::Null;
        let ctx = ExprContext {
            item: primary_items.first().unwrap_or(&empty),
            items: &primary_items,
            item_index: 0,
            node_outputs,
        };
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
        let first_batch = chunks.pop_front().unwrap_or_default();

        if has_loop {
            state.remaining_batches = chunks;
            state.processed_items.clear();
            state.original_items = primary_items;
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
        if let Some(next_batch) = state.remaining_batches.pop_front() {
            Ok(vec![Vec::new(), next_batch])
        } else {
            state.active = false;
            let done_items = if state.processed_items.is_empty() {
                std::mem::take(&mut state.original_items)
            } else {
                std::mem::take(&mut state.processed_items)
            };
            state.original_items.clear();
            Ok(vec![done_items, Vec::new()])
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
