use crate::engine::{
    execute_workflow_with_debug, execute_workflow_with_options, ExecutionErrorRecord,
    ExecutionOptions,
};
use crate::error::EngineError;
use crate::expr::{evaluate_value, ExprContext, ExprRuntimeMeta};
use crate::storage::{redact_dlq_payload, redact_dlq_string, CredentialRecord};
use crate::workflow::{OnErrorMode, Workflow, WorkflowNode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Configuration for step-through workflow debugging.
#[derive(Debug, Clone)]
pub struct DebugOptions {
    /// Node names where execution breaks and captures a full redacted state snapshot.
    pub breakpoints: BTreeSet<String>,
    /// When `true` (default) and a breakpoint node finishes executing, halt before downstream nodes.
    pub stop_on_breakpoint: bool,
    /// When `true` (default), capture redacted input/output item snapshots at every step.
    pub dump_state: bool,
    /// When `true` (default), capture per-parameter `={{ ... }}` expression evaluation traces.
    pub trace_expressions: bool,
}

impl Default for DebugOptions {
    fn default() -> Self {
        Self {
            breakpoints: BTreeSet::new(),
            stop_on_breakpoint: true,
            dump_state: true,
            trace_expressions: true,
        }
    }
}

/// Trace of a single `={{ ... }}` expression evaluation on a node parameter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExpressionTrace {
    pub param_path: String,
    pub item_index: usize,
    pub expression: String,
    pub result: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Branch routing decision emitted by a node execution step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchRoutingDecision {
    pub output_branch: usize,
    pub branch_label: String,
    pub item_count: usize,
    pub targets: Vec<String>,
}

/// Strictly secret-redacted per-node snapshot captured during step-through debugging.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DebugStepSnapshot {
    pub step_index: usize,
    pub node_name: String,
    pub node_type: String,
    pub run_index: usize,
    pub duration_us: u64,
    pub breakpoint_hit: bool,
    pub input_count: usize,
    pub output_counts: Vec<usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inputs: BTreeMap<usize, Vec<Value>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expression_traces: Vec<ExpressionTrace>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branch_decisions: Vec<BranchRoutingDecision>,
    pub disabled: bool,
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Complete step-through debugger report (strictly secret-redacted).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DebugSessionReport {
    pub workflow_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at_breakpoint: Option<String>,
    pub completed: bool,
    pub breakpoints: BTreeSet<String>,
    pub steps: Vec<DebugStepSnapshot>,
    pub node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
    pub errors: Vec<ExecutionErrorRecord>,
    pub total_duration_us: u64,
}

/// Per-node latency & item throughput statistics across `runs` executions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeProfileStats {
    pub node_name: String,
    pub node_type: String,
    pub executions: usize,
    pub total_items_in: usize,
    pub total_items_out: usize,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub max_us: u64,
    pub avg_us: f64,
    pub total_us: u64,
    pub pct_of_total_time: f64,
    pub items_per_sec: f64,
}

/// Single flamegraph bar / folded-stack frame for a profiled node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FlamegraphFrame {
    pub node_name: String,
    pub node_type: String,
    pub total_us: u64,
    pub pct_of_total: f64,
    pub bar: String,
    pub folded: String,
}

/// Complete multi-run latency & throughput profiler summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProfileReport {
    pub workflow_name: String,
    pub runs: usize,
    pub input_items_per_run: usize,
    pub total_items_processed: usize,
    pub total_duration_us: u64,
    pub run_min_us: u64,
    pub run_p50_us: u64,
    pub run_p95_us: u64,
    pub run_max_us: u64,
    pub workflow_items_per_sec: f64,
    pub nodes: Vec<NodeProfileStats>,
    pub flamegraph: Vec<FlamegraphFrame>,
}

/// Internal collector invoked by the engine during `debug_workflow`.
pub(crate) struct DebugCollector {
    pub(crate) options: DebugOptions,
    pub(crate) steps: Vec<DebugStepSnapshot>,
    pub(crate) stopped_at_breakpoint: Option<String>,
}

impl DebugCollector {
    pub(crate) fn new(options: DebugOptions) -> Self {
        Self {
            options,
            steps: Vec::new(),
            stopped_at_breakpoint: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_step(
        &mut self,
        wf: &Workflow,
        node: &WorkflowNode,
        run_index: usize,
        duration_us: u64,
        inputs: &BTreeMap<usize, Vec<Value>>,
        produced: &[Vec<Value>],
        prior_node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
        meta: Option<&ExprRuntimeMeta>,
        credentials: &BTreeMap<String, CredentialRecord>,
        disabled: bool,
        pinned: bool,
        error: Option<String>,
    ) -> bool {
        let step_index = self.steps.len();
        let breakpoint_hit = self.options.breakpoints.contains(&node.name);
        let input_count: usize = inputs
            .values()
            .fold(0usize, |acc, v| acc.saturating_add(v.len()));
        let output_counts: Vec<usize> = produced.iter().map(Vec::len).collect();

        let redacted_inputs = if self.options.dump_state || breakpoint_hit {
            inputs
                .iter()
                .map(|(&slot, items)| {
                    (
                        slot,
                        items
                            .iter()
                            .map(|v| redact_dlq_payload(v, credentials))
                            .collect(),
                    )
                })
                .collect()
        } else {
            BTreeMap::new()
        };

        let redacted_outputs = if self.options.dump_state || breakpoint_hit {
            produced
                .iter()
                .map(|branch| {
                    branch
                        .iter()
                        .map(|v| redact_dlq_payload(v, credentials))
                        .collect()
                })
                .collect()
        } else {
            Vec::new()
        };

        let expression_traces = if self.options.trace_expressions && !disabled && !pinned {
            collect_expression_traces(node, inputs, prior_node_outputs, meta, credentials)
        } else {
            Vec::new()
        };

        let branch_decisions = compute_branch_decisions(wf, node, produced);
        let redacted_error = error.map(|e| redact_dlq_string(&e, credentials));

        self.steps.push(DebugStepSnapshot {
            step_index,
            node_name: node.name.clone(),
            node_type: node.node_type.clone(),
            run_index,
            duration_us,
            breakpoint_hit,
            input_count,
            output_counts,
            inputs: redacted_inputs,
            outputs: redacted_outputs,
            expression_traces,
            branch_decisions,
            disabled,
            pinned,
            error: redacted_error,
        });

        if breakpoint_hit && self.options.stop_on_breakpoint {
            self.stopped_at_breakpoint = Some(node.name.clone());
            true
        } else {
            false
        }
    }
}

fn collect_expression_traces(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
    prior_node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Vec<ExpressionTrace> {
    let mut expr_paths: Vec<(String, String)> = Vec::new();
    find_param_expressions(&node.parameters, "", &mut expr_paths);
    if expr_paths.is_empty() {
        return Vec::new();
    }

    let primary_items = inputs.get(&0).map(Vec::as_slice).unwrap_or(&[]);
    let eval_items: Vec<Value> = if primary_items.is_empty() {
        vec![Value::Object(serde_json::Map::new())]
    } else {
        primary_items.to_vec()
    };

    let mut traces = Vec::new();
    for (item_idx, item) in eval_items.iter().enumerate() {
        let ctx = ExprContext::new(item, &eval_items, item_idx, prior_node_outputs, meta);
        for (path, raw_expr) in &expr_paths {
            let safe_expr = redact_dlq_string(raw_expr, credentials);
            match evaluate_value(&Value::String(raw_expr.clone()), &ctx) {
                Ok(val) => {
                    traces.push(ExpressionTrace {
                        param_path: path.clone(),
                        item_index: item_idx,
                        expression: safe_expr,
                        result: redact_dlq_payload(&val, credentials),
                        error: None,
                    });
                }
                Err(e) => {
                    traces.push(ExpressionTrace {
                        param_path: path.clone(),
                        item_index: item_idx,
                        expression: safe_expr,
                        result: Value::Null,
                        error: Some(redact_dlq_string(&e.to_string(), credentials)),
                    });
                }
            }
        }
    }
    traces
}

fn find_param_expressions(val: &Value, prefix: &str, out: &mut Vec<(String, String)>) {
    match val {
        Value::String(s) if s.starts_with('=') || (s.contains("{{") && s.contains("}}")) => {
            out.push((prefix.to_string(), s.clone()));
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            for (k, v) in sorted {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                find_param_expressions(v, &next, out);
            }
        }
        Value::Array(arr) => {
            for (i, v) in arr.iter().enumerate() {
                let next = format!("{prefix}[{i}]");
                find_param_expressions(v, &next, out);
            }
        }
        _ => {}
    }
}

fn compute_branch_decisions(
    wf: &Workflow,
    node: &WorkflowNode,
    produced: &[Vec<Value>],
) -> Vec<BranchRoutingDecision> {
    let conns = wf.connections.get(&node.name);
    let mut decisions = Vec::with_capacity(produced.len());
    for (branch_idx, items) in produced.iter().enumerate() {
        let targets: Vec<String> = conns
            .and_then(|c| c.main.get(branch_idx))
            .and_then(|opt| opt.as_ref())
            .map(|list| list.iter().map(|t| t.node.clone()).collect())
            .unwrap_or_default();
        let branch_label = label_for_branch(node, branch_idx, produced.len());
        decisions.push(BranchRoutingDecision {
            output_branch: branch_idx,
            branch_label,
            item_count: items.len(),
            targets,
        });
    }
    decisions
}

fn label_for_branch(node: &WorkflowNode, branch_idx: usize, total_branches: usize) -> String {
    match node.node_type.as_str() {
        "n8n-nodes-base.if" => match branch_idx {
            0 => "true".to_string(),
            1 => "false".to_string(),
            n => format!("branch_{n}"),
        },
        "n8n-nodes-base.filter" => match branch_idx {
            0 => "kept".to_string(),
            1 => "discarded".to_string(),
            n => format!("branch_{n}"),
        },
        "n8n-nodes-base.splitInBatches" | "n8n-nodes-base.loopOverItems" => match branch_idx {
            0 => "done".to_string(),
            1 => "loop".to_string(),
            n => format!("branch_{n}"),
        },
        "n8n-nodes-base.switch" => {
            if branch_idx + 1 == total_branches && total_branches > 1 {
                format!("output_{branch_idx}")
            } else {
                format!("rule_{branch_idx}")
            }
        }
        _ => {
            if node.effective_on_error() == OnErrorMode::ContinueErrorOutput && branch_idx == 1 {
                "error".to_string()
            } else if total_branches == 1 {
                "main".to_string()
            } else {
                format!("main[{branch_idx}]")
            }
        }
    }
}

/// Executes a workflow under the step-through debugger, capturing strictly secret-redacted
/// per-node input/output snapshots, expression evaluation traces, and branch routing decisions.
pub fn debug_workflow(
    wf: &Workflow,
    input_items: Vec<Value>,
    options: &ExecutionOptions,
    debug_options: &DebugOptions,
) -> Result<DebugSessionReport, EngineError> {
    let mut collector = DebugCollector::new(debug_options.clone());
    let (res, live_creds) =
        execute_workflow_with_debug(wf, input_items, options, Some(&mut collector))?;

    let mut redacted_outputs = BTreeMap::new();
    for (node_name, branches) in &res.node_outputs {
        let safe_branches: Vec<Vec<Value>> = branches
            .iter()
            .map(|b| {
                b.iter()
                    .map(|v| redact_dlq_payload(v, &live_creds))
                    .collect()
            })
            .collect();
        redacted_outputs.insert(node_name.clone(), safe_branches);
    }

    let redacted_errors: Vec<ExecutionErrorRecord> = res
        .errors
        .into_iter()
        .map(|e| ExecutionErrorRecord {
            node_name: e.node_name,
            item_index: e.item_index,
            message: redact_dlq_string(&e.message, &live_creds),
            continued: e.continued,
        })
        .collect();

    let stopped = collector.stopped_at_breakpoint.clone();
    Ok(DebugSessionReport {
        workflow_name: wf.name.clone(),
        completed: stopped.is_none(),
        stopped_at_breakpoint: stopped,
        breakpoints: debug_options.breakpoints.clone(),
        steps: collector.steps,
        node_outputs: redacted_outputs,
        errors: redacted_errors,
        total_duration_us: res.total_duration_us,
    })
}

/// Nearest-rank percentile (`pct` in `0.0..=100.0`) over a pre-sorted slice of microsecond samples.
pub fn percentile_u64(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let clamped = pct.clamp(0.0, 100.0);
    let rank = ((clamped / 100.0) * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted.get(idx).copied().unwrap_or(0)
}

/// Profiles a workflow over `runs` iterations, producing deterministic per-node p50/p95/max
/// latency metrics, item throughput, and an ASCII + folded-stack flamegraph summary.
pub fn profile_workflow(
    wf: &Workflow,
    input_items: &[Value],
    options: &ExecutionOptions,
    runs: usize,
) -> Result<ProfileReport, EngineError> {
    let effective_runs = runs.max(1);
    let mut run_durations: Vec<u64> = Vec::with_capacity(effective_runs);

    struct NodeAccum {
        node_type: String,
        durations: Vec<u64>,
        total_items_in: usize,
        total_items_out: usize,
    }
    let mut per_node: BTreeMap<String, NodeAccum> = BTreeMap::new();

    for _ in 0..effective_runs {
        let res = execute_workflow_with_options(wf, input_items.to_vec(), options)?;
        run_durations.push(res.total_duration_us);
        for step in &res.trace {
            let entry = per_node
                .entry(step.node_name.clone())
                .or_insert_with(|| NodeAccum {
                    node_type: step.node_type.clone(),
                    durations: Vec::new(),
                    total_items_in: 0,
                    total_items_out: 0,
                });
            entry.durations.push(step.duration_us);
            entry.total_items_in = entry.total_items_in.saturating_add(step.input_count);
            let out_sum: usize = step
                .output_counts
                .iter()
                .fold(0usize, |acc, &c| acc.saturating_add(c));
            entry.total_items_out = entry.total_items_out.saturating_add(out_sum);
        }
    }

    run_durations.sort_unstable();
    let total_duration_us: u64 = run_durations
        .iter()
        .fold(0u64, |acc, &d| acc.saturating_add(d));
    let total_node_us: u64 = per_node
        .values()
        .flat_map(|a| a.durations.iter().copied())
        .fold(0u64, |acc, d| acc.saturating_add(d));

    let denom_us = total_node_us.max(1) as f64;
    let wf_label = if wf.name.trim().is_empty() {
        "workflow"
    } else {
        wf.name.trim()
    };

    let mut nodes: Vec<NodeProfileStats> = Vec::with_capacity(per_node.len());
    for (node_name, mut acc) in per_node {
        acc.durations.sort_unstable();
        let executions = acc.durations.len();
        let total_us: u64 = acc.durations.iter().fold(0u64, |s, &d| s.saturating_add(d));
        let min_us = acc.durations.first().copied().unwrap_or(0);
        let p50_us = percentile_u64(&acc.durations, 50.0);
        let p95_us = percentile_u64(&acc.durations, 95.0);
        let max_us = acc.durations.last().copied().unwrap_or(0);
        let avg_us = if executions > 0 {
            (total_us as f64) / (executions as f64)
        } else {
            0.0
        };
        let pct_of_total_time = ((total_us as f64) / denom_us) * 100.0;
        let secs = (total_us.max(1) as f64) / 1_000_000.0;
        let items_per_sec = (acc.total_items_in.max(acc.total_items_out) as f64) / secs;

        nodes.push(NodeProfileStats {
            node_name,
            node_type: acc.node_type,
            executions,
            total_items_in: acc.total_items_in,
            total_items_out: acc.total_items_out,
            min_us,
            p50_us,
            p95_us,
            max_us,
            avg_us: (avg_us * 100.0).round() / 100.0,
            total_us,
            pct_of_total_time: (pct_of_total_time * 100.0).round() / 100.0,
            items_per_sec: items_per_sec.round(),
        });
    }

    // Sort hottest nodes first (deterministic tie-break by node_name)
    nodes.sort_by(|a, b| {
        b.total_us
            .cmp(&a.total_us)
            .then_with(|| a.node_name.cmp(&b.node_name))
    });

    let flamegraph: Vec<FlamegraphFrame> = nodes
        .iter()
        .map(|n| {
            let bar_len = ((n.pct_of_total_time / 100.0) * 40.0).round() as usize;
            let bar = if bar_len == 0 && n.total_us > 0 {
                ".".to_string()
            } else {
                "#".repeat(bar_len.min(40))
            };
            FlamegraphFrame {
                node_name: n.node_name.clone(),
                node_type: n.node_type.clone(),
                total_us: n.total_us,
                pct_of_total: n.pct_of_total_time,
                bar,
                folded: format!("{wf_label};{} {}", n.node_name, n.total_us),
            }
        })
        .collect();

    let total_items_processed = input_items.len().saturating_mul(effective_runs);
    let wf_secs = (total_duration_us.max(1) as f64) / 1_000_000.0;
    let workflow_items_per_sec = ((total_items_processed as f64) / wf_secs).round();

    Ok(ProfileReport {
        workflow_name: wf.name.clone(),
        runs: effective_runs,
        input_items_per_run: input_items.len(),
        total_items_processed,
        total_duration_us,
        run_min_us: run_durations.first().copied().unwrap_or(0),
        run_p50_us: percentile_u64(&run_durations, 50.0),
        run_p95_us: percentile_u64(&run_durations, 95.0),
        run_max_us: run_durations.last().copied().unwrap_or(0),
        workflow_items_per_sec,
        nodes,
        flamegraph,
    })
}
