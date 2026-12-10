use crate::engine::{execute_workflow_capturing_failure, ExecutionOptions};
use crate::error::EngineError;
use crate::http_client::HttpResponse;
use crate::resilience::{ResilienceController, ResilienceSnapshot};
use crate::storage::{DeadLetterRecord, Storage, DEFAULT_TENANT_ID};
use crate::telemetry::{TraceCollector, TraceContext};
use crate::workflow::Workflow;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Default deterministic PRNG seed for probabilistic chaos rules (`rate_percent < 100`).
pub const DEFAULT_CHAOS_SEED: u64 = 0x5EED_C4A0_5000_0001;

/// Supported deterministic chaos fault types injected into workflow nodes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChaosFaultKind {
    /// Synthetic HTTP `500 Internal Server Error` response.
    #[serde(rename = "http_500", alias = "http500")]
    Http500,
    /// Synthetic HTTP `429 Too Many Requests` response with `Retry-After` header.
    #[serde(rename = "http_429", alias = "http429")]
    Http429,
    /// Deterministic transport timeout (`EngineError::Http`).
    Timeout,
    /// Corrupted/truncated JSON response payload causing strict parse failure.
    CorruptJson,
}

impl ChaosFaultKind {
    /// Parses a CLI or fixture fault identifier (`http_500`, `http_429`, `timeout`, `corrupt_json`).
    pub fn parse(raw: &str) -> Result<Self, EngineError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http_500" | "http-500" | "500" => Ok(Self::Http500),
            "http_429" | "http-429" | "429" => Ok(Self::Http429),
            "timeout" | "http_timeout" | "http-timeout" => Ok(Self::Timeout),
            "corrupt_json" | "corrupt-json" | "malformed_json" => Ok(Self::CorruptJson),
            other => Err(EngineError::InvalidInput(format!(
                "unsupported chaos fault '{other}' (expected one of: http_500, http_429, timeout, corrupt_json)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http500 => "http_500",
            Self::Http429 => "http_429",
            Self::Timeout => "timeout",
            Self::CorruptJson => "corrupt_json",
        }
    }
}

fn default_retry_after_secs() -> u64 {
    1
}

fn default_rate_percent() -> u8 {
    100
}

fn default_chaos_seed() -> u64 {
    DEFAULT_CHAOS_SEED
}

/// Deterministic fault-injection rule targeting a workflow node (or `"*"` for all HTTP/target nodes).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosFaultRule {
    /// Exact node name to target (or `"*"` wildcard).
    pub node_name: String,
    /// Fault kind to inject (`http_500`, `http_429`, `timeout`, `corrupt_json`).
    pub fault: ChaosFaultKind,
    /// Number of initial calls to let pass before injecting faults (default `0`).
    #[serde(default)]
    pub after_calls: usize,
    /// Optional cap on total injections fired by this rule (`None` = inject indefinitely).
    /// Setting `Some(2)` on a node with `maxTries: 3` deterministically proves retry recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_injections: Option<usize>,
    /// `Retry-After` header seconds emitted for `http_429` faults (default `1`).
    #[serde(default = "default_retry_after_secs")]
    pub retry_after_secs: u64,
    /// Percentage of eligible calls that fire (`100` = strictly deterministic every call).
    #[serde(default = "default_rate_percent")]
    pub rate_percent: u8,
    /// Deterministic PRNG seed used only when `rate_percent < 100`.
    #[serde(default = "default_chaos_seed")]
    pub seed: u64,
}

impl ChaosFaultRule {
    /// Creates a deterministic rule injecting `fault` on every call to `node_name`.
    pub fn always(node_name: impl Into<String>, fault: ChaosFaultKind) -> Self {
        Self {
            node_name: node_name.into(),
            fault,
            after_calls: 0,
            max_injections: None,
            retry_after_secs: default_retry_after_secs(),
            rate_percent: 100,
            seed: DEFAULT_CHAOS_SEED,
        }
    }

    /// Creates a deterministic rule injecting `fault` on the first `count` calls to `node_name`,
    /// allowing subsequent retry attempts to pass through.
    pub fn first_n(node_name: impl Into<String>, fault: ChaosFaultKind, count: usize) -> Self {
        Self {
            node_name: node_name.into(),
            fault,
            after_calls: 0,
            max_injections: Some(count),
            retry_after_secs: default_retry_after_secs(),
            rate_percent: 100,
            seed: DEFAULT_CHAOS_SEED,
        }
    }

    fn matches_node(&self, node_name: &str) -> bool {
        self.node_name == "*" || self.node_name == node_name
    }
}

/// Recorded chaos decision emitted whenever a targeted node is invoked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosInjectionEvent {
    pub sequence: usize,
    pub node_name: String,
    pub node_type: String,
    pub attempt: usize,
    pub fault: ChaosFaultKind,
    pub injected: bool,
    pub detail: String,
}

#[derive(Debug, Default)]
struct ChaosRuleState {
    calls_seen: usize,
    injections_fired: usize,
}

#[derive(Debug)]
struct ChaosInner {
    rules: Vec<ChaosFaultRule>,
    rule_states: Vec<ChaosRuleState>,
    node_calls: BTreeMap<String, usize>,
    events: Vec<ChaosInjectionEvent>,
}

/// Deterministic SplitMix64 hash returning a reproducible value in `0..100`.
fn deterministic_percent(seed: u64, rule_idx: usize, call_idx: usize) -> u8 {
    let mut z = seed
        .wrapping_add((rule_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add((call_idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z % 100) as u8
}

/// Thread-safe chaos fault-injection controller attached to [`ExecutionOptions::chaos`].
#[derive(Debug)]
pub struct ChaosController {
    inner: Mutex<ChaosInner>,
}

impl ChaosController {
    /// Creates a new chaos controller with the ordered list of fault rules.
    pub fn new(rules: Vec<ChaosFaultRule>) -> Self {
        let state_len = rules.len();
        let mut rule_states = Vec::with_capacity(state_len);
        for _ in 0..state_len {
            rule_states.push(ChaosRuleState::default());
        }
        Self {
            inner: Mutex::new(ChaosInner {
                rules,
                rule_states,
                node_calls: BTreeMap::new(),
                events: Vec::new(),
            }),
        }
    }

    /// Evaluates whether a fault rule matches and fires for `(node_name, node_type)`.
    fn evaluate_rule(&self, node_name: &str, node_type: &str) -> Option<(ChaosFaultRule, usize)> {
        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };
        let matched_idx = guard.rules.iter().position(|r| r.matches_node(node_name))?;

        let attempt = {
            let entry = guard.node_calls.entry(node_name.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };

        let rule = guard.rules.get(matched_idx)?.clone();
        let should_fire = {
            let st = guard.rule_states.get_mut(matched_idx)?;
            st.calls_seen = st.calls_seen.saturating_add(1);
            let past_warmup = st.calls_seen > rule.after_calls;
            let within_cap = match rule.max_injections {
                Some(max_n) => st.injections_fired < max_n,
                None => true,
            };
            let rate_hit = if rule.rate_percent >= 100 {
                true
            } else if rule.rate_percent == 0 {
                false
            } else {
                deterministic_percent(rule.seed, matched_idx, st.calls_seen) < rule.rate_percent
            };
            let fire = past_warmup && within_cap && rate_hit;
            if fire {
                st.injections_fired = st.injections_fired.saturating_add(1);
            }
            fire
        };

        let seq = guard.events.len().saturating_add(1);
        let detail = if should_fire {
            format!(
                "injected {} on node '{}' (attempt {})",
                rule.fault.as_str(),
                node_name,
                attempt
            )
        } else {
            format!(
                "passed through node '{}' (attempt {}, rule {} not triggered)",
                node_name,
                attempt,
                rule.fault.as_str()
            )
        };
        guard.events.push(ChaosInjectionEvent {
            sequence: seq,
            node_name: node_name.to_string(),
            node_type: node_type.to_string(),
            attempt,
            fault: rule.fault,
            injected: should_fire,
            detail,
        });

        if should_fire {
            Some((rule, attempt))
        } else {
            None
        }
    }

    /// Intercepts outbound HTTP / GraphQL requests inside their retry loop.
    ///
    /// Returns `Some(Ok(HttpResponse))` for `http_500` / `http_429` so they flow through the
    /// exact production status/retry/circuit-breaker/error-routing code paths, or
    /// `Some(Err(EngineError))` for `timeout` / `corrupt_json`.
    pub fn maybe_inject_http(
        &self,
        node_name: &str,
        node_type: &str,
        timeout_ms: u64,
    ) -> Option<Result<HttpResponse, EngineError>> {
        let (rule, attempt) = self.evaluate_rule(node_name, node_type)?;
        Some(match rule.fault {
            ChaosFaultKind::Http500 => {
                let body_json = json!({
                    "error": "chaos injected HTTP 500 Internal Server Error",
                    "status": 500,
                    "chaosFault": "http_500",
                    "node": node_name,
                    "attempt": attempt,
                });
                let body_text = serde_json::to_string(&body_json).unwrap_or_default();
                let body_bytes = body_text.as_bytes().to_vec();
                let mut headers = BTreeMap::new();
                headers.insert("content-type".to_string(), "application/json".to_string());
                headers.insert("x-n8n-rs-chaos".to_string(), "http_500".to_string());
                Ok(HttpResponse {
                    status: 500,
                    headers,
                    body_text,
                    body_json,
                    body_bytes,
                })
            }
            ChaosFaultKind::Http429 => {
                let retry_after = rule.retry_after_secs.max(1);
                let body_json = json!({
                    "error": "chaos injected HTTP 429 Too Many Requests",
                    "status": 429,
                    "retryAfter": retry_after,
                    "chaosFault": "http_429",
                    "node": node_name,
                    "attempt": attempt,
                });
                let body_text = serde_json::to_string(&body_json).unwrap_or_default();
                let body_bytes = body_text.as_bytes().to_vec();
                let mut headers = BTreeMap::new();
                headers.insert("content-type".to_string(), "application/json".to_string());
                headers.insert("retry-after".to_string(), retry_after.to_string());
                headers.insert("x-n8n-rs-chaos".to_string(), "http_429".to_string());
                Ok(HttpResponse {
                    status: 429,
                    headers,
                    body_text,
                    body_json,
                    body_bytes,
                })
            }
            ChaosFaultKind::Timeout => Err(EngineError::Http(format!(
                "chaos injected timeout after {timeout_ms}ms on node '{node_name}' (attempt {attempt})"
            ))),
            ChaosFaultKind::CorruptJson => Err(EngineError::Http(format!(
                "chaos injected corrupt_json on node '{node_name}' (attempt {attempt}): malformed JSON payload '{{\"corrupted\":[1,2,' (unexpected EOF)"
            ))),
        })
    }

    /// Intercepts non-HTTP / non-GraphQL built-in nodes explicitly targeted by a chaos rule.
    pub fn maybe_inject_non_http_node(
        &self,
        node_name: &str,
        node_type: &str,
    ) -> Option<EngineError> {
        let (rule, attempt) = self.evaluate_rule(node_name, node_type)?;
        Some(match rule.fault {
            ChaosFaultKind::Http500 => EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!(
                    "chaos injected http_500 upstream failure (status 500, attempt {attempt})"
                ),
            },
            ChaosFaultKind::Http429 => EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!(
                    "chaos injected http_429 rate limit exceeded (status 429, retry-after={}s, attempt {attempt})",
                    rule.retry_after_secs.max(1)
                ),
            },
            ChaosFaultKind::Timeout => EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!("chaos injected timeout on node '{node_name}' (attempt {attempt})"),
            },
            ChaosFaultKind::CorruptJson => EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!(
                    "chaos injected corrupt_json on node '{node_name}' (attempt {attempt}): invalid JSON payload (unexpected EOF)"
                ),
            },
        })
    }

    /// Returns all recorded chaos evaluation events in exact invocation order.
    pub fn events(&self) -> Vec<ChaosInjectionEvent> {
        self.inner
            .lock()
            .map(|g| g.events.clone())
            .unwrap_or_default()
    }

    /// Returns total number of faults actually injected.
    pub fn total_injections(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.events.iter().filter(|e| e.injected).count())
            .unwrap_or(0)
    }

    /// Returns total invocations observed per targeted node.
    pub fn node_call_counts(&self) -> BTreeMap<String, usize> {
        self.inner
            .lock()
            .map(|g| g.node_calls.clone())
            .unwrap_or_default()
    }
}

/// Optional resilience assertions checked at the end of a chaos experiment.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosExpectations {
    #[serde(default)]
    pub expect_retry_recovery: bool,
    #[serde(default)]
    pub expect_circuit_open: bool,
    #[serde(default)]
    pub expect_error_workflow: bool,
    #[serde(default)]
    pub expect_dlq_capture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_injections: Option<usize>,
}

/// Single evaluated chaos expectation check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosAssertionCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Aggregate pass/fail verdict for a chaos experiment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosVerdict {
    pub passed: bool,
    pub checks: Vec<ChaosAssertionCheck>,
}

/// Configuration for [`run_chaos_experiment`].
#[derive(Debug, Clone)]
pub struct ChaosExperimentConfig {
    pub rules: Vec<ChaosFaultRule>,
    pub runs: usize,
    pub error_workflows: BTreeMap<String, Workflow>,
    pub sub_workflows: BTreeMap<String, Workflow>,
    pub dlq_db_path: Option<PathBuf>,
    pub capture_dlq: bool,
    pub tenant_id: String,
    pub collect_otlp_traces: bool,
    pub resilience: Option<Arc<ResilienceController>>,
    pub base_options: ExecutionOptions,
    pub expectations: ChaosExpectations,
}

impl Default for ChaosExperimentConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            runs: 1,
            error_workflows: BTreeMap::new(),
            sub_workflows: BTreeMap::new(),
            dlq_db_path: None,
            capture_dlq: false,
            tenant_id: DEFAULT_TENANT_ID.to_string(),
            collect_otlp_traces: false,
            resilience: None,
            base_options: ExecutionOptions::default(),
            expectations: ChaosExpectations::default(),
        }
    }
}

/// Per-run summary inside a [`ChaosExperimentReport`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChaosRunSummary {
    pub run_index: usize,
    pub status: String,
    pub injections_triggered: usize,
    pub circuit_short_circuited: bool,
    pub error_workflow_triggered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlq_record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub node_trace_count: usize,
    pub duration_us: u64,
}

/// Complete deterministic report produced by [`run_chaos_experiment`] and `n8n-rs chaos`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChaosExperimentReport {
    pub workflow_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<String>,
    pub rules: Vec<ChaosFaultRule>,
    pub total_runs: usize,
    pub total_injections: usize,
    pub succeeded_runs: usize,
    pub recovered_via_retry_runs: usize,
    pub error_workflow_handled_runs: usize,
    pub circuit_short_circuited_runs: usize,
    pub dlq_captured_runs: usize,
    pub unhandled_failed_runs: usize,
    pub attempts_per_node: BTreeMap<String, usize>,
    pub runs: Vec<ChaosRunSummary>,
    pub events: Vec<ChaosInjectionEvent>,
    pub resilience_snapshot: ResilienceSnapshot,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dlq_records: Vec<DeadLetterRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otlp_trace: Option<Value>,
    pub verdict: ChaosVerdict,
}

/// Executes a workflow under deterministic chaos fault injection across `config.runs` iterations,
/// proving retry recovery, circuit-breaker tripping, error-workflow routing, and DLQ capture.
pub fn run_chaos_experiment(
    wf: &Workflow,
    input_items: Vec<Value>,
    config: &ChaosExperimentConfig,
) -> Result<ChaosExperimentReport, EngineError> {
    let total_runs = config.runs.max(1);
    let chaos = Arc::new(ChaosController::new(config.rules.clone()));
    let resilience = config
        .resilience
        .clone()
        .unwrap_or_else(|| Arc::new(ResilienceController::new()));
    let trace_collector = if config.collect_otlp_traces {
        Some(Arc::new(TraceCollector::new("n8n-rs-chaos")))
    } else {
        None
    };

    let dlq_storage: Option<Storage> = if let Some(ref db_path) = config.dlq_db_path {
        if db_path.to_string_lossy() == ":memory:" {
            Some(Storage::open_in_memory()?)
        } else {
            Some(Storage::open(db_path)?)
        }
    } else if config.capture_dlq {
        Some(Storage::open_in_memory()?)
    } else {
        None
    };

    let wf_id_str = wf
        .id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "chaos-wf".to_string());

    let mut runs_out = Vec::with_capacity(total_runs);
    let mut succeeded_runs = 0usize;
    let mut recovered_via_retry_runs = 0usize;
    let mut error_workflow_handled_runs = 0usize;
    let mut circuit_short_circuited_runs = 0usize;
    let mut dlq_captured_runs = 0usize;
    let mut unhandled_failed_runs = 0usize;

    for run_idx in 1..=total_runs {
        let before_injections = chaos.total_injections();
        let mut opts = config.base_options.clone();
        opts.resilience = Some(Arc::clone(&resilience));
        opts.chaos = Some(Arc::clone(&chaos));
        opts.execution_id = Some(format!("chaos-run-{run_idx}"));
        opts.execution_mode = "chaos".to_string();
        for (k, v) in &config.error_workflows {
            opts.error_workflows.insert(k.clone(), v.clone());
        }
        for (k, v) in &config.sub_workflows {
            opts.sub_workflows.insert(k.clone(), v.clone());
        }
        if let Some(ref collector) = trace_collector {
            opts.trace_collector = Some(Arc::clone(collector));
            if opts.trace_context.is_none() {
                opts.trace_context = Some(TraceContext::new_root(true));
            }
        }

        let t0 = Instant::now();
        let outcome = execute_workflow_capturing_failure(wf, input_items.clone(), &opts);
        let duration_us = t0.elapsed().as_micros() as u64;
        let run_injections = chaos.total_injections().saturating_sub(before_injections);

        match outcome {
            Ok(res) => {
                if res.error_workflow_result.is_some() {
                    error_workflow_handled_runs += 1;
                    let first_err = res.errors.first().map(|e| e.message.clone());
                    runs_out.push(ChaosRunSummary {
                        run_index: run_idx,
                        status: "error_workflow_handled".to_string(),
                        injections_triggered: run_injections,
                        circuit_short_circuited: false,
                        error_workflow_triggered: true,
                        dlq_record_id: None,
                        error_message: first_err,
                        node_trace_count: res.trace.len(),
                        duration_us,
                    });
                } else {
                    succeeded_runs += 1;
                    if run_injections > 0 {
                        recovered_via_retry_runs += 1;
                    }
                    runs_out.push(ChaosRunSummary {
                        run_index: run_idx,
                        status: "success".to_string(),
                        injections_triggered: run_injections,
                        circuit_short_circuited: false,
                        error_workflow_triggered: false,
                        dlq_record_id: None,
                        error_message: None,
                        node_trace_count: res.trace.len(),
                        duration_us,
                    });
                }
            }
            Err(snap) => {
                let is_circuit_open = matches!(snap.error, EngineError::CircuitOpen { .. });
                if is_circuit_open {
                    circuit_short_circuited_runs += 1;
                }
                let err_msg = snap.error.to_string();
                let dlq_id = if let Some(ref storage) = dlq_storage {
                    let id = storage.record_dead_letter_for_tenant(
                        &config.tenant_id,
                        &format!("chaos-run-{run_idx}"),
                        &wf_id_str,
                        &wf.name,
                        "chaos",
                        snap.failed_node.as_deref(),
                        &err_msg,
                        &input_items,
                        &snap.partial_outputs,
                        &opts.credentials,
                    )?;
                    dlq_captured_runs += 1;
                    Some(id)
                } else {
                    if !is_circuit_open {
                        unhandled_failed_runs += 1;
                    }
                    None
                };

                let status = if is_circuit_open {
                    "circuit_open"
                } else if dlq_id.is_some() {
                    "dlq_captured"
                } else {
                    "failed"
                };

                runs_out.push(ChaosRunSummary {
                    run_index: run_idx,
                    status: status.to_string(),
                    injections_triggered: run_injections,
                    circuit_short_circuited: is_circuit_open,
                    error_workflow_triggered: false,
                    dlq_record_id: dlq_id,
                    error_message: Some(err_msg),
                    node_trace_count: snap.trace.len(),
                    duration_us,
                });
            }
        }
    }

    let dlq_records = if let Some(ref storage) = dlq_storage {
        storage.list_dead_letters_for_tenant(&config.tenant_id, None, Some(&wf_id_str), 200)?
    } else {
        Vec::new()
    };

    let resilience_snapshot = resilience.snapshot();
    let total_injections = chaos.total_injections();
    let events = chaos.events();
    let attempts_per_node = chaos.node_call_counts();
    let otlp_trace = trace_collector.map(|c| c.export_otlp_json());

    let mut checks = Vec::new();
    if let Some(min_inj) = config.expectations.min_injections {
        checks.push(ChaosAssertionCheck {
            name: "min_injections".to_string(),
            passed: total_injections >= min_inj,
            detail: format!("observed {total_injections} injection(s), required >= {min_inj}"),
        });
    }
    if config.expectations.expect_retry_recovery {
        checks.push(ChaosAssertionCheck {
            name: "retry_recovery".to_string(),
            passed: recovered_via_retry_runs > 0,
            detail: format!(
                "{recovered_via_retry_runs} run(s) recovered to success after fault injection"
            ),
        });
    }
    if config.expectations.expect_circuit_open {
        let cb_open = circuit_short_circuited_runs > 0
            || resilience_snapshot
                .circuits
                .values()
                .any(|c| c.state.as_str() == "open" || c.total_short_circuited > 0);
        checks.push(ChaosAssertionCheck {
            name: "circuit_breaker_open".to_string(),
            passed: cb_open,
            detail: format!(
                "{circuit_short_circuited_runs} short-circuited run(s), {} circuit breaker(s) tracked",
                resilience_snapshot.circuits.len()
            ),
        });
    }
    if config.expectations.expect_error_workflow {
        checks.push(ChaosAssertionCheck {
            name: "error_workflow_routing".to_string(),
            passed: error_workflow_handled_runs > 0,
            detail: format!("{error_workflow_handled_runs} run(s) handled by error workflow"),
        });
    }
    if config.expectations.expect_dlq_capture {
        checks.push(ChaosAssertionCheck {
            name: "dlq_capture".to_string(),
            passed: dlq_captured_runs > 0 && !dlq_records.is_empty(),
            detail: format!(
                "{dlq_captured_runs} run(s) captured ({} DLQ record(s))",
                dlq_records.len()
            ),
        });
    }

    let passed = checks.iter().all(|c| c.passed);

    Ok(ChaosExperimentReport {
        workflow_name: wf.name.clone(),
        workflow_id: wf.id.clone(),
        rules: config.rules.clone(),
        total_runs,
        total_injections,
        succeeded_runs,
        recovered_via_retry_runs,
        error_workflow_handled_runs,
        circuit_short_circuited_runs,
        dlq_captured_runs,
        unhandled_failed_runs,
        attempts_per_node,
        runs: runs_out,
        events,
        resilience_snapshot,
        dlq_records,
        otlp_trace,
        verdict: ChaosVerdict { passed, checks },
    })
}
