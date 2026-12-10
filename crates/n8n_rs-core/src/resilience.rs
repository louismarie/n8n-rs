use crate::error::EngineError;
use crate::workflow::WorkflowNode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// State of a per-node or per-dependency Circuit Breaker.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

impl CircuitState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

/// Configuration for a deterministic Circuit Breaker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Optional shared circuit breaker key (defaults to the node name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Number of consecutive failures required to trip from `Closed` to `Open`.
    #[serde(
        rename = "failureThreshold",
        alias = "failure_threshold",
        default = "default_failure_threshold"
    )]
    pub failure_threshold: u32,
    /// Milliseconds the circuit remains `Open` before admitting a `HalfOpen` probe.
    #[serde(
        rename = "resetTimeoutMs",
        alias = "reset_timeout_ms",
        default = "default_reset_timeout_ms"
    )]
    pub reset_timeout_ms: u64,
    /// Maximum concurrent probe calls admitted while in `HalfOpen` state.
    #[serde(
        rename = "halfOpenMaxProbes",
        alias = "half_open_max_probes",
        default = "default_half_open_max_probes"
    )]
    pub half_open_max_probes: u32,
    /// Consecutive probe successes required in `HalfOpen` to transition back to `Closed`.
    #[serde(
        rename = "successThreshold",
        alias = "success_threshold",
        default = "default_success_threshold"
    )]
    pub success_threshold: u32,
}

fn default_failure_threshold() -> u32 {
    5
}

fn default_reset_timeout_ms() -> u64 {
    30_000
}

fn default_half_open_max_probes() -> u32 {
    1
}

fn default_success_threshold() -> u32 {
    1
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            key: None,
            failure_threshold: default_failure_threshold(),
            reset_timeout_ms: default_reset_timeout_ms(),
            half_open_max_probes: default_half_open_max_probes(),
            success_threshold: default_success_threshold(),
        }
    }
}

impl CircuitBreakerConfig {
    pub fn normalized(&self) -> Self {
        Self {
            key: self.key.clone(),
            failure_threshold: self.failure_threshold.max(1),
            reset_timeout_ms: self.reset_timeout_ms,
            half_open_max_probes: self.half_open_max_probes.max(1),
            success_threshold: self.success_threshold.max(1),
        }
    }
}

/// Serializable diagnostic snapshot of a single Circuit Breaker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CircuitBreakerSnapshot {
    pub key: String,
    pub state: CircuitState,
    pub failure_threshold: u32,
    pub reset_timeout_ms: u64,
    pub consecutive_failures: u32,
    pub half_open_in_flight: u32,
    pub half_open_successes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_at_ms: Option<u64>,
    pub total_successes: u64,
    pub total_failures: u64,
    pub total_short_circuited: u64,
    pub total_transitions: u64,
}

/// Deterministic stateful Circuit Breaker (`Closed -> Open -> HalfOpen -> Closed`).
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    key: String,
    config: CircuitBreakerConfig,
    state: CircuitState,
    consecutive_failures: u32,
    half_open_in_flight: u32,
    half_open_successes: u32,
    opened_at_ms: Option<u64>,
    total_successes: u64,
    total_failures: u64,
    total_short_circuited: u64,
    total_transitions: u64,
}

impl CircuitBreaker {
    pub fn new(key: impl Into<String>, config: CircuitBreakerConfig) -> Self {
        Self {
            key: key.into(),
            config: config.normalized(),
            state: CircuitState::Closed,
            consecutive_failures: 0,
            half_open_in_flight: 0,
            half_open_successes: 0,
            opened_at_ms: None,
            total_successes: 0,
            total_failures: 0,
            total_short_circuited: 0,
            total_transitions: 0,
        }
    }

    pub fn update_config(&mut self, config: CircuitBreakerConfig) {
        self.config = config.normalized();
    }

    /// Evaluates the effective state at `now_ms` without mutating counters.
    pub fn effective_state(&self, now_ms: u64) -> CircuitState {
        if self.state == CircuitState::Open {
            if let Some(opened_at) = self.opened_at_ms {
                if now_ms.saturating_sub(opened_at) >= self.config.reset_timeout_ms {
                    return CircuitState::HalfOpen;
                }
            }
        }
        self.state
    }

    /// Attempts to admit an execution call at deterministic timestamp `now_ms`.
    /// Returns `Ok(CircuitState)` when admitted, or `Err(retry_after_ms)` when short-circuited.
    pub fn allow(&mut self, now_ms: u64) -> Result<CircuitState, u64> {
        match self.state {
            CircuitState::Closed => Ok(CircuitState::Closed),
            CircuitState::Open => {
                let opened_at = self.opened_at_ms.unwrap_or(now_ms);
                let elapsed = now_ms.saturating_sub(opened_at);
                if elapsed >= self.config.reset_timeout_ms {
                    self.state = CircuitState::HalfOpen;
                    self.half_open_in_flight = 1;
                    self.half_open_successes = 0;
                    self.total_transitions = self.total_transitions.saturating_add(1);
                    Ok(CircuitState::HalfOpen)
                } else {
                    self.total_short_circuited = self.total_short_circuited.saturating_add(1);
                    Err(self.config.reset_timeout_ms.saturating_sub(elapsed))
                }
            }
            CircuitState::HalfOpen => {
                if self.half_open_in_flight < self.config.half_open_max_probes {
                    self.half_open_in_flight = self.half_open_in_flight.saturating_add(1);
                    Ok(CircuitState::HalfOpen)
                } else {
                    self.total_short_circuited = self.total_short_circuited.saturating_add(1);
                    Err(self.config.reset_timeout_ms)
                }
            }
        }
    }

    /// Records a successful invocation, closing a `HalfOpen` circuit once `success_threshold` is met.
    pub fn record_success(&mut self, _now_ms: u64) {
        self.total_successes = self.total_successes.saturating_add(1);
        match self.state {
            CircuitState::Closed => {
                self.consecutive_failures = 0;
            }
            CircuitState::HalfOpen => {
                self.half_open_in_flight = self.half_open_in_flight.saturating_sub(1);
                self.half_open_successes = self.half_open_successes.saturating_add(1);
                if self.half_open_successes >= self.config.success_threshold {
                    self.state = CircuitState::Closed;
                    self.consecutive_failures = 0;
                    self.half_open_in_flight = 0;
                    self.half_open_successes = 0;
                    self.opened_at_ms = None;
                    self.total_transitions = self.total_transitions.saturating_add(1);
                }
            }
            CircuitState::Open => {
                // Defensive recovery if a late success arrives
                self.state = CircuitState::Closed;
                self.consecutive_failures = 0;
                self.half_open_in_flight = 0;
                self.half_open_successes = 0;
                self.opened_at_ms = None;
                self.total_transitions = self.total_transitions.saturating_add(1);
            }
        }
    }

    /// Records a failed invocation, opening the circuit when `failure_threshold` is reached
    /// or immediately reopening from `HalfOpen`.
    pub fn record_failure(&mut self, now_ms: u64) {
        self.total_failures = self.total_failures.saturating_add(1);
        match self.state {
            CircuitState::Closed => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= self.config.failure_threshold {
                    self.state = CircuitState::Open;
                    self.opened_at_ms = Some(now_ms);
                    self.half_open_in_flight = 0;
                    self.half_open_successes = 0;
                    self.total_transitions = self.total_transitions.saturating_add(1);
                }
            }
            CircuitState::HalfOpen => {
                self.state = CircuitState::Open;
                self.opened_at_ms = Some(now_ms);
                self.half_open_in_flight = 0;
                self.half_open_successes = 0;
                self.consecutive_failures = self.config.failure_threshold;
                self.total_transitions = self.total_transitions.saturating_add(1);
            }
            CircuitState::Open => {
                self.opened_at_ms = Some(now_ms);
            }
        }
    }

    /// Resets the breaker back to a clean `Closed` state.
    pub fn reset(&mut self) {
        self.state = CircuitState::Closed;
        self.consecutive_failures = 0;
        self.half_open_in_flight = 0;
        self.half_open_successes = 0;
        self.opened_at_ms = None;
    }

    pub fn snapshot(&self) -> CircuitBreakerSnapshot {
        CircuitBreakerSnapshot {
            key: self.key.clone(),
            state: self.state,
            failure_threshold: self.config.failure_threshold,
            reset_timeout_ms: self.config.reset_timeout_ms,
            consecutive_failures: self.consecutive_failures,
            half_open_in_flight: self.half_open_in_flight,
            half_open_successes: self.half_open_successes,
            opened_at_ms: self.opened_at_ms,
            total_successes: self.total_successes,
            total_failures: self.total_failures,
            total_short_circuited: self.total_short_circuited,
            total_transitions: self.total_transitions,
        }
    }
}

/// Thread-safe registry of keyed Circuit Breakers.
#[derive(Debug, Default)]
pub struct CircuitBreakerRegistry {
    breakers: Mutex<BTreeMap<String, CircuitBreaker>>,
}

impl CircuitBreakerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow(
        &self,
        key: &str,
        node_name: &str,
        config: &CircuitBreakerConfig,
        now_ms: u64,
    ) -> Result<CircuitState, EngineError> {
        let mut guard = self
            .breakers
            .lock()
            .map_err(|_| EngineError::Server("circuit breaker registry lock poisoned".into()))?;
        let breaker = guard
            .entry(key.to_string())
            .or_insert_with(|| CircuitBreaker::new(key.to_string(), config.clone()));
        breaker.update_config(config.clone());
        match breaker.allow(now_ms) {
            Ok(st) => Ok(st),
            Err(retry_after_ms) => Err(EngineError::CircuitOpen {
                node: node_name.to_string(),
                key: key.to_string(),
                state: breaker.state.as_str().to_string(),
                retry_after_ms,
            }),
        }
    }

    pub fn record_success(&self, key: &str, config: &CircuitBreakerConfig, now_ms: u64) {
        if let Ok(mut guard) = self.breakers.lock() {
            let breaker = guard
                .entry(key.to_string())
                .or_insert_with(|| CircuitBreaker::new(key.to_string(), config.clone()));
            breaker.record_success(now_ms);
        }
    }

    pub fn record_failure(&self, key: &str, config: &CircuitBreakerConfig, now_ms: u64) {
        if let Ok(mut guard) = self.breakers.lock() {
            let breaker = guard
                .entry(key.to_string())
                .or_insert_with(|| CircuitBreaker::new(key.to_string(), config.clone()));
            breaker.record_failure(now_ms);
        }
    }

    pub fn snapshot(&self, key: &str) -> Option<CircuitBreakerSnapshot> {
        self.breakers
            .lock()
            .ok()
            .and_then(|g| g.get(key).map(CircuitBreaker::snapshot))
    }

    pub fn snapshots(&self) -> BTreeMap<String, CircuitBreakerSnapshot> {
        self.breakers
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), v.snapshot())).collect())
            .unwrap_or_default()
    }

    pub fn reset(&self, key: &str) -> bool {
        if let Ok(mut guard) = self.breakers.lock() {
            if let Some(b) = guard.get_mut(key) {
                b.reset();
                return true;
            }
        }
        false
    }
}

// ============================================================================
// Per-Node Bounded Concurrency Bulkhead
// ============================================================================

/// Configuration for a per-node bounded concurrency bulkhead.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BulkheadConfig {
    /// Optional shared bulkhead key (defaults to the node name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Maximum concurrent executions allowed for this key (`>= 1`).
    #[serde(
        rename = "maxConcurrent",
        alias = "max_concurrent",
        default = "default_max_concurrent"
    )]
    pub max_concurrent: usize,
    /// Optional wait timeout in milliseconds (`0` = immediate fail-fast rejection).
    #[serde(rename = "acquireTimeoutMs", alias = "acquire_timeout_ms", default)]
    pub acquire_timeout_ms: u64,
}

fn default_max_concurrent() -> usize {
    4
}

impl Default for BulkheadConfig {
    fn default() -> Self {
        Self {
            key: None,
            max_concurrent: default_max_concurrent(),
            acquire_timeout_ms: 0,
        }
    }
}

impl BulkheadConfig {
    pub fn normalized(&self) -> Self {
        Self {
            key: self.key.clone(),
            max_concurrent: self.max_concurrent.max(1),
            acquire_timeout_ms: self.acquire_timeout_ms,
        }
    }
}

/// Serializable diagnostic snapshot of a single concurrency bulkhead.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BulkheadSnapshot {
    pub key: String,
    pub active: usize,
    pub max_concurrent: usize,
    pub peak_concurrent: usize,
    pub total_acquired: u64,
    pub total_rejected: u64,
}

#[derive(Debug)]
struct BulkheadInner {
    active: usize,
    max_concurrent: usize,
    peak_concurrent: usize,
    total_acquired: u64,
    total_rejected: u64,
}

/// Bounded concurrency semaphore with RAII permit release and telemetry.
#[derive(Debug)]
pub struct Bulkhead {
    key: String,
    state: Mutex<BulkheadInner>,
    condvar: Condvar,
}

impl Bulkhead {
    pub fn new(key: impl Into<String>, max_concurrent: usize) -> Self {
        Self {
            key: key.into(),
            state: Mutex::new(BulkheadInner {
                active: 0,
                max_concurrent: max_concurrent.max(1),
                peak_concurrent: 0,
                total_acquired: 0,
                total_rejected: 0,
            }),
            condvar: Condvar::new(),
        }
    }

    pub fn set_max_concurrent(&self, max_concurrent: usize) {
        if let Ok(mut guard) = self.state.lock() {
            guard.max_concurrent = max_concurrent.max(1);
            self.condvar.notify_all();
        }
    }

    /// Acquires a bulkhead permit immediately or waits up to `timeout_ms`.
    pub fn acquire(
        self: &Arc<Self>,
        node_name: &str,
        timeout_ms: u64,
    ) -> Result<BulkheadGuard, EngineError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| EngineError::Server("bulkhead lock poisoned".into()))?;

        if guard.active < guard.max_concurrent {
            guard.active += 1;
            if guard.active > guard.peak_concurrent {
                guard.peak_concurrent = guard.active;
            }
            guard.total_acquired = guard.total_acquired.saturating_add(1);
            return Ok(BulkheadGuard {
                bulkhead: Arc::clone(self),
            });
        }

        if timeout_ms == 0 {
            guard.total_rejected = guard.total_rejected.saturating_add(1);
            return Err(EngineError::BulkheadRejected {
                node: node_name.to_string(),
                key: self.key.clone(),
                active: guard.active,
                max_concurrent: guard.max_concurrent,
            });
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while guard.active >= guard.max_concurrent {
            let now = Instant::now();
            if now >= deadline {
                guard.total_rejected = guard.total_rejected.saturating_add(1);
                return Err(EngineError::BulkheadRejected {
                    node: node_name.to_string(),
                    key: self.key.clone(),
                    active: guard.active,
                    max_concurrent: guard.max_concurrent,
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            let wait_res = self
                .condvar
                .wait_timeout(guard, remaining)
                .map_err(|_| EngineError::Server("bulkhead condvar poisoned".into()))?;
            guard = wait_res.0;
            if guard.active < guard.max_concurrent {
                break;
            }
            if wait_res.1.timed_out() {
                guard.total_rejected = guard.total_rejected.saturating_add(1);
                return Err(EngineError::BulkheadRejected {
                    node: node_name.to_string(),
                    key: self.key.clone(),
                    active: guard.active,
                    max_concurrent: guard.max_concurrent,
                });
            }
        }

        guard.active += 1;
        if guard.active > guard.peak_concurrent {
            guard.peak_concurrent = guard.active;
        }
        guard.total_acquired = guard.total_acquired.saturating_add(1);
        Ok(BulkheadGuard {
            bulkhead: Arc::clone(self),
        })
    }

    pub fn snapshot(&self) -> BulkheadSnapshot {
        match self.state.lock() {
            Ok(g) => BulkheadSnapshot {
                key: self.key.clone(),
                active: g.active,
                max_concurrent: g.max_concurrent,
                peak_concurrent: g.peak_concurrent,
                total_acquired: g.total_acquired,
                total_rejected: g.total_rejected,
            },
            Err(_) => BulkheadSnapshot {
                key: self.key.clone(),
                active: 0,
                max_concurrent: 1,
                peak_concurrent: 0,
                total_acquired: 0,
                total_rejected: 0,
            },
        }
    }
}

/// RAII permit guard that guarantees bulkhead release on normal completion or error.
#[derive(Debug)]
pub struct BulkheadGuard {
    bulkhead: Arc<Bulkhead>,
}

impl Drop for BulkheadGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.bulkhead.state.lock() {
            guard.active = guard.active.saturating_sub(1);
            self.bulkhead.condvar.notify_one();
        }
    }
}

/// Thread-safe registry of keyed concurrency bulkheads.
#[derive(Debug, Default)]
pub struct BulkheadRegistry {
    bulkheads: Mutex<BTreeMap<String, Arc<Bulkhead>>>,
}

impl BulkheadRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn acquire(
        &self,
        key: &str,
        node_name: &str,
        config: &BulkheadConfig,
    ) -> Result<BulkheadGuard, EngineError> {
        let norm = config.normalized();
        let bh = {
            let mut guard = self
                .bulkheads
                .lock()
                .map_err(|_| EngineError::Server("bulkhead registry lock poisoned".into()))?;
            let entry = guard
                .entry(key.to_string())
                .or_insert_with(|| Arc::new(Bulkhead::new(key.to_string(), norm.max_concurrent)));
            entry.set_max_concurrent(norm.max_concurrent);
            Arc::clone(entry)
        };
        bh.acquire(node_name, norm.acquire_timeout_ms)
    }

    pub fn snapshot(&self, key: &str) -> Option<BulkheadSnapshot> {
        self.bulkheads
            .lock()
            .ok()
            .and_then(|g| g.get(key).map(|b| b.snapshot()))
    }

    pub fn snapshots(&self) -> BTreeMap<String, BulkheadSnapshot> {
        self.bulkheads
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), v.snapshot())).collect())
            .unwrap_or_default()
    }
}

// ============================================================================
// Unified Resilience Controller (shared across engine runs & HTTP server)
// ============================================================================

/// Combined diagnostic snapshot of all active circuit breakers and concurrency bulkheads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResilienceSnapshot {
    pub circuits: BTreeMap<String, CircuitBreakerSnapshot>,
    pub bulkheads: BTreeMap<String, BulkheadSnapshot>,
}

/// Shared fault-isolation controller wired into [`crate::ExecutionOptions`] and [`crate::WebhookServer`].
#[derive(Debug, Default)]
pub struct ResilienceController {
    pub circuits: CircuitBreakerRegistry,
    pub bulkheads: BulkheadRegistry,
    clock_override_ms: Mutex<Option<u64>>,
    default_circuit_breaker: Mutex<Option<CircuitBreakerConfig>>,
    default_bulkhead: Mutex<Option<BulkheadConfig>>,
}

impl ResilienceController {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a deterministic clock in milliseconds (useful for deterministic tests and simulations).
    pub fn set_clock_ms(&self, now_ms: Option<u64>) {
        if let Ok(mut guard) = self.clock_override_ms.lock() {
            *guard = now_ms;
        }
    }

    /// Advances the deterministic clock override by `delta_ms` and returns the new timestamp.
    pub fn advance_clock_ms(&self, delta_ms: u64) -> u64 {
        if let Ok(mut guard) = self.clock_override_ms.lock() {
            let base = guard.unwrap_or_else(system_now_ms);
            let next = base.saturating_add(delta_ms);
            *guard = Some(next);
            next
        } else {
            system_now_ms().saturating_add(delta_ms)
        }
    }

    /// Resolves the active timestamp in milliseconds.
    pub fn now_ms(&self, options_now_ms: Option<u64>) -> u64 {
        if let Ok(guard) = self.clock_override_ms.lock() {
            if let Some(ms) = *guard {
                return ms;
            }
        }
        options_now_ms.unwrap_or_else(system_now_ms)
    }

    pub fn set_default_circuit_breaker(&self, cfg: Option<CircuitBreakerConfig>) {
        if let Ok(mut guard) = self.default_circuit_breaker.lock() {
            *guard = cfg.map(|c| c.normalized());
        }
    }

    pub fn set_default_bulkhead(&self, cfg: Option<BulkheadConfig>) {
        if let Ok(mut guard) = self.default_bulkhead.lock() {
            *guard = cfg.map(|c| c.normalized());
        }
    }

    pub fn effective_circuit_breaker(&self, node: &WorkflowNode) -> Option<CircuitBreakerConfig> {
        if let Some(cfg) = extract_node_circuit_breaker(node) {
            return Some(cfg);
        }
        self.default_circuit_breaker
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn effective_bulkhead(&self, node: &WorkflowNode) -> Option<BulkheadConfig> {
        if let Some(cfg) = extract_node_bulkhead(node) {
            return Some(cfg);
        }
        self.default_bulkhead.lock().ok().and_then(|g| g.clone())
    }

    pub fn snapshot(&self) -> ResilienceSnapshot {
        ResilienceSnapshot {
            circuits: self.circuits.snapshots(),
            bulkheads: self.bulkheads.snapshots(),
        }
    }
}

/// Extracts an optional [`CircuitBreakerConfig`] from `node.parameters.circuitBreaker`
/// or `node.parameters.resilience.circuitBreaker`.
pub fn extract_node_circuit_breaker(node: &WorkflowNode) -> Option<CircuitBreakerConfig> {
    let raw = node
        .parameters
        .get("circuitBreaker")
        .or_else(|| {
            node.parameters
                .get("resilience")
                .and_then(|r| r.get("circuitBreaker"))
        })
        .or_else(|| node.parameters.get("circuit_breaker"))?;
    if raw.is_null() || raw.as_bool() == Some(false) {
        return None;
    }
    if raw.as_bool() == Some(true) {
        return Some(CircuitBreakerConfig::default());
    }
    let obj = raw.as_object()?;
    if obj.get("enabled").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    serde_json::from_value::<CircuitBreakerConfig>(raw.clone())
        .ok()
        .map(|c| c.normalized())
}

/// Extracts an optional [`BulkheadConfig`] from `node.parameters.bulkhead`
/// or `node.parameters.resilience.bulkhead`.
pub fn extract_node_bulkhead(node: &WorkflowNode) -> Option<BulkheadConfig> {
    let raw = node.parameters.get("bulkhead").or_else(|| {
        node.parameters
            .get("resilience")
            .and_then(|r| r.get("bulkhead"))
    })?;
    if raw.is_null() || raw.as_bool() == Some(false) {
        return None;
    }
    if raw.as_bool() == Some(true) {
        return Some(BulkheadConfig::default());
    }
    let obj = raw.as_object()?;
    if obj.get("enabled").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    serde_json::from_value::<BulkheadConfig>(raw.clone())
        .ok()
        .map(|c| c.normalized())
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
