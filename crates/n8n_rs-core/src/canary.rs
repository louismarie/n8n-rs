use crate::debugger::percentile_u64;
use crate::error::EngineError;
use crate::storage::DEFAULT_TENANT_ID;
use crate::workflow::Workflow;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

/// Default sliding window size (samples per track) for canary error-rate and p95 latency tracking.
pub const DEFAULT_CANARY_WINDOW_SIZE: usize = 100;
/// Hard upper bound on sliding window sample retention per track.
pub const MAX_CANARY_WINDOW_SIZE: usize = 10_000;
/// Default minimum canary samples required before auto-rollback can trip.
pub const DEFAULT_CANARY_MIN_SAMPLES: u64 = 10;
/// Default maximum tolerated canary error rate percentage (`5.0%`).
pub const DEFAULT_CANARY_MAX_ERROR_RATE_PCT: f64 = 5.0;

/// Lifecycle state of a workflow canary rollout.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CanaryState {
    Active,
    Promoted,
    RolledBack,
    Paused,
}

impl CanaryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Promoted => "promoted",
            Self::RolledBack => "rolled_back",
            Self::Paused => "paused",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, EngineError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "promoted" => Ok(Self::Promoted),
            "rolled_back" | "rolledback" | "rollback" => Ok(Self::RolledBack),
            "paused" => Ok(Self::Paused),
            other => Err(EngineError::InvalidInput(format!(
                "invalid canary state '{other}'"
            ))),
        }
    }
}

/// Which traffic track handled an execution.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CanaryTrack {
    Stable,
    Canary,
}

impl CanaryTrack {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Canary => "canary",
        }
    }
}

/// Configuration for splitting traffic between `stable_version` (`vN`) and `canary_version` (`vN+1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CanaryPolicyConfig {
    #[serde(alias = "stableVersion")]
    pub stable_version: u64,
    #[serde(alias = "canaryVersion")]
    pub canary_version: u64,
    #[serde(alias = "weightPct")]
    pub weight_pct: u8,
    #[serde(default = "default_max_error_rate_pct", alias = "maxErrorRatePct")]
    pub max_error_rate_pct: f64,
    #[serde(default = "default_min_samples", alias = "minSamples")]
    pub min_samples: u64,
    #[serde(default = "default_window_size", alias = "windowSize")]
    pub window_size: usize,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "maxP95LatencyUs"
    )]
    pub max_p95_latency_us: Option<u64>,
    #[serde(default = "default_auto_rollback", alias = "autoRollback")]
    pub auto_rollback: bool,
}

fn default_max_error_rate_pct() -> f64 {
    DEFAULT_CANARY_MAX_ERROR_RATE_PCT
}

fn default_min_samples() -> u64 {
    DEFAULT_CANARY_MIN_SAMPLES
}

fn default_window_size() -> usize {
    DEFAULT_CANARY_WINDOW_SIZE
}

fn default_auto_rollback() -> bool {
    true
}

impl CanaryPolicyConfig {
    /// Validates policy bounds and returns a normalized copy.
    pub fn validate(&self) -> Result<Self, EngineError> {
        if self.stable_version == 0 || self.canary_version == 0 {
            return Err(EngineError::InvalidInput(
                "canary stable_version and canary_version must be >= 1".into(),
            ));
        }
        if self.stable_version == self.canary_version {
            return Err(EngineError::InvalidInput(
                "canary_version must differ from stable_version".into(),
            ));
        }
        if self.weight_pct > 100 {
            return Err(EngineError::InvalidInput(format!(
                "canary weight_pct ({}) must be between 0 and 100",
                self.weight_pct
            )));
        }
        if !self.max_error_rate_pct.is_finite()
            || self.max_error_rate_pct < 0.0
            || self.max_error_rate_pct > 100.0
        {
            return Err(EngineError::InvalidInput(format!(
                "canary max_error_rate_pct ({}) must be finite in 0.0..=100.0",
                self.max_error_rate_pct
            )));
        }
        if self.min_samples == 0 {
            return Err(EngineError::InvalidInput(
                "canary min_samples must be >= 1".into(),
            ));
        }
        if self.window_size == 0 || self.window_size > MAX_CANARY_WINDOW_SIZE {
            return Err(EngineError::InvalidInput(format!(
                "canary window_size ({}) must be in 1..={MAX_CANARY_WINDOW_SIZE}",
                self.window_size
            )));
        }
        Ok(self.clone())
    }
}

/// Single execution telemetry sample retained in a bounded sliding window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanarySample {
    pub success: bool,
    pub duration_us: u64,
    pub timestamp_unix: i64,
}

/// Aggregated lifetime & sliding-window telemetry for either `stable` or `canary`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CanaryTrackWindowStats {
    pub total_requests: u64,
    pub total_errors: u64,
    pub window_samples: usize,
    pub window_errors: usize,
    pub error_rate_pct: f64,
    pub p50_latency_us: u64,
    pub p95_latency_us: u64,
    pub max_latency_us: u64,
    pub avg_latency_us: f64,
}

/// Computes deterministic sliding-window error rate and latency percentiles (`p50`/`p95`/`max`/`avg`).
pub fn compute_track_window_stats(
    total_requests: u64,
    total_errors: u64,
    samples: &VecDeque<CanarySample>,
) -> CanaryTrackWindowStats {
    let window_samples = samples.len();
    if window_samples == 0 {
        return CanaryTrackWindowStats {
            total_requests,
            total_errors,
            window_samples: 0,
            window_errors: 0,
            error_rate_pct: 0.0,
            p50_latency_us: 0,
            p95_latency_us: 0,
            max_latency_us: 0,
            avg_latency_us: 0.0,
        };
    }

    let mut window_errors = 0usize;
    let mut durations: Vec<u64> = Vec::with_capacity(window_samples);
    let mut sum_us: u128 = 0;
    for s in samples {
        if !s.success {
            window_errors = window_errors.saturating_add(1);
        }
        durations.push(s.duration_us);
        sum_us = sum_us.saturating_add(u128::from(s.duration_us));
    }
    durations.sort_unstable();

    let p50_latency_us = percentile_u64(&durations, 50.0);
    let p95_latency_us = percentile_u64(&durations, 95.0);
    let max_latency_us = durations.last().copied().unwrap_or(0);
    let avg_latency_us = round_2((sum_us as f64) / (window_samples as f64));
    let error_rate_pct = round_2((window_errors as f64) * 100.0 / (window_samples as f64));

    CanaryTrackWindowStats {
        total_requests,
        total_errors,
        window_samples,
        window_errors,
        error_rate_pct,
        p50_latency_us,
        p95_latency_us,
        max_latency_us,
        avg_latency_us,
    }
}

fn round_2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

/// Complete persisted & API-visible state of a workflow canary rollout.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CanaryRolloutRecord {
    pub tenant_id: String,
    pub workflow_id: String,
    pub stable_version: u64,
    pub canary_version: u64,
    pub weight_pct: u8,
    pub max_error_rate_pct: f64,
    pub min_samples: u64,
    pub window_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_p95_latency_us: Option<u64>,
    pub auto_rollback: bool,
    pub state: CanaryState,
    pub stable_stats: CanaryTrackWindowStats,
    pub canary_stats: CanaryTrackWindowStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_at: Option<String>,
    pub updated_at: String,
}

/// Deterministic routing decision produced for a single incoming execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanaryRoutingDecision {
    pub track: CanaryTrack,
    pub version: u64,
    pub bucket: u8,
    pub weight_pct: u8,
    pub routing_key_hash: String,
}

/// Result returned after recording an execution outcome into the canary controller.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CanaryOutcomeReport {
    pub track: CanaryTrack,
    pub version: u64,
    pub success: bool,
    pub duration_us: u64,
    pub auto_rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_reason: Option<String>,
    pub state: CanaryState,
    pub weight_pct: u8,
    pub canary_error_rate_pct: f64,
    pub canary_window_samples: usize,
    pub canary_p95_latency_us: u64,
    pub stable_error_rate_pct: f64,
    pub stable_p95_latency_us: u64,
}

/// Internal persisted envelope combining the public record with bounded sliding-window samples.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedCanaryBundle {
    pub record: CanaryRolloutRecord,
    pub stable_samples: Vec<CanarySample>,
    pub canary_samples: Vec<CanarySample>,
}

/// Computes a deterministic bucket in `0..=99` from `(tenant_id, workflow_id, routing_key)`
/// using SHA-256 so retries with the same `Idempotency-Key` / request key always stick to the
/// same bucket and increasing `weight_pct` is strictly monotonic.
pub fn compute_canary_bucket(
    tenant_id: &str,
    workflow_id: &str,
    routing_key: &str,
) -> (u8, String) {
    let tid = normalize_tenant_id(tenant_id);
    let mut hasher = Sha256::new();
    hasher.update(b"n8n-rs-canary-v1\0");
    hasher.update(tid.as_bytes());
    hasher.update(b"\0");
    hasher.update(workflow_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(routing_key.as_bytes());
    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    let hash_u64 = u64::from_be_bytes(prefix);
    let bucket = (hash_u64 % 100) as u8;
    let short_hash = hex::encode(&digest[..8]);
    (bucket, short_hash)
}

/// Extracts a deterministic canary routing key from incoming HTTP headers and payload.
/// Priority: `Idempotency-Key` -> `X-Idempotency-Key` -> `X-Canary-Key` -> `X-Request-Id` ->
/// `X-Correlation-Id` -> SHA-256 fallback over `(method, path, body_bytes)`.
pub fn extract_canary_routing_key(
    headers: &BTreeMap<String, String>,
    method: &str,
    path: &str,
    body_bytes: &[u8],
) -> String {
    for hdr_name in [
        "idempotency-key",
        "x-idempotency-key",
        "x-canary-key",
        "x-request-id",
        "x-correlation-id",
    ] {
        if let Some(val) = headers.get(hdr_name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return format!("hdr:{hdr_name}:{trimmed}");
            }
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(b"\0");
    hasher.update(path.as_bytes());
    hasher.update(b"\0");
    hasher.update(body_bytes);
    format!("body:{}", hex::encode(hasher.finalize()))
}

#[derive(Debug, Clone)]
struct CanaryEntry {
    tenant_id: String,
    workflow_id: String,
    stable_version: u64,
    canary_version: u64,
    stable_workflow: Option<Workflow>,
    canary_workflow: Option<Workflow>,
    weight_pct: u8,
    max_error_rate_pct: f64,
    min_samples: u64,
    window_size: usize,
    max_p95_latency_us: Option<u64>,
    auto_rollback: bool,
    state: CanaryState,
    stable_total_requests: u64,
    stable_total_errors: u64,
    stable_samples: VecDeque<CanarySample>,
    canary_total_requests: u64,
    canary_total_errors: u64,
    canary_samples: VecDeque<CanarySample>,
    rollback_reason: Option<String>,
    rolled_back_at: Option<String>,
    promoted_at: Option<String>,
    updated_at: String,
}

impl CanaryEntry {
    fn to_record(&self) -> CanaryRolloutRecord {
        CanaryRolloutRecord {
            tenant_id: self.tenant_id.clone(),
            workflow_id: self.workflow_id.clone(),
            stable_version: self.stable_version,
            canary_version: self.canary_version,
            weight_pct: self.weight_pct,
            max_error_rate_pct: self.max_error_rate_pct,
            min_samples: self.min_samples,
            window_size: self.window_size,
            max_p95_latency_us: self.max_p95_latency_us,
            auto_rollback: self.auto_rollback,
            state: self.state,
            stable_stats: compute_track_window_stats(
                self.stable_total_requests,
                self.stable_total_errors,
                &self.stable_samples,
            ),
            canary_stats: compute_track_window_stats(
                self.canary_total_requests,
                self.canary_total_errors,
                &self.canary_samples,
            ),
            rollback_reason: self.rollback_reason.clone(),
            rolled_back_at: self.rolled_back_at.clone(),
            promoted_at: self.promoted_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }

    fn to_bundle(&self) -> PersistedCanaryBundle {
        PersistedCanaryBundle {
            record: self.to_record(),
            stable_samples: self.stable_samples.iter().cloned().collect(),
            canary_samples: self.canary_samples.iter().cloned().collect(),
        }
    }

    fn route(&self, routing_key: &str) -> CanaryRoutingDecision {
        let (bucket, routing_key_hash) =
            compute_canary_bucket(&self.tenant_id, &self.workflow_id, routing_key);
        let use_canary =
            self.state == CanaryState::Active && self.weight_pct > 0 && bucket < self.weight_pct;
        if use_canary {
            CanaryRoutingDecision {
                track: CanaryTrack::Canary,
                version: self.canary_version,
                bucket,
                weight_pct: self.weight_pct,
                routing_key_hash,
            }
        } else {
            CanaryRoutingDecision {
                track: CanaryTrack::Stable,
                version: self.stable_version,
                bucket,
                weight_pct: self.weight_pct,
                routing_key_hash,
            }
        }
    }

    fn push_sample(&mut self, track: CanaryTrack, sample: CanarySample) {
        let cap = self.window_size.max(1);
        match track {
            CanaryTrack::Stable => {
                self.stable_total_requests = self.stable_total_requests.saturating_add(1);
                if !sample.success {
                    self.stable_total_errors = self.stable_total_errors.saturating_add(1);
                }
                self.stable_samples.push_back(sample);
                while self.stable_samples.len() > cap {
                    self.stable_samples.pop_front();
                }
            }
            CanaryTrack::Canary => {
                self.canary_total_requests = self.canary_total_requests.saturating_add(1);
                if !sample.success {
                    self.canary_total_errors = self.canary_total_errors.saturating_add(1);
                }
                self.canary_samples.push_back(sample);
                while self.canary_samples.len() > cap {
                    self.canary_samples.pop_front();
                }
            }
        }
    }
}

/// Thread-safe canary workflow traffic splitter & auto-rollback controller.
#[derive(Debug, Default)]
pub struct CanaryController {
    entries: Mutex<BTreeMap<(String, String), CanaryEntry>>,
}

impl CanaryController {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Configures or updates a canary rollout for `(tenant_id, workflow_id)`.
    /// If `canary_version` or `stable_version` changes (or previous state was not Active),
    /// sliding-window counters reset cleanly for the new rollout. Updating only `weight_pct`
    /// or thresholds on the same `(stable_version, canary_version)` while active preserves stats.
    pub fn configure(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        policy: &CanaryPolicyConfig,
        stable_workflow: Option<Workflow>,
        canary_workflow: Option<Workflow>,
    ) -> Result<CanaryRolloutRecord, EngineError> {
        let cfg = policy.validate()?;
        let tid = normalize_tenant_id(tenant_id).to_string();
        let wfid = workflow_id.trim().to_string();
        if wfid.is_empty() {
            return Err(EngineError::InvalidInput(
                "canary workflow_id must not be empty".into(),
            ));
        }
        let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| EngineError::Server("canary controller lock poisoned".into()))?;

        let key = (tid.clone(), wfid.clone());
        let preserve_window = guard.get(&key).is_some_and(|existing| {
            existing.state == CanaryState::Active
                && existing.stable_version == cfg.stable_version
                && existing.canary_version == cfg.canary_version
        });

        let state = if cfg.weight_pct == 0 {
            CanaryState::Paused
        } else {
            CanaryState::Active
        };

        let entry = if preserve_window {
            if let Some(mut existing) = guard.remove(&key) {
                existing.weight_pct = cfg.weight_pct;
                existing.max_error_rate_pct = cfg.max_error_rate_pct;
                existing.min_samples = cfg.min_samples;
                existing.window_size = cfg.window_size;
                existing.max_p95_latency_us = cfg.max_p95_latency_us;
                existing.auto_rollback = cfg.auto_rollback;
                existing.state = state;
                if stable_workflow.is_some() {
                    existing.stable_workflow = stable_workflow;
                }
                if canary_workflow.is_some() {
                    existing.canary_workflow = canary_workflow;
                }
                while existing.stable_samples.len() > cfg.window_size {
                    existing.stable_samples.pop_front();
                }
                while existing.canary_samples.len() > cfg.window_size {
                    existing.canary_samples.pop_front();
                }
                existing.updated_at = now_iso;
                existing
            } else {
                build_fresh_entry(
                    tid,
                    wfid,
                    &cfg,
                    state,
                    stable_workflow,
                    canary_workflow,
                    now_iso,
                )
            }
        } else {
            build_fresh_entry(
                tid,
                wfid,
                &cfg,
                state,
                stable_workflow,
                canary_workflow,
                now_iso,
            )
        };

        let record = entry.to_record();
        guard.insert(key, entry);
        Ok(record)
    }

    /// Hydrates a persisted canary bundle (typically loaded from SQLite at server startup).
    pub fn restore_bundle(
        &self,
        bundle: PersistedCanaryBundle,
        stable_workflow: Option<Workflow>,
        canary_workflow: Option<Workflow>,
    ) -> Result<(), EngineError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| EngineError::Server("canary controller lock poisoned".into()))?;
        let rec = bundle.record;
        let tid = normalize_tenant_id(&rec.tenant_id).to_string();
        let wfid = rec.workflow_id.clone();
        let mut stable_samples: VecDeque<CanarySample> = bundle.stable_samples.into();
        let mut canary_samples: VecDeque<CanarySample> = bundle.canary_samples.into();
        let cap = rec.window_size.max(1);
        while stable_samples.len() > cap {
            stable_samples.pop_front();
        }
        while canary_samples.len() > cap {
            canary_samples.pop_front();
        }
        guard.insert(
            (tid.clone(), wfid.clone()),
            CanaryEntry {
                tenant_id: tid,
                workflow_id: wfid,
                stable_version: rec.stable_version,
                canary_version: rec.canary_version,
                stable_workflow,
                canary_workflow,
                weight_pct: rec.weight_pct,
                max_error_rate_pct: rec.max_error_rate_pct,
                min_samples: rec.min_samples,
                window_size: cap,
                max_p95_latency_us: rec.max_p95_latency_us,
                auto_rollback: rec.auto_rollback,
                state: rec.state,
                stable_total_requests: rec.stable_stats.total_requests,
                stable_total_errors: rec.stable_stats.total_errors,
                stable_samples,
                canary_total_requests: rec.canary_stats.total_requests,
                canary_total_errors: rec.canary_stats.total_errors,
                canary_samples,
                rollback_reason: rec.rollback_reason,
                rolled_back_at: rec.rolled_back_at,
                promoted_at: rec.promoted_at,
                updated_at: rec.updated_at,
            },
        );
        Ok(())
    }

    /// Deterministically routes an incoming execution for `(tenant_id, workflow_id)` and returns
    /// the [`CanaryRoutingDecision`] plus the cached [`Workflow`] revision to run (if loaded).
    pub fn route(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        routing_key: &str,
    ) -> Option<(CanaryRoutingDecision, Option<Workflow>)> {
        let tid = normalize_tenant_id(tenant_id).to_string();
        let guard = self.entries.lock().ok()?;
        let entry = guard.get(&(tid, workflow_id.to_string()))?;
        let decision = entry.route(routing_key);
        let wf = match decision.track {
            CanaryTrack::Canary => entry.canary_workflow.clone(),
            CanaryTrack::Stable => entry.stable_workflow.clone(),
        };
        Some((decision, wf))
    }

    /// Records the execution outcome (`success`, `duration_us`) for `track` and evaluates
    /// automatic error-budget (and optional p95 latency-budget) rollback rules.
    /// Returns `(CanaryOutcomeReport, PersistedCanaryBundle)` if a rollout exists.
    pub fn record_outcome(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        track: CanaryTrack,
        success: bool,
        duration_us: u64,
        now_unix: i64,
    ) -> Result<Option<(CanaryOutcomeReport, PersistedCanaryBundle)>, EngineError> {
        let tid = normalize_tenant_id(tenant_id).to_string();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| EngineError::Server("canary controller lock poisoned".into()))?;
        let Some(entry) = guard.get_mut(&(tid, workflow_id.to_string())) else {
            return Ok(None);
        };

        let sample = CanarySample {
            success,
            duration_us,
            timestamp_unix: now_unix,
        };
        entry.push_sample(track, sample);

        let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        entry.updated_at = now_iso.clone();

        let stable_stats = compute_track_window_stats(
            entry.stable_total_requests,
            entry.stable_total_errors,
            &entry.stable_samples,
        );
        let canary_stats = compute_track_window_stats(
            entry.canary_total_requests,
            entry.canary_total_errors,
            &entry.canary_samples,
        );

        let mut auto_rolled_back = false;
        let mut rollback_reason: Option<String> = None;

        if track == CanaryTrack::Canary
            && entry.state == CanaryState::Active
            && entry.auto_rollback
            && (canary_stats.window_samples as u64) >= entry.min_samples
        {
            if canary_stats.error_rate_pct > entry.max_error_rate_pct {
                let reason = format!(
                    "auto-rollback: canary v{} error rate {:.2}% exceeded threshold {:.2}% over {} samples (errors={})",
                    entry.canary_version,
                    canary_stats.error_rate_pct,
                    entry.max_error_rate_pct,
                    canary_stats.window_samples,
                    canary_stats.window_errors
                );
                entry.weight_pct = 0;
                entry.state = CanaryState::RolledBack;
                entry.rollback_reason = Some(reason.clone());
                entry.rolled_back_at = Some(now_iso);
                auto_rolled_back = true;
                rollback_reason = Some(reason);
            } else if let Some(max_p95) = entry.max_p95_latency_us {
                if canary_stats.p95_latency_us > max_p95 {
                    let reason = format!(
                        "auto-rollback: canary v{} p95 latency {}us exceeded threshold {}us over {} samples",
                        entry.canary_version,
                        canary_stats.p95_latency_us,
                        max_p95,
                        canary_stats.window_samples
                    );
                    entry.weight_pct = 0;
                    entry.state = CanaryState::RolledBack;
                    entry.rollback_reason = Some(reason.clone());
                    entry.rolled_back_at = Some(now_iso);
                    auto_rolled_back = true;
                    rollback_reason = Some(reason);
                }
            }
        }

        let version = match track {
            CanaryTrack::Stable => entry.stable_version,
            CanaryTrack::Canary => entry.canary_version,
        };
        let report = CanaryOutcomeReport {
            track,
            version,
            success,
            duration_us,
            auto_rolled_back,
            rollback_reason,
            state: entry.state,
            weight_pct: entry.weight_pct,
            canary_error_rate_pct: canary_stats.error_rate_pct,
            canary_window_samples: canary_stats.window_samples,
            canary_p95_latency_us: canary_stats.p95_latency_us,
            stable_error_rate_pct: stable_stats.error_rate_pct,
            stable_p95_latency_us: stable_stats.p95_latency_us,
        };
        let bundle = entry.to_bundle();
        Ok(Some((report, bundle)))
    }

    /// Returns the live status record for `(tenant_id, workflow_id)`.
    pub fn status(&self, tenant_id: &str, workflow_id: &str) -> Option<CanaryRolloutRecord> {
        let tid = normalize_tenant_id(tenant_id).to_string();
        self.entries.lock().ok().and_then(|g| {
            g.get(&(tid, workflow_id.to_string()))
                .map(CanaryEntry::to_record)
        })
    }

    /// Returns the full persisted bundle for `(tenant_id, workflow_id)`.
    pub fn snapshot_bundle(
        &self,
        tenant_id: &str,
        workflow_id: &str,
    ) -> Option<PersistedCanaryBundle> {
        let tid = normalize_tenant_id(tenant_id).to_string();
        self.entries.lock().ok().and_then(|g| {
            g.get(&(tid, workflow_id.to_string()))
                .map(CanaryEntry::to_bundle)
        })
    }

    /// Lists all canary rollouts scoped to `tenant_id`, ordered deterministically by `workflow_id`.
    pub fn list_for_tenant(&self, tenant_id: &str) -> Vec<CanaryRolloutRecord> {
        let tid = normalize_tenant_id(tenant_id);
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        guard
            .iter()
            .filter(|((t, _), _)| t == tid)
            .map(|(_, entry)| entry.to_record())
            .collect()
    }

    /// Promotes the canary version to become the new stable version (`weight_pct = 0`, `state = Promoted`).
    pub fn promote(
        &self,
        tenant_id: &str,
        workflow_id: &str,
    ) -> Result<(PersistedCanaryBundle, Option<Workflow>), EngineError> {
        let tid = normalize_tenant_id(tenant_id).to_string();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| EngineError::Server("canary controller lock poisoned".into()))?;
        let entry = guard
            .get_mut(&(tid, workflow_id.to_string()))
            .ok_or_else(|| {
                EngineError::InvalidInput(format!(
                    "no canary rollout configured for workflow '{workflow_id}'"
                ))
            })?;
        let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let promoted_wf = entry.canary_workflow.clone();
        entry.stable_version = entry.canary_version;
        entry.stable_workflow = promoted_wf.clone();
        entry.weight_pct = 0;
        entry.state = CanaryState::Promoted;
        entry.promoted_at = Some(now_iso.clone());
        entry.updated_at = now_iso;
        Ok((entry.to_bundle(), promoted_wf))
    }

    /// Immediately rolls back the canary rollout to `0%` canary (`state = RolledBack`).
    pub fn rollback(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        reason: &str,
    ) -> Result<(PersistedCanaryBundle, Option<Workflow>), EngineError> {
        let tid = normalize_tenant_id(tenant_id).to_string();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| EngineError::Server("canary controller lock poisoned".into()))?;
        let entry = guard
            .get_mut(&(tid, workflow_id.to_string()))
            .ok_or_else(|| {
                EngineError::InvalidInput(format!(
                    "no canary rollout configured for workflow '{workflow_id}'"
                ))
            })?;
        let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let clean_reason = if reason.trim().is_empty() {
            "manual rollback".to_string()
        } else {
            reason.trim().to_string()
        };
        entry.weight_pct = 0;
        entry.state = CanaryState::RolledBack;
        entry.rollback_reason = Some(clean_reason);
        entry.rolled_back_at = Some(now_iso.clone());
        entry.updated_at = now_iso;
        let stable_wf = entry.stable_workflow.clone();
        Ok((entry.to_bundle(), stable_wf))
    }

    /// Deletes any canary configuration for `(tenant_id, workflow_id)`.
    pub fn remove(&self, tenant_id: &str, workflow_id: &str) -> Option<CanaryRolloutRecord> {
        let tid = normalize_tenant_id(tenant_id).to_string();
        self.entries.lock().ok().and_then(|mut g| {
            g.remove(&(tid, workflow_id.to_string()))
                .map(|e| e.to_record())
        })
    }
}

fn build_fresh_entry(
    tenant_id: String,
    workflow_id: String,
    cfg: &CanaryPolicyConfig,
    state: CanaryState,
    stable_workflow: Option<Workflow>,
    canary_workflow: Option<Workflow>,
    now_iso: String,
) -> CanaryEntry {
    CanaryEntry {
        tenant_id,
        workflow_id,
        stable_version: cfg.stable_version,
        canary_version: cfg.canary_version,
        stable_workflow,
        canary_workflow,
        weight_pct: cfg.weight_pct,
        max_error_rate_pct: cfg.max_error_rate_pct,
        min_samples: cfg.min_samples,
        window_size: cfg.window_size,
        max_p95_latency_us: cfg.max_p95_latency_us,
        auto_rollback: cfg.auto_rollback,
        state,
        stable_total_requests: 0,
        stable_total_errors: 0,
        stable_samples: VecDeque::new(),
        canary_total_requests: 0,
        canary_total_errors: 0,
        canary_samples: VecDeque::new(),
        rollback_reason: None,
        rolled_back_at: None,
        promoted_at: None,
        updated_at: now_iso,
    }
}

fn normalize_tenant_id(tenant_id: &str) -> &str {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        DEFAULT_TENANT_ID
    } else {
        trimmed
    }
}
