use crate::server::{TokenBucket, WebhookRateLimitConfig};
use chrono::{Datelike, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Per-tenant quota & rate-limit governance policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantQuotaConfig {
    /// Maximum executions permitted per calendar UTC month (`YYYY-MM`).
    #[serde(
        rename = "monthlyExecutionQuota",
        alias = "monthly_execution_quota",
        default
    )]
    pub monthly_execution_quota: Option<u64>,
    /// Maximum concurrent in-flight executions permitted for this tenant.
    #[serde(
        rename = "maxConcurrentExecutions",
        alias = "max_concurrent_executions",
        default
    )]
    pub max_concurrent_executions: Option<usize>,
    /// Per-minute sustained webhook request rate for this tenant.
    #[serde(
        rename = "webhookRateLimitPerMin",
        alias = "webhook_rate_limit_per_min",
        default
    )]
    pub webhook_rate_limit_per_min: Option<u32>,
    /// Optional burst capacity for webhook token bucket (defaults to `webhook_rate_limit_per_min`).
    #[serde(rename = "webhookBurst", alias = "webhook_burst", default)]
    pub webhook_burst: Option<u32>,
    /// Per-minute sustained `/api/v1/*` request rate for this tenant.
    #[serde(
        rename = "apiRateLimitPerMin",
        alias = "api_rate_limit_per_min",
        default
    )]
    pub api_rate_limit_per_min: Option<u32>,
    /// Optional burst capacity for API token bucket (defaults to `api_rate_limit_per_min`).
    #[serde(rename = "apiBurst", alias = "api_burst", default)]
    pub api_burst: Option<u32>,
}

/// Reason a tenant request or execution was rejected with HTTP `429 Too Many Requests`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum QuotaRejection {
    WebhookRateLimited {
        tenant_id: String,
        limit_per_min: u32,
        capacity: u32,
        retry_after_secs: u64,
    },
    ApiRateLimited {
        tenant_id: String,
        limit_per_min: u32,
        capacity: u32,
        retry_after_secs: u64,
    },
    MonthlyQuotaExceeded {
        tenant_id: String,
        period: String,
        limit: u64,
        used: u64,
        retry_after_secs: u64,
    },
    ConcurrencyLimitExceeded {
        tenant_id: String,
        limit: usize,
        active: usize,
        retry_after_secs: u64,
    },
}

impl QuotaRejection {
    pub fn retry_after_secs(&self) -> u64 {
        match self {
            Self::WebhookRateLimited {
                retry_after_secs, ..
            }
            | Self::ApiRateLimited {
                retry_after_secs, ..
            }
            | Self::MonthlyQuotaExceeded {
                retry_after_secs, ..
            }
            | Self::ConcurrencyLimitExceeded {
                retry_after_secs, ..
            } => *retry_after_secs,
        }
    }

    pub fn metric_kind(&self) -> &'static str {
        match self {
            Self::WebhookRateLimited { .. } => "webhook_rate_limit",
            Self::ApiRateLimited { .. } => "api_rate_limit",
            Self::MonthlyQuotaExceeded { .. } => "monthly_quota",
            Self::ConcurrencyLimitExceeded { .. } => "concurrency_cap",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::WebhookRateLimited {
                tenant_id,
                limit_per_min,
                retry_after_secs,
                ..
            } => format!(
                "Tenant '{tenant_id}' exceeded webhook rate limit ({limit_per_min}/min); retry after {retry_after_secs}s"
            ),
            Self::ApiRateLimited {
                tenant_id,
                limit_per_min,
                retry_after_secs,
                ..
            } => format!(
                "Tenant '{tenant_id}' exceeded API rate limit ({limit_per_min}/min); retry after {retry_after_secs}s"
            ),
            Self::MonthlyQuotaExceeded {
                tenant_id,
                period,
                limit,
                used,
                ..
            } => format!(
                "Tenant '{tenant_id}' exceeded monthly execution quota for {period} ({used}/{limit})"
            ),
            Self::ConcurrencyLimitExceeded {
                tenant_id,
                limit,
                active,
                ..
            } => format!(
                "Tenant '{tenant_id}' exceeded concurrent execution limit ({active}/{limit})"
            ),
        }
    }

    /// Standard HTTP headers emitted on `429 Too Many Requests` responses.
    pub fn http_headers(&self) -> BTreeMap<String, String> {
        let mut h = BTreeMap::new();
        h.insert(
            "Retry-After".to_string(),
            self.retry_after_secs().max(1).to_string(),
        );
        match self {
            Self::WebhookRateLimited { capacity, .. } => {
                h.insert(
                    "X-RateLimit-Scope".to_string(),
                    "tenant-webhook".to_string(),
                );
                h.insert("X-RateLimit-Limit".to_string(), capacity.to_string());
                h.insert("X-RateLimit-Remaining".to_string(), "0".to_string());
            }
            Self::ApiRateLimited { capacity, .. } => {
                h.insert("X-RateLimit-Scope".to_string(), "tenant-api".to_string());
                h.insert("X-RateLimit-Limit".to_string(), capacity.to_string());
                h.insert("X-RateLimit-Remaining".to_string(), "0".to_string());
            }
            Self::MonthlyQuotaExceeded {
                period,
                limit,
                used,
                ..
            } => {
                h.insert("X-Quota-Period".to_string(), period.clone());
                h.insert("X-Quota-Limit".to_string(), limit.to_string());
                h.insert("X-Quota-Used".to_string(), used.to_string());
                h.insert("X-Quota-Remaining".to_string(), "0".to_string());
            }
            Self::ConcurrencyLimitExceeded { limit, active, .. } => {
                h.insert("X-Concurrency-Limit".to_string(), limit.to_string());
                h.insert("X-Concurrency-Active".to_string(), active.to_string());
            }
        }
        h
    }
}

/// Per-workflow aggregated usage counters returned by `GET /api/v1/usage`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowUsageSummary {
    #[serde(rename = "workflowId")]
    pub workflow_id: String,
    #[serde(rename = "workflowName")]
    pub workflow_name: String,
    #[serde(rename = "executionsTotal")]
    pub executions_total: u64,
    #[serde(rename = "executionsSuccess")]
    pub executions_success: u64,
    #[serde(rename = "executionsError")]
    pub executions_error: u64,
    #[serde(rename = "executionsWaiting")]
    pub executions_waiting: u64,
    #[serde(rename = "nodeStepsTotal")]
    pub node_steps_total: u64,
    #[serde(rename = "durationUsTotal")]
    pub duration_us_total: u64,
}

/// Tenant-wide aggregated usage totals returned by `GET /api/v1/usage`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantUsageTotals {
    #[serde(rename = "executionsTotal")]
    pub executions_total: u64,
    #[serde(rename = "executionsSuccess")]
    pub executions_success: u64,
    #[serde(rename = "executionsError")]
    pub executions_error: u64,
    #[serde(rename = "executionsWaiting")]
    pub executions_waiting: u64,
    #[serde(rename = "nodeStepsTotal")]
    pub node_steps_total: u64,
    #[serde(rename = "durationUsTotal")]
    pub duration_us_total: u64,
    #[serde(rename = "rateLimitedWebhook")]
    pub rate_limited_webhook: u64,
    #[serde(rename = "rateLimitedApi")]
    pub rate_limited_api: u64,
    #[serde(rename = "quotaRejected")]
    pub quota_rejected: u64,
    #[serde(rename = "concurrencyRejected")]
    pub concurrency_rejected: u64,
}

/// Quota status snapshot returned inside `GET /api/v1/usage`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantQuotaStatus {
    #[serde(rename = "monthlyExecutionQuota")]
    pub monthly_execution_quota: Option<u64>,
    #[serde(rename = "monthlyExecutionsUsed")]
    pub monthly_executions_used: u64,
    #[serde(rename = "monthlyExecutionsRemaining")]
    pub monthly_executions_remaining: Option<u64>,
    #[serde(rename = "maxConcurrentExecutions")]
    pub max_concurrent_executions: Option<usize>,
    #[serde(rename = "activeConcurrentExecutions")]
    pub active_concurrent_executions: usize,
    #[serde(rename = "webhookRateLimitPerMin")]
    pub webhook_rate_limit_per_min: Option<u32>,
    #[serde(rename = "webhookBurst")]
    pub webhook_burst: Option<u32>,
    #[serde(rename = "apiRateLimitPerMin")]
    pub api_rate_limit_per_min: Option<u32>,
    #[serde(rename = "apiBurst")]
    pub api_burst: Option<u32>,
}

/// Complete `GET /api/v1/usage` response envelope for a single tenant and billing period.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantUsageReport {
    #[serde(rename = "tenantId")]
    pub tenant_id: String,
    pub period: String,
    pub quota: TenantQuotaStatus,
    pub totals: TenantUsageTotals,
    pub workflows: Vec<WorkflowUsageSummary>,
}

/// Stored usage data fetched from SQLite for a tenant + period.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredTenantUsage {
    pub workflows: Vec<WorkflowUsageSummary>,
    pub rejections: BTreeMap<String, u64>,
}

/// Formats a Unix timestamp (seconds) into a UTC billing period `"YYYY-MM"`.
pub fn period_ym_from_unix(unix_secs: i64) -> String {
    let dt = Utc
        .timestamp_opt(unix_secs, 0)
        .single()
        .unwrap_or_else(Utc::now);
    format!("{:04}-{:02}", dt.year(), dt.month())
}

/// Computes seconds remaining until the first second of the next UTC calendar month (`>= 1`).
pub fn seconds_until_next_month(unix_secs: i64) -> u64 {
    let dt = Utc
        .timestamp_opt(unix_secs, 0)
        .single()
        .unwrap_or_else(Utc::now);
    let (next_year, next_month) = if dt.month() == 12 {
        (dt.year().saturating_add(1), 1u32)
    } else {
        (dt.year(), dt.month() + 1)
    };
    let next_start = Utc
        .with_ymd_and_hms(next_year, next_month, 1, 0, 0, 0)
        .single()
        .map(|d| d.timestamp())
        .unwrap_or(unix_secs.saturating_add(3600));
    next_start.saturating_sub(unix_secs).max(1) as u64
}

#[derive(Debug, Default)]
struct MeteringInner {
    default_quota: Option<TenantQuotaConfig>,
    tenant_quotas: BTreeMap<String, TenantQuotaConfig>,
    /// Active concurrent executions per tenant.
    active_executions: BTreeMap<String, usize>,
    /// Monthly admitted execution count per `(tenant_id, period_ym)` (kept in sync with SQLite).
    monthly_counts: BTreeMap<(String, String), u64>,
    /// Per-tenant webhook token buckets.
    webhook_buckets: BTreeMap<String, (u32, u32, TokenBucket)>,
    /// Per-tenant API token buckets.
    api_buckets: BTreeMap<String, (u32, u32, TokenBucket)>,
    /// Optional deterministic Unix clock override (seconds).
    clock_override_unix: Option<i64>,
    /// Base monotonic anchor for `clock_override_unix` bucket transitions.
    clock_origin_unix: Option<i64>,
}

/// Thread-safe multi-tenant quota, concurrency, and rate-limit controller.
#[derive(Debug, Default)]
pub struct TenantMeteringController {
    inner: Arc<Mutex<MeteringInner>>,
}

/// RAII guard that automatically decrements a tenant's active concurrent execution count on drop.
pub struct TenantExecutionGuard {
    inner: Arc<Mutex<MeteringInner>>,
    tenant_id: String,
    period: String,
    active_after_acquire: usize,
    monthly_remaining_after_acquire: Option<u64>,
}

impl TenantExecutionGuard {
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn period(&self) -> &str {
        &self.period
    }

    pub fn active_count(&self) -> usize {
        self.active_after_acquire
    }

    pub fn monthly_remaining(&self) -> Option<u64> {
        self.monthly_remaining_after_acquire
    }
}

impl Drop for TenantExecutionGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(cnt) = guard.active_executions.get_mut(&self.tenant_id) {
                *cnt = cnt.saturating_sub(1);
            }
        }
    }
}

impl TenantMeteringController {
    pub fn new(
        default_quota: Option<TenantQuotaConfig>,
        tenant_quotas: BTreeMap<String, TenantQuotaConfig>,
        clock_override_unix: Option<i64>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MeteringInner {
                default_quota,
                tenant_quotas,
                active_executions: BTreeMap::new(),
                monthly_counts: BTreeMap::new(),
                webhook_buckets: BTreeMap::new(),
                api_buckets: BTreeMap::new(),
                clock_override_unix,
                clock_origin_unix: clock_override_unix,
            })),
        }
    }

    /// Sets or clears a deterministic Unix clock override (seconds) for quota & rate-limit testing.
    pub fn set_clock_unix(&self, unix_secs: Option<i64>) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.clock_origin_unix.is_none() {
                guard.clock_origin_unix = unix_secs;
            }
            guard.clock_override_unix = unix_secs;
        }
    }

    /// Advances the deterministic clock by `delta_secs` (initializes from current UTC if unset).
    pub fn advance_clock_secs(&self, delta_secs: i64) -> i64 {
        if let Ok(mut guard) = self.inner.lock() {
            let cur = guard
                .clock_override_unix
                .unwrap_or_else(|| Utc::now().timestamp());
            if guard.clock_origin_unix.is_none() {
                guard.clock_origin_unix = Some(cur);
            }
            let next = cur.saturating_add(delta_secs);
            guard.clock_override_unix = Some(next);
            next
        } else {
            Utc::now().timestamp()
        }
    }

    /// Returns the effective current Unix timestamp in seconds.
    pub fn current_unix_secs(&self) -> i64 {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.clock_override_unix)
            .unwrap_or_else(|| Utc::now().timestamp())
    }

    /// Returns the current UTC billing period `"YYYY-MM"`.
    pub fn current_period(&self) -> String {
        period_ym_from_unix(self.current_unix_secs())
    }

    /// Sets or updates a tenant's quota policy at runtime.
    pub fn set_tenant_quota(&self, tenant_id: &str, cfg: TenantQuotaConfig) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.tenant_quotas.insert(tenant_id.to_string(), cfg);
            guard.webhook_buckets.remove(tenant_id);
            guard.api_buckets.remove(tenant_id);
        }
    }

    /// Returns the effective quota configuration for `tenant_id`.
    pub fn effective_quota(&self, tenant_id: &str) -> Option<TenantQuotaConfig> {
        let guard = self.inner.lock().ok()?;
        guard
            .tenant_quotas
            .get(tenant_id)
            .cloned()
            .or_else(|| guard.default_quota.clone())
    }

    /// Seeds the in-memory monthly execution counter from persisted SQLite history on startup.
    pub fn seed_monthly_count(&self, tenant_id: &str, period_ym: &str, count: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            let entry = guard
                .monthly_counts
                .entry((tenant_id.to_string(), period_ym.to_string()))
                .or_insert(0);
            *entry = (*entry).max(count);
        }
    }

    /// Returns the current active concurrent execution count for `tenant_id`.
    pub fn active_concurrent(&self, tenant_id: &str) -> usize {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.active_executions.get(tenant_id).copied())
            .unwrap_or(0)
    }

    /// Returns the current monthly execution count tracked for `(tenant_id, period_ym)`.
    pub fn monthly_used(&self, tenant_id: &str, period_ym: &str) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|g| {
                g.monthly_counts
                    .get(&(tenant_id.to_string(), period_ym.to_string()))
                    .copied()
            })
            .unwrap_or(0)
    }

    /// Checks and consumes one token from the tenant's per-minute webhook rate limiter.
    /// Returns `Ok(Some((remaining, capacity)))` if configured & allowed, `Ok(None)` if unlimited,
    /// or `Err(QuotaRejection::WebhookRateLimited { .. })` when throttled.
    pub fn check_webhook_rate_limit(
        &self,
        tenant_id: &str,
    ) -> Result<Option<(u32, u32)>, QuotaRejection> {
        self.check_channel_rate_limit(tenant_id, true)
    }

    /// Checks and consumes one token from the tenant's per-minute `/api/v1/*` rate limiter.
    pub fn check_api_rate_limit(
        &self,
        tenant_id: &str,
    ) -> Result<Option<(u32, u32)>, QuotaRejection> {
        self.check_channel_rate_limit(tenant_id, false)
    }

    fn check_channel_rate_limit(
        &self,
        tenant_id: &str,
        is_webhook: bool,
    ) -> Result<Option<(u32, u32)>, QuotaRejection> {
        let Ok(mut guard) = self.inner.lock() else {
            return Ok(None);
        };
        let cfg_opt = guard
            .tenant_quotas
            .get(tenant_id)
            .cloned()
            .or_else(|| guard.default_quota.clone());
        let Some(cfg) = cfg_opt else {
            return Ok(None);
        };
        let (per_min_opt, burst_opt) = if is_webhook {
            (cfg.webhook_rate_limit_per_min, cfg.webhook_burst)
        } else {
            (cfg.api_rate_limit_per_min, cfg.api_burst)
        };
        let Some(per_min) = per_min_opt else {
            return Ok(None);
        };
        let per_min_safe = per_min.max(1);
        let cap = burst_opt.unwrap_or(per_min_safe).max(1);
        let refill_per_sec = f64::from(per_min_safe) / 60.0;

        let now_override = guard.clock_override_unix;
        let origin = guard
            .clock_origin_unix
            .unwrap_or_else(|| now_override.unwrap_or(0));

        let buckets = if is_webhook {
            &mut guard.webhook_buckets
        } else {
            &mut guard.api_buckets
        };
        let entry = buckets.entry(tenant_id.to_string()).or_insert_with(|| {
            (
                per_min_safe,
                cap,
                TokenBucket::new(WebhookRateLimitConfig::new(cap, refill_per_sec)),
            )
        });
        let outcome = if let Some(now_unix) = now_override {
            let rel_secs = (now_unix.saturating_sub(origin)).max(0) as f64;
            entry.2.try_consume_at(rel_secs)
        } else {
            entry.2.try_consume()
        };

        match outcome {
            Ok((rem, cap_u32)) => Ok(Some((rem, cap_u32))),
            Err(retry_after) => {
                if is_webhook {
                    Err(QuotaRejection::WebhookRateLimited {
                        tenant_id: tenant_id.to_string(),
                        limit_per_min: per_min_safe,
                        capacity: cap,
                        retry_after_secs: retry_after.max(1),
                    })
                } else {
                    Err(QuotaRejection::ApiRateLimited {
                        tenant_id: tenant_id.to_string(),
                        limit_per_min: per_min_safe,
                        capacity: cap,
                        retry_after_secs: retry_after.max(1),
                    })
                }
            }
        }
    }

    /// Atomically checks per-tenant concurrency cap and monthly execution quota, reserving an
    /// execution slot and returning an RAII [`TenantExecutionGuard`].
    ///
    /// `persisted_monthly_used` allows callers with SQLite backing to synchronize any prior
    /// persisted count for the current period before enforcement.
    pub fn acquire_execution_slot(
        &self,
        tenant_id: &str,
        persisted_monthly_used: Option<u64>,
    ) -> Result<TenantExecutionGuard, QuotaRejection> {
        let Ok(mut guard) = self.inner.lock() else {
            let period = period_ym_from_unix(Utc::now().timestamp());
            return Ok(TenantExecutionGuard {
                inner: Arc::clone(&self.inner),
                tenant_id: tenant_id.to_string(),
                period,
                active_after_acquire: 1,
                monthly_remaining_after_acquire: None,
            });
        };

        let now_unix = guard
            .clock_override_unix
            .unwrap_or_else(|| Utc::now().timestamp());
        let period = period_ym_from_unix(now_unix);

        let cfg_opt = guard
            .tenant_quotas
            .get(tenant_id)
            .cloned()
            .or_else(|| guard.default_quota.clone());

        // Synchronize persisted count if higher
        let month_key = (tenant_id.to_string(), period.clone());
        let current_used = {
            let entry = guard.monthly_counts.entry(month_key.clone()).or_insert(0);
            if let Some(persisted) = persisted_monthly_used {
                *entry = (*entry).max(persisted);
            }
            *entry
        };

        // 1. Check concurrency cap first (fast transient backpressure)
        let active_now = guard.active_executions.get(tenant_id).copied().unwrap_or(0);
        if let Some(max_conc) = cfg_opt.as_ref().and_then(|c| c.max_concurrent_executions) {
            if active_now >= max_conc {
                return Err(QuotaRejection::ConcurrencyLimitExceeded {
                    tenant_id: tenant_id.to_string(),
                    limit: max_conc,
                    active: active_now,
                    retry_after_secs: 1,
                });
            }
        }

        // 2. Check monthly execution quota
        let mut monthly_remaining = None;
        if let Some(monthly_cap) = cfg_opt.as_ref().and_then(|c| c.monthly_execution_quota) {
            if current_used >= monthly_cap {
                return Err(QuotaRejection::MonthlyQuotaExceeded {
                    tenant_id: tenant_id.to_string(),
                    period,
                    limit: monthly_cap,
                    used: current_used,
                    retry_after_secs: seconds_until_next_month(now_unix),
                });
            }
            monthly_remaining = Some(monthly_cap.saturating_sub(current_used.saturating_add(1)));
        }

        // 3. Reserve slot atomically
        let new_active = active_now.saturating_add(1);
        guard
            .active_executions
            .insert(tenant_id.to_string(), new_active);
        if let Some(cnt) = guard.monthly_counts.get_mut(&month_key) {
            *cnt = cnt.saturating_add(1);
        }

        Ok(TenantExecutionGuard {
            inner: Arc::clone(&self.inner),
            tenant_id: tenant_id.to_string(),
            period,
            active_after_acquire: new_active,
            monthly_remaining_after_acquire: monthly_remaining,
        })
    }

    /// Acquires only a concurrent execution slot (without incrementing the monthly execution
    /// counter), returning an RAII [`TenantExecutionGuard`] that releases on drop.
    pub fn acquire_concurrency_guard(
        &self,
        tenant_id: &str,
    ) -> Result<TenantExecutionGuard, QuotaRejection> {
        let Ok(mut guard) = self.inner.lock() else {
            let period = period_ym_from_unix(Utc::now().timestamp());
            return Ok(TenantExecutionGuard {
                inner: Arc::clone(&self.inner),
                tenant_id: tenant_id.to_string(),
                period,
                active_after_acquire: 1,
                monthly_remaining_after_acquire: None,
            });
        };
        let now_unix = guard
            .clock_override_unix
            .unwrap_or_else(|| Utc::now().timestamp());
        let period = period_ym_from_unix(now_unix);
        let cfg_opt = guard
            .tenant_quotas
            .get(tenant_id)
            .cloned()
            .or_else(|| guard.default_quota.clone());
        let active_now = guard.active_executions.get(tenant_id).copied().unwrap_or(0);
        if let Some(max_conc) = cfg_opt.as_ref().and_then(|c| c.max_concurrent_executions) {
            if active_now >= max_conc {
                return Err(QuotaRejection::ConcurrencyLimitExceeded {
                    tenant_id: tenant_id.to_string(),
                    limit: max_conc,
                    active: active_now,
                    retry_after_secs: 1,
                });
            }
        }
        let new_active = active_now.saturating_add(1);
        guard
            .active_executions
            .insert(tenant_id.to_string(), new_active);
        Ok(TenantExecutionGuard {
            inner: Arc::clone(&self.inner),
            tenant_id: tenant_id.to_string(),
            period,
            active_after_acquire: new_active,
            monthly_remaining_after_acquire: None,
        })
    }

    /// Assembles a complete [`TenantUsageReport`] from persisted SQLite counters and live quota state.
    pub fn build_usage_report(
        &self,
        tenant_id: &str,
        period: &str,
        stored: StoredTenantUsage,
    ) -> TenantUsageReport {
        let mut totals = TenantUsageTotals::default();
        for wf in &stored.workflows {
            totals.executions_total = totals.executions_total.saturating_add(wf.executions_total);
            totals.executions_success = totals
                .executions_success
                .saturating_add(wf.executions_success);
            totals.executions_error = totals.executions_error.saturating_add(wf.executions_error);
            totals.executions_waiting = totals
                .executions_waiting
                .saturating_add(wf.executions_waiting);
            totals.node_steps_total = totals.node_steps_total.saturating_add(wf.node_steps_total);
            totals.duration_us_total = totals
                .duration_us_total
                .saturating_add(wf.duration_us_total);
        }
        totals.rate_limited_webhook = stored
            .rejections
            .get("webhook_rate_limit")
            .copied()
            .unwrap_or(0);
        totals.rate_limited_api = stored
            .rejections
            .get("api_rate_limit")
            .copied()
            .unwrap_or(0);
        totals.quota_rejected = stored.rejections.get("monthly_quota").copied().unwrap_or(0);
        totals.concurrency_rejected = stored
            .rejections
            .get("concurrency_cap")
            .copied()
            .unwrap_or(0);

        let cfg = self.effective_quota(tenant_id);
        let active_concurrent = self.active_concurrent(tenant_id);
        let in_mem_used = self.monthly_used(tenant_id, period);
        let monthly_used = totals.executions_total.max(in_mem_used);
        let monthly_quota = cfg.as_ref().and_then(|c| c.monthly_execution_quota);
        let monthly_remaining = monthly_quota.map(|cap| cap.saturating_sub(monthly_used));

        TenantUsageReport {
            tenant_id: tenant_id.to_string(),
            period: period.to_string(),
            quota: TenantQuotaStatus {
                monthly_execution_quota: monthly_quota,
                monthly_executions_used: monthly_used,
                monthly_executions_remaining: monthly_remaining,
                max_concurrent_executions: cfg.as_ref().and_then(|c| c.max_concurrent_executions),
                active_concurrent_executions: active_concurrent,
                webhook_rate_limit_per_min: cfg.as_ref().and_then(|c| c.webhook_rate_limit_per_min),
                webhook_burst: cfg.as_ref().and_then(|c| c.webhook_burst),
                api_rate_limit_per_min: cfg.as_ref().and_then(|c| c.api_rate_limit_per_min),
                api_burst: cfg.as_ref().and_then(|c| c.api_burst),
            },
            totals,
            workflows: stored.workflows,
        }
    }
}
