use crate::engine::NodeExecutionTrace;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Thread-safe Prometheus observability registry for `n8n-rs` live server & execution engine.
/// Uses deterministic `BTreeMap` label ordering and normalized route classes so no secrets,
/// tokens, credentials, or high-cardinality user paths ever leak into `/metrics`.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    workflow_executions: Mutex<BTreeMap<String, u64>>,
    http_requests: Mutex<BTreeMap<(String, String, u16), u64>>,
    node_durations_us: Mutex<BTreeMap<String, (u64, u64)>>,
    active_queue_depth: AtomicUsize,
    waiting_executions: AtomicUsize,
    registered_workflows: AtomicUsize,
    registered_webhooks: AtomicUsize,
    registered_schedules: AtomicUsize,
    tenant_executions: Mutex<BTreeMap<(String, String, String), u64>>,
    tenant_node_steps: Mutex<BTreeMap<(String, String), u64>>,
    tenant_rate_limited: Mutex<BTreeMap<(String, String), u64>>,
    tenant_active_executions: Mutex<BTreeMap<String, usize>>,
    tenant_quota_remaining: Mutex<BTreeMap<String, u64>>,
    canary_requests: Mutex<BTreeMap<(String, String, String, String), u64>>,
    canary_rollbacks: Mutex<BTreeMap<(String, String, String), u64>>,
    canary_weight_pct: Mutex<BTreeMap<(String, String), u8>>,
}

impl MetricsRegistry {
    pub fn new(workflows: usize, webhooks: usize, schedules: usize) -> Self {
        let reg = Self::default();
        reg.registered_workflows.store(workflows, Ordering::SeqCst);
        reg.registered_webhooks.store(webhooks, Ordering::SeqCst);
        reg.registered_schedules.store(schedules, Ordering::SeqCst);
        reg
    }

    /// Increments the active in-flight execution / queue depth gauge.
    pub fn inc_active_queue(&self) {
        self.active_queue_depth.fetch_add(1, Ordering::SeqCst);
    }

    /// Decrements the active in-flight execution / queue depth gauge.
    pub fn dec_active_queue(&self) {
        loop {
            let cur = self.active_queue_depth.load(Ordering::SeqCst);
            if self
                .active_queue_depth
                .compare_exchange(
                    cur,
                    cur.saturating_sub(1),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                break;
            }
        }
    }

    /// Sets the number of currently paused `/webhook-waiting/:token` executions.
    pub fn set_waiting_executions(&self, count: usize) {
        self.waiting_executions.store(count, Ordering::SeqCst);
    }

    /// Returns current active queue depth (in-flight executions).
    pub fn active_queue_depth(&self) -> usize {
        self.active_queue_depth.load(Ordering::SeqCst)
    }

    /// Returns current waiting executions count.
    pub fn waiting_executions(&self) -> usize {
        self.waiting_executions.load(Ordering::SeqCst)
    }

    /// Records a workflow execution terminal/paused outcome (`success`, `error`, `waiting`).
    pub fn record_workflow_execution(&self, status: &str, trace: &[NodeExecutionTrace]) {
        if let Ok(mut guard) = self.workflow_executions.lock() {
            let entry = guard.entry(status.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        if !trace.is_empty() {
            if let Ok(mut guard) = self.node_durations_us.lock() {
                for step in trace {
                    let entry = guard.entry(step.node_type.clone()).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(1);
                    entry.1 = entry.1.saturating_add(step.duration_us);
                }
            }
        }
    }

    /// Records an HTTP response using a normalized route class (never raw tokens/secrets).
    pub fn record_http_request(&self, method: &str, raw_path: &str, status: u16) {
        let norm_route = normalize_metric_route(raw_path);
        let norm_method = sanitize_method(method);
        if let Ok(mut guard) = self.http_requests.lock() {
            let entry = guard
                .entry((norm_method, norm_route.to_string(), status))
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Records a tenant-scoped workflow execution and its executed node steps.
    pub fn record_tenant_execution(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        status: &str,
        node_steps: u64,
    ) {
        if let Ok(mut guard) = self.tenant_executions.lock() {
            let entry = guard
                .entry((
                    tenant_id.to_string(),
                    workflow_id.to_string(),
                    status.to_string(),
                ))
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
        if let Ok(mut guard) = self.tenant_node_steps.lock() {
            let entry = guard
                .entry((tenant_id.to_string(), workflow_id.to_string()))
                .or_insert(0);
            *entry = entry.saturating_add(node_steps);
        }
    }

    /// Records a tenant rate-limit or quota rejection (`webhook_rate_limit`, `api_rate_limit`,
    /// `monthly_quota`, `concurrency_cap`).
    pub fn record_tenant_rate_limit(&self, tenant_id: &str, kind: &str) {
        if let Ok(mut guard) = self.tenant_rate_limited.lock() {
            let entry = guard
                .entry((tenant_id.to_string(), kind.to_string()))
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Updates a tenant's active concurrent executions gauge.
    pub fn set_tenant_active_executions(&self, tenant_id: &str, active: usize) {
        if let Ok(mut guard) = self.tenant_active_executions.lock() {
            guard.insert(tenant_id.to_string(), active);
        }
    }

    /// Updates a tenant's remaining monthly execution quota gauge.
    pub fn set_tenant_quota_remaining(&self, tenant_id: &str, remaining: u64) {
        if let Ok(mut guard) = self.tenant_quota_remaining.lock() {
            guard.insert(tenant_id.to_string(), remaining);
        }
    }

    /// Records a canary-routed execution (`track` = `stable|canary`, `status` = `success|error`).
    pub fn record_canary_request(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        track: &str,
        status: &str,
    ) {
        if let Ok(mut guard) = self.canary_requests.lock() {
            let entry = guard
                .entry((
                    tenant_id.to_string(),
                    workflow_id.to_string(),
                    track.to_string(),
                    status.to_string(),
                ))
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Records a canary rollback event (`mode` = `auto|manual`).
    pub fn record_canary_rollback(&self, tenant_id: &str, workflow_id: &str, mode: &str) {
        if let Ok(mut guard) = self.canary_rollbacks.lock() {
            let entry = guard
                .entry((
                    tenant_id.to_string(),
                    workflow_id.to_string(),
                    mode.to_string(),
                ))
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Sets the active canary traffic split weight percentage (`0..=100`) for a workflow.
    pub fn set_canary_weight_pct(&self, tenant_id: &str, workflow_id: &str, weight_pct: u8) {
        if let Ok(mut guard) = self.canary_weight_pct.lock() {
            guard.insert((tenant_id.to_string(), workflow_id.to_string()), weight_pct);
        }
    }

    /// Renders all metrics in standard Prometheus text exposition format (`0.0.4`).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str(
            "# HELP n8n_rs_workflow_executions_total Total workflow executions by status.\n",
        );
        out.push_str("# TYPE n8n_rs_workflow_executions_total counter\n");
        if let Ok(guard) = self.workflow_executions.lock() {
            for (status, count) in guard.iter() {
                let s = escape_prom_label(status);
                out.push_str(&format!(
                    "n8n_rs_workflow_executions_total{{status=\"{s}\"}} {count}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_active_queue_depth Current number of active in-flight workflow executions.\n");
        out.push_str("# TYPE n8n_rs_active_queue_depth gauge\n");
        out.push_str(&format!(
            "n8n_rs_active_queue_depth {}\n",
            self.active_queue_depth.load(Ordering::SeqCst)
        ));

        out.push_str("# HELP n8n_rs_waiting_executions Current number of paused webhook-waiting executions.\n");
        out.push_str("# TYPE n8n_rs_waiting_executions gauge\n");
        out.push_str(&format!(
            "n8n_rs_waiting_executions {}\n",
            self.waiting_executions.load(Ordering::SeqCst)
        ));

        out.push_str("# HELP n8n_rs_registered_workflows Number of loaded workflows.\n");
        out.push_str("# TYPE n8n_rs_registered_workflows gauge\n");
        out.push_str(&format!(
            "n8n_rs_registered_workflows {}\n",
            self.registered_workflows.load(Ordering::SeqCst)
        ));

        out.push_str("# HELP n8n_rs_registered_webhooks Number of registered webhook routes.\n");
        out.push_str("# TYPE n8n_rs_registered_webhooks gauge\n");
        out.push_str(&format!(
            "n8n_rs_registered_webhooks {}\n",
            self.registered_webhooks.load(Ordering::SeqCst)
        ));

        out.push_str("# HELP n8n_rs_registered_schedules Number of registered cron schedules.\n");
        out.push_str("# TYPE n8n_rs_registered_schedules gauge\n");
        out.push_str(&format!(
            "n8n_rs_registered_schedules {}\n",
            self.registered_schedules.load(Ordering::SeqCst)
        ));

        out.push_str("# HELP n8n_rs_http_requests_total Total HTTP requests handled by method, route class, and status.\n");
        out.push_str("# TYPE n8n_rs_http_requests_total counter\n");
        if let Ok(guard) = self.http_requests.lock() {
            for ((method, route, status), count) in guard.iter() {
                let m = escape_prom_label(method);
                let r = escape_prom_label(route);
                out.push_str(&format!(
                    "n8n_rs_http_requests_total{{method=\"{m}\",route=\"{r}\",status=\"{status}\"}} {count}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_node_duration_seconds Summary of node execution durations in seconds by node type.\n");
        out.push_str("# TYPE n8n_rs_node_duration_seconds summary\n");
        if let Ok(guard) = self.node_durations_us.lock() {
            for (node_type, (count, total_us)) in guard.iter() {
                let nt = escape_prom_label(node_type);
                let secs = (*total_us as f64) / 1_000_000.0;
                out.push_str(&format!(
                    "n8n_rs_node_duration_seconds_sum{{node_type=\"{nt}\"}} {secs:.6}\n"
                ));
                out.push_str(&format!(
                    "n8n_rs_node_duration_seconds_count{{node_type=\"{nt}\"}} {count}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_tenant_executions_total Total workflow executions partitioned by tenant, workflow, and status.\n");
        out.push_str("# TYPE n8n_rs_tenant_executions_total counter\n");
        if let Ok(guard) = self.tenant_executions.lock() {
            for ((tenant, wf_id, status), count) in guard.iter() {
                let t = escape_prom_label(tenant);
                let w = escape_prom_label(wf_id);
                let s = escape_prom_label(status);
                out.push_str(&format!(
                    "n8n_rs_tenant_executions_total{{tenant=\"{t}\",workflow_id=\"{w}\",status=\"{s}\"}} {count}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_tenant_node_steps_total Total executed workflow node steps partitioned by tenant and workflow.\n");
        out.push_str("# TYPE n8n_rs_tenant_node_steps_total counter\n");
        if let Ok(guard) = self.tenant_node_steps.lock() {
            for ((tenant, wf_id), count) in guard.iter() {
                let t = escape_prom_label(tenant);
                let w = escape_prom_label(wf_id);
                out.push_str(&format!(
                    "n8n_rs_tenant_node_steps_total{{tenant=\"{t}\",workflow_id=\"{w}\"}} {count}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_tenant_active_executions Current active concurrent executions per tenant.\n");
        out.push_str("# TYPE n8n_rs_tenant_active_executions gauge\n");
        if let Ok(guard) = self.tenant_active_executions.lock() {
            for (tenant, active) in guard.iter() {
                let t = escape_prom_label(tenant);
                out.push_str(&format!(
                    "n8n_rs_tenant_active_executions{{tenant=\"{t}\"}} {active}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_tenant_rate_limited_total Total tenant quota and rate-limit rejections by tenant and kind.\n");
        out.push_str("# TYPE n8n_rs_tenant_rate_limited_total counter\n");
        if let Ok(guard) = self.tenant_rate_limited.lock() {
            for ((tenant, kind), count) in guard.iter() {
                let t = escape_prom_label(tenant);
                let k = escape_prom_label(kind);
                out.push_str(&format!(
                    "n8n_rs_tenant_rate_limited_total{{tenant=\"{t}\",kind=\"{k}\"}} {count}\n"
                ));
            }
        }

        out.push_str(
            "# HELP n8n_rs_tenant_quota_remaining Remaining monthly execution quota per tenant.\n",
        );
        out.push_str("# TYPE n8n_rs_tenant_quota_remaining gauge\n");
        if let Ok(guard) = self.tenant_quota_remaining.lock() {
            for (tenant, rem) in guard.iter() {
                let t = escape_prom_label(tenant);
                out.push_str(&format!(
                    "n8n_rs_tenant_quota_remaining{{tenant=\"{t}\"}} {rem}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_canary_requests_total Total canary-split executions by tenant, workflow, track, and status.\n");
        out.push_str("# TYPE n8n_rs_canary_requests_total counter\n");
        if let Ok(guard) = self.canary_requests.lock() {
            for ((tenant, wf_id, track, status), count) in guard.iter() {
                let t = escape_prom_label(tenant);
                let w = escape_prom_label(wf_id);
                let tr = escape_prom_label(track);
                let s = escape_prom_label(status);
                out.push_str(&format!(
                    "n8n_rs_canary_requests_total{{tenant=\"{t}\",workflow_id=\"{w}\",track=\"{tr}\",status=\"{s}\"}} {count}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_canary_rollbacks_total Total canary rollbacks by tenant, workflow, and mode.\n");
        out.push_str("# TYPE n8n_rs_canary_rollbacks_total counter\n");
        if let Ok(guard) = self.canary_rollbacks.lock() {
            for ((tenant, wf_id, mode), count) in guard.iter() {
                let t = escape_prom_label(tenant);
                let w = escape_prom_label(wf_id);
                let m = escape_prom_label(mode);
                out.push_str(&format!(
                    "n8n_rs_canary_rollbacks_total{{tenant=\"{t}\",workflow_id=\"{w}\",mode=\"{m}\"}} {count}\n"
                ));
            }
        }

        out.push_str("# HELP n8n_rs_canary_weight_pct Current canary traffic percentage (0..100) by tenant and workflow.\n");
        out.push_str("# TYPE n8n_rs_canary_weight_pct gauge\n");
        if let Ok(guard) = self.canary_weight_pct.lock() {
            for ((tenant, wf_id), weight) in guard.iter() {
                let t = escape_prom_label(tenant);
                let w = escape_prom_label(wf_id);
                out.push_str(&format!(
                    "n8n_rs_canary_weight_pct{{tenant=\"{t}\",workflow_id=\"{w}\"}} {weight}\n"
                ));
            }
        }

        out
    }
}

/// Normalizes an HTTP path into a low-cardinality, secret-free route class for Prometheus labels.
pub fn normalize_metric_route(path: &str) -> &'static str {
    if path == "/healthz" {
        "/healthz"
    } else if path == "/readyz" {
        "/readyz"
    } else if path == "/metrics" {
        "/metrics"
    } else if path == "/api/v1/workflows" {
        "/api/v1/workflows"
    } else if path.starts_with("/api/v1/workflows/") && path.ends_with("/canary/promote") {
        "/api/v1/workflows/:id/canary/promote"
    } else if path.starts_with("/api/v1/workflows/") && path.ends_with("/canary/rollback") {
        "/api/v1/workflows/:id/canary/rollback"
    } else if path.starts_with("/api/v1/workflows/") && path.ends_with("/canary") {
        "/api/v1/workflows/:id/canary"
    } else if path.starts_with("/api/v1/workflows/") && path.ends_with("/activate") {
        "/api/v1/workflows/:id/activate"
    } else if path.starts_with("/api/v1/workflows/") && path.ends_with("/deactivate") {
        "/api/v1/workflows/:id/deactivate"
    } else if path.starts_with("/api/v1/workflows/") && path.ends_with("/tags") {
        "/api/v1/workflows/:id/tags"
    } else if path.starts_with("/api/v1/workflows/") {
        "/api/v1/workflows/:id"
    } else if path == "/api/v1/executions" {
        "/api/v1/executions"
    } else if path == "/api/v1/executions/search" {
        "/api/v1/executions/search"
    } else if path.starts_with("/api/v1/executions/") && path.ends_with("/stream") {
        "/api/v1/executions/:id/stream"
    } else if path.starts_with("/api/v1/executions/") && path.ends_with("/retry") {
        "/api/v1/executions/:id/retry"
    } else if path.starts_with("/api/v1/executions/") {
        "/api/v1/executions/:id"
    } else if path == "/api/v1/webhooks/captures" {
        "/api/v1/webhooks/captures"
    } else if path.starts_with("/api/v1/webhooks/captures/") && path.ends_with("/replay") {
        "/api/v1/webhooks/captures/:id/replay"
    } else if path.starts_with("/api/v1/webhooks/captures/") {
        "/api/v1/webhooks/captures/:id"
    } else if path == "/api/v1/secrets/rotate" {
        "/api/v1/secrets/rotate"
    } else if path == "/api/v1/schedules/next" {
        "/api/v1/schedules/next"
    } else if path == "/api/v1/credentials" {
        "/api/v1/credentials"
    } else if path.starts_with("/api/v1/credentials/") {
        "/api/v1/credentials/:id"
    } else if path == "/api/v1/tags" {
        "/api/v1/tags"
    } else if path.starts_with("/api/v1/tags/") {
        "/api/v1/tags/:id"
    } else if path == "/api/v1/audit" {
        "/api/v1/audit"
    } else if path == "/api/v1/usage" {
        "/api/v1/usage"
    } else if path == "/api/v1/resilience" {
        "/api/v1/resilience"
    } else if path == "/api/v1/schedules" {
        "/api/v1/schedules"
    } else if path == "/api/v1/dlq" {
        "/api/v1/dlq"
    } else if path.starts_with("/api/v1/dlq/") && path.ends_with("/replay") {
        "/api/v1/dlq/:id/replay"
    } else if path.starts_with("/api/v1/dlq/") {
        "/api/v1/dlq/:id"
    } else if path.starts_with("/webhook-waiting/") {
        "/webhook-waiting/:token"
    } else if path.starts_with("/webhook-test/") {
        "/webhook-test/:path"
    } else if path.starts_with("/webhook/") {
        "/webhook/:path"
    } else {
        "/other"
    }
}

fn sanitize_method(method: &str) -> String {
    match method {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => method.to_string(),
        _ => "OTHER".to_string(),
    }
}

fn escape_prom_label(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}
