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
