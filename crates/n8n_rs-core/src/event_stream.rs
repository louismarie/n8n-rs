use crate::secrets::{redact_string_with_list, redact_value_with_list, SecretsManager};
use crate::storage::{redact_dlq_payload, redact_dlq_string, CredentialRecord, ExecutionLogRecord};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Maximum number of recent execution streams retained in the live in-memory SSE bus.
const MAX_RETAINED_STREAMS: usize = 512;
/// Maximum number of events retained per execution stream in memory.
const MAX_EVENTS_PER_STREAM: usize = 10_000;

/// Real-time execution lifecycle event emitted over `GET /api/v1/executions/{id}/stream`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionStreamEvent {
    /// Monotonically increasing per-execution sequence ID (used for SSE `id:` and `Last-Event-ID`).
    pub seq: u64,
    /// Event type: `execution.started`, `node.started`, `node.finished`, `execution.finished`, or `execution.error`.
    pub event_type: String,
    pub execution_id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub tenant_id: String,
    pub timestamp: String,
    /// Strictly secret-redacted JSON payload for this event.
    pub data: Value,
}

impl ExecutionStreamEvent {
    /// Returns `true` if this event terminates the execution stream.
    pub fn is_terminal(&self) -> bool {
        self.event_type == "execution.finished" || self.event_type == "execution.error"
    }
}

/// Parsed SSE frame representation for deterministic testing and inspection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParsedSseFrame {
    pub id: Option<u64>,
    pub event: Option<String>,
    pub data_raw: String,
    pub data_json: Option<Value>,
}

/// Formats a single [`ExecutionStreamEvent`] into a standard `text/event-stream` SSE frame.
pub fn format_sse_frame(ev: &ExecutionStreamEvent) -> String {
    let payload = json!({
        "executionId": ev.execution_id,
        "workflowId": ev.workflow_id,
        "workflowName": ev.workflow_name,
        "timestamp": ev.timestamp,
        "event": ev.event_type,
        "data": ev.data,
    });
    let data_str = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let safe_event = ev.event_type.replace(['\r', '\n'], "");
    format!(
        "id: {}\nevent: {}\ndata: {}\n\n",
        ev.seq, safe_event, data_str
    )
}

/// Parses a raw `text/event-stream` response body into ordered [`ParsedSseFrame`] entries.
pub fn parse_sse_frames(body: &str) -> Vec<ParsedSseFrame> {
    let mut frames = Vec::new();
    let normalized = body.replace("\r\n", "\n");
    for block in normalized.split("\n\n") {
        let trimmed = block.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut id: Option<u64> = None;
        let mut event: Option<String> = None;
        let mut data_lines: Vec<&str> = Vec::new();
        for line in block.lines() {
            if line.starts_with(':') || line.trim().is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("id:") {
                id = rest.trim().parse::<u64>().ok();
            } else if let Some(rest) = line.strip_prefix("event:") {
                event = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        if id.is_some() || event.is_some() || !data_lines.is_empty() {
            let data_raw = data_lines.join("\n");
            let data_json = serde_json::from_str::<Value>(&data_raw).ok();
            frames.push(ParsedSseFrame {
                id,
                event,
                data_raw,
                data_json,
            });
        }
    }
    frames
}

/// Strictly redacts credentials, resolved external secrets, Bearer/Basic tokens, API keys,
/// and Postgres URL passwords from an [`ExecutionStreamEvent`].
pub fn redact_stream_event(
    mut ev: ExecutionStreamEvent,
    credentials: &BTreeMap<String, CredentialRecord>,
    secrets: Option<&SecretsManager>,
) -> ExecutionStreamEvent {
    let ext_list: Vec<String> = secrets
        .map(SecretsManager::collect_redaction_values)
        .unwrap_or_default();

    ev.workflow_name = redact_dlq_string(&ev.workflow_name, credentials);
    if !ext_list.is_empty() {
        ev.workflow_name = redact_string_with_list(&ev.workflow_name, &ext_list);
    }

    let mut clean_data = redact_dlq_payload(&ev.data, credentials);
    if !ext_list.is_empty() {
        clean_data = redact_value_with_list(&clean_data, &ext_list);
    }
    ev.data = clean_data;
    ev
}

#[derive(Debug)]
struct StreamBuffer {
    tenant_id: String,
    next_seq: u64,
    completed: bool,
    events: Vec<ExecutionStreamEvent>,
}

#[derive(Debug, Default)]
struct BusState {
    streams: BTreeMap<String, StreamBuffer>,
    insertion_order: VecDeque<String>,
}

/// Thread-safe, bounded live execution event bus supporting real-time SSE subscribers
/// and `Last-Event-ID` resume without leaking secrets.
#[derive(Debug, Default)]
pub struct ExecutionEventBus {
    inner: Mutex<BusState>,
    notify: Condvar,
}

impl ExecutionEventBus {
    /// Creates an empty [`ExecutionEventBus`].
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(BusState::default()),
            notify: Condvar::new(),
        }
    }

    /// Publishes an event into the execution's stream (assigning its monotonic `seq`),
    /// strictly redacting all credentials and resolved external secrets prior to storage/broadcast.
    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &self,
        tenant_id: &str,
        execution_id: &str,
        workflow_id: &str,
        workflow_name: &str,
        event_type: &str,
        data: Value,
        credentials: &BTreeMap<String, CredentialRecord>,
        secrets: Option<&SecretsManager>,
    ) -> ExecutionStreamEvent {
        let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let raw = ExecutionStreamEvent {
            seq: 0,
            event_type: event_type.to_string(),
            execution_id: execution_id.to_string(),
            workflow_id: workflow_id.to_string(),
            workflow_name: workflow_name.to_string(),
            tenant_id: tenant_id.to_string(),
            timestamp: ts,
            data,
        };
        let mut safe = redact_stream_event(raw, credentials, secrets);

        if let Ok(mut guard) = self.inner.lock() {
            if !guard.streams.contains_key(execution_id) {
                while guard.insertion_order.len() >= MAX_RETAINED_STREAMS {
                    if let Some(oldest) = guard.insertion_order.pop_front() {
                        guard.streams.remove(&oldest);
                    } else {
                        break;
                    }
                }
                guard.insertion_order.push_back(execution_id.to_string());
                guard.streams.insert(
                    execution_id.to_string(),
                    StreamBuffer {
                        tenant_id: tenant_id.to_string(),
                        next_seq: 1,
                        completed: false,
                        events: Vec::new(),
                    },
                );
            }
            if let Some(buf) = guard.streams.get_mut(execution_id) {
                safe.seq = buf.next_seq;
                buf.next_seq = buf.next_seq.saturating_add(1);
                if safe.is_terminal() {
                    buf.completed = true;
                }
                if buf.events.len() < MAX_EVENTS_PER_STREAM {
                    buf.events.push(safe.clone());
                }
            }
        }
        self.notify.notify_all();
        safe
    }

    /// Re-keys an execution stream (e.g., when a pre-allocated ID is reconciled with a persisted ID)
    /// or checks whether an execution exists for `tenant_id`.
    pub fn snapshot_events(
        &self,
        tenant_id: &str,
        execution_id: &str,
        after_seq: u64,
    ) -> Option<(Vec<ExecutionStreamEvent>, bool)> {
        let guard = self.inner.lock().ok()?;
        let buf = guard.streams.get(execution_id)?;
        if buf.tenant_id != tenant_id {
            return None;
        }
        let filtered = buf
            .events
            .iter()
            .filter(|ev| ev.seq > after_seq)
            .cloned()
            .collect();
        Some((filtered, buf.completed))
    }

    /// Waits up to `timeout` for at least one event with `seq > after_seq` or stream completion.
    pub fn wait_for_events(
        &self,
        tenant_id: &str,
        execution_id: &str,
        after_seq: u64,
        timeout: Duration,
    ) -> Option<(Vec<ExecutionStreamEvent>, bool)> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.inner.lock().ok()?;
        loop {
            let buf = guard.streams.get(execution_id)?;
            if buf.tenant_id != tenant_id {
                return None;
            }
            let events: Vec<ExecutionStreamEvent> = buf
                .events
                .iter()
                .filter(|ev| ev.seq > after_seq)
                .cloned()
                .collect();
            if !events.is_empty() || buf.completed {
                return Some((events, buf.completed));
            }
            let now = Instant::now();
            if now >= deadline {
                return Some((Vec::new(), false));
            }
            let remaining = deadline.saturating_duration_since(now);
            let wait_res = self.notify.wait_timeout(guard, remaining).ok()?;
            guard = wait_res.0;
        }
    }

    /// Returns `true` if the bus currently tracks `execution_id` for `tenant_id`.
    pub fn has_stream(&self, tenant_id: &str, execution_id: &str) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|g| {
                g.streams
                    .get(execution_id)
                    .map(|b| b.tenant_id == tenant_id)
            })
            .unwrap_or(false)
    }
}

/// Deterministically synthesizes a complete, strictly redacted SSE event sequence from a persisted
/// [`ExecutionLogRecord`] so historical executions can always be streamed and resumed via `Last-Event-ID`.
pub fn synthesize_events_from_execution(
    rec: &ExecutionLogRecord,
    tenant_id: &str,
) -> Vec<ExecutionStreamEvent> {
    let empty_creds = BTreeMap::new();
    let mut events = Vec::new();
    let mut seq = 1u64;

    events.push(redact_stream_event(
        ExecutionStreamEvent {
            seq,
            event_type: "execution.started".to_string(),
            execution_id: rec.id.clone(),
            workflow_id: rec.workflow_id.clone(),
            workflow_name: rec.workflow_name.clone(),
            tenant_id: tenant_id.to_string(),
            timestamp: rec.started_at.clone(),
            data: json!({
                "triggerType": rec.trigger_type,
                "status": "running",
            }),
        },
        &empty_creds,
        None,
    ));
    seq += 1;

    if let Some(trace_arr) = rec.trace.as_array() {
        for entry in trace_arr {
            let node_name = entry
                .get("node_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let node_type = entry.get("node_type").and_then(Value::as_str).unwrap_or("");
            let run_index = entry.get("run_index").and_then(Value::as_u64).unwrap_or(0);
            let input_count = entry
                .get("input_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let duration_us = entry
                .get("duration_us")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let output_counts = entry
                .get("output_counts")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let node_err = entry.get("error").cloned().unwrap_or(Value::Null);

            events.push(redact_stream_event(
                ExecutionStreamEvent {
                    seq,
                    event_type: "node.started".to_string(),
                    execution_id: rec.id.clone(),
                    workflow_id: rec.workflow_id.clone(),
                    workflow_name: rec.workflow_name.clone(),
                    tenant_id: tenant_id.to_string(),
                    timestamp: rec.started_at.clone(),
                    data: json!({
                        "nodeName": node_name,
                        "nodeType": node_type,
                        "runIndex": run_index,
                        "inputCount": input_count,
                    }),
                },
                &empty_creds,
                None,
            ));
            seq += 1;

            events.push(redact_stream_event(
                ExecutionStreamEvent {
                    seq,
                    event_type: "node.finished".to_string(),
                    execution_id: rec.id.clone(),
                    workflow_id: rec.workflow_id.clone(),
                    workflow_name: rec.workflow_name.clone(),
                    tenant_id: tenant_id.to_string(),
                    timestamp: rec.finished_at.clone(),
                    data: json!({
                        "nodeName": node_name,
                        "nodeType": node_type,
                        "runIndex": run_index,
                        "durationUs": duration_us,
                        "outputCounts": output_counts,
                        "error": node_err,
                    }),
                },
                &empty_creds,
                None,
            ));
            seq += 1;
        }
    }

    let is_err = rec.status == "error";
    events.push(redact_stream_event(
        ExecutionStreamEvent {
            seq,
            event_type: if is_err {
                "execution.error".to_string()
            } else {
                "execution.finished".to_string()
            },
            execution_id: rec.id.clone(),
            workflow_id: rec.workflow_id.clone(),
            workflow_name: rec.workflow_name.clone(),
            tenant_id: tenant_id.to_string(),
            timestamp: rec.finished_at.clone(),
            data: json!({
                "status": rec.status,
                "durationUs": rec.duration_us,
                "failedNode": rec.failed_node,
                "errorMessage": rec.error_message,
            }),
        },
        &empty_creds,
        None,
    ));

    events
}
