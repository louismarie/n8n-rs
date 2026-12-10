use crate::error::EngineError;
use crate::http_client::{execute_http_request_with_policy, HttpRequestSpec, HttpSecurityPolicy};
use crate::postgres_wire::redact_postgres_url;
use crate::secrets::{redact_string_with_list, SecretsManager};
use crate::storage::{redact_credential_secrets, CredentialRecord};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Current W3C Trace Context version emitted by `n8n-rs`.
pub const W3C_TRACEPARENT_VERSION: u8 = 0x00;
/// W3C Trace Context sampled bit flag (`01`).
pub const W3C_TRACE_FLAG_SAMPLED: u8 = 0x01;
/// Hard cap on `tracestate` header length per W3C Trace Context guidelines.
pub const MAX_TRACESTATE_BYTES: usize = 512;
/// Hard cap on recorded spans in a single in-memory `TraceCollector` to prevent unbounded growth.
pub const DEFAULT_MAX_COLLECTED_SPANS: usize = 50_000;

/// Parsed W3C Trace Context (`traceparent` + optional `tracestate`).
///
/// Canonical wire format: `00-<32 lowercase hex>-<16 lowercase hex>-<2 lowercase hex>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceContext {
    pub version: u8,
    pub trace_id: String,
    pub span_id: String,
    pub trace_flags: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracestate: Option<String>,
}

impl TraceContext {
    /// Creates a brand new root W3C Trace Context with cryptographically random non-zero IDs.
    pub fn new_root(sampled: bool) -> Self {
        Self {
            version: W3C_TRACEPARENT_VERSION,
            trace_id: generate_trace_id(),
            span_id: generate_span_id(),
            trace_flags: if sampled { W3C_TRACE_FLAG_SAMPLED } else { 0 },
            tracestate: None,
        }
    }

    /// Creates a deterministic root trace context from validated `trace_id` and `span_id`.
    pub fn from_parts(
        trace_id: &str,
        span_id: &str,
        sampled: bool,
        tracestate: Option<String>,
    ) -> Result<Self, EngineError> {
        let flags = if sampled { "01" } else { "00" };
        let header = format!("00-{trace_id}-{span_id}-{flags}");
        let mut ctx = parse_traceparent(&header)?;
        ctx.tracestate = tracestate.and_then(|s| sanitize_tracestate(&s));
        Ok(ctx)
    }

    /// Derives a child context sharing the same `trace_id`, `trace_flags`, and `tracestate`,
    /// with a freshly generated non-zero `span_id`.
    pub fn new_child(&self) -> Self {
        Self {
            version: W3C_TRACEPARENT_VERSION,
            trace_id: self.trace_id.clone(),
            span_id: generate_span_id(),
            trace_flags: self.trace_flags,
            tracestate: self.tracestate.clone(),
        }
    }

    /// Returns whether the W3C `sampled` flag (bit 0) is set.
    pub fn is_sampled(&self) -> bool {
        (self.trace_flags & W3C_TRACE_FLAG_SAMPLED) != 0
    }

    /// Formats the canonical W3C `traceparent` header string (`00-<32hex>-<16hex>-<2hex>`).
    pub fn to_traceparent(&self) -> String {
        format_traceparent(self)
    }

    /// Extracts a valid W3C `TraceContext` from HTTP headers (case-insensitive lookup).
    /// Returns `None` if `traceparent` is absent or malformed per W3C Trace Context spec.
    pub fn from_headers(headers: &BTreeMap<String, String>) -> Option<Self> {
        let mut tp_val: Option<&str> = None;
        let mut ts_val: Option<&str> = None;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("traceparent") {
                tp_val = Some(v.as_str());
            } else if k.eq_ignore_ascii_case("tracestate") {
                ts_val = Some(v.as_str());
            }
        }
        let raw_tp = tp_val?;
        let mut ctx = parse_traceparent(raw_tp).ok()?;
        ctx.tracestate = ts_val.and_then(sanitize_tracestate);
        Some(ctx)
    }
}

/// Generates a non-zero 16-byte CSPRNG W3C `trace_id` encoded as 32 lowercase hex characters.
pub fn generate_trace_id() -> String {
    let mut bytes = [0u8; 16];
    let mut rng = rand::rngs::OsRng;
    for _ in 0..16 {
        rng.fill_bytes(&mut bytes);
        if bytes.iter().any(|&b| b != 0) {
            return hex::encode(bytes);
        }
    }
    // Deterministic non-zero fallback in the vanishingly unlikely case RNG returned 16x all-zero
    bytes[15] = 1;
    hex::encode(bytes)
}

/// Generates a non-zero 8-byte CSPRNG W3C `span_id` encoded as 16 lowercase hex characters.
pub fn generate_span_id() -> String {
    let mut bytes = [0u8; 8];
    let mut rng = rand::rngs::OsRng;
    for _ in 0..16 {
        rng.fill_bytes(&mut bytes);
        if bytes.iter().any(|&b| b != 0) {
            return hex::encode(bytes);
        }
    }
    bytes[7] = 1;
    hex::encode(bytes)
}

fn is_lowercase_hex_str(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_all_zero_hex(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

/// Sanitizes an optional W3C `tracestate` header value, removing CRLF and capping length.
pub fn sanitize_tracestate(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
        .take(MAX_TRACESTATE_BYTES)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Parses and strictly validates a W3C Trace Context `traceparent` header.
///
/// Enforces W3C Trace Context Level 1 rules:
/// - `version`: 2 lowercase hex digits, MUST NOT be `ff`
/// - version `00` MUST have exactly 4 `-`-separated fields (length 55); future versions `01`..`fe`
///   allow extra trailing fields after the 4th field
/// - `trace-id`: 32 lowercase hex digits, MUST NOT be all zeros
/// - `parent-id`: 16 lowercase hex digits, MUST NOT be all zeros
/// - `trace-flags`: 2 lowercase hex digits
pub fn parse_traceparent(raw: &str) -> Result<TraceContext, EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: empty or exceeds maximum length".into(),
        ));
    }
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() < 4 {
        return Err(EngineError::InvalidInput(format!(
            "invalid traceparent: expected at least 4 hyphen-separated fields, got {}",
            parts.len()
        )));
    }
    let ver_str = parts.first().copied().unwrap_or("");
    let trace_id = parts.get(1).copied().unwrap_or("");
    let span_id = parts.get(2).copied().unwrap_or("");
    let flags_str = parts.get(3).copied().unwrap_or("");

    if ver_str.len() != 2 || !is_lowercase_hex_str(ver_str) {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: version must be 2 lowercase hex characters".into(),
        ));
    }
    let version = u8::from_str_radix(ver_str, 16).map_err(|_| {
        EngineError::InvalidInput("invalid traceparent: unparseable version".into())
    })?;
    if version == 0xff {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: version 'ff' is forbidden by W3C Trace Context".into(),
        ));
    }
    if version == 0x00 && parts.len() != 4 {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: version '00' must have exactly 4 fields".into(),
        ));
    }
    if trace_id.len() != 32 || !is_lowercase_hex_str(trace_id) {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: trace-id must be 32 lowercase hex characters".into(),
        ));
    }
    if is_all_zero_hex(trace_id) {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: trace-id must not be all zeros".into(),
        ));
    }
    if span_id.len() != 16 || !is_lowercase_hex_str(span_id) {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: parent-id must be 16 lowercase hex characters".into(),
        ));
    }
    if is_all_zero_hex(span_id) {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: parent-id must not be all zeros".into(),
        ));
    }
    if flags_str.len() != 2 || !is_lowercase_hex_str(flags_str) {
        return Err(EngineError::InvalidInput(
            "invalid traceparent: trace-flags must be 2 lowercase hex characters".into(),
        ));
    }
    let trace_flags = u8::from_str_radix(flags_str, 16).map_err(|_| {
        EngineError::InvalidInput("invalid traceparent: unparseable trace-flags".into())
    })?;

    Ok(TraceContext {
        version,
        trace_id: trace_id.to_string(),
        span_id: span_id.to_string(),
        trace_flags,
        tracestate: None,
    })
}

/// Formats a [`TraceContext`] as a canonical W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
pub fn format_traceparent(ctx: &TraceContext) -> String {
    format!(
        "{:02x}-{}-{}-{:02x}",
        W3C_TRACEPARENT_VERSION, ctx.trace_id, ctx.span_id, ctx.trace_flags
    )
}

/// OpenTelemetry OTLP `SpanKind` numeric values per `opentelemetry.proto.trace.v1.Span.SpanKind`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum OtlpSpanKind {
    Internal = 1,
    Server = 2,
    Client = 3,
    Producer = 4,
    Consumer = 5,
}

impl OtlpSpanKind {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// OpenTelemetry OTLP `Status.StatusCode` numeric values per `opentelemetry.proto.trace.v1.Status`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum OtlpStatusCode {
    Unset = 0,
    Ok = 1,
    Error = 2,
}

impl OtlpStatusCode {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Strongly typed OTLP attribute value mapped to OTLP/JSON `AnyValue`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum OtlpAnyValue {
    String(String),
    Int(i64),
    Bool(bool),
    Double(f64),
}

impl OtlpAnyValue {
    pub fn to_otlp_json(&self) -> Value {
        match self {
            Self::String(s) => json!({ "stringValue": s }),
            Self::Int(i) => json!({ "intValue": i.to_string() }),
            Self::Bool(b) => json!({ "boolValue": b }),
            Self::Double(d) => json!({ "doubleValue": d }),
        }
    }
}

/// Single OTLP span event (e.g., exception or retry marker).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OtlpSpanEvent {
    pub time_unix_nano: u64,
    pub name: String,
    pub attributes: BTreeMap<String, OtlpAnyValue>,
}

/// Recorded span inside [`TraceCollector`], serializable directly into OTLP/JSON `resourceSpans`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OtlpSpan {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    pub name: String,
    pub kind: OtlpSpanKind,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub attributes: BTreeMap<String, OtlpAnyValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<OtlpSpanEvent>,
    pub status_code: OtlpStatusCode,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status_message: String,
}

impl OtlpSpan {
    /// Serializes this span to strict OTLP/JSON (`opentelemetry.proto.trace.v1.Span`).
    pub fn to_otlp_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("traceId".to_string(), Value::String(self.trace_id.clone()));
        obj.insert("spanId".to_string(), Value::String(self.span_id.clone()));
        if let Some(ref pid) = self.parent_span_id {
            if !pid.is_empty() {
                obj.insert("parentSpanId".to_string(), Value::String(pid.clone()));
            }
        }
        obj.insert("name".to_string(), Value::String(self.name.clone()));
        obj.insert("kind".to_string(), Value::from(self.kind.as_u8()));
        obj.insert(
            "startTimeUnixNano".to_string(),
            Value::String(self.start_time_unix_nano.to_string()),
        );
        obj.insert(
            "endTimeUnixNano".to_string(),
            Value::String(
                self.end_time_unix_nano
                    .max(self.start_time_unix_nano)
                    .to_string(),
            ),
        );

        let attrs: Vec<Value> = self
            .attributes
            .iter()
            .map(|(k, v)| {
                json!({
                    "key": k,
                    "value": v.to_otlp_json()
                })
            })
            .collect();
        obj.insert("attributes".to_string(), Value::Array(attrs));

        if !self.events.is_empty() {
            let evs: Vec<Value> = self
                .events
                .iter()
                .map(|ev| {
                    let ev_attrs: Vec<Value> = ev
                        .attributes
                        .iter()
                        .map(|(k, v)| {
                            json!({
                                "key": k,
                                "value": v.to_otlp_json()
                            })
                        })
                        .collect();
                    json!({
                        "timeUnixNano": ev.time_unix_nano.to_string(),
                        "name": ev.name,
                        "attributes": ev_attrs,
                    })
                })
                .collect();
            obj.insert("events".to_string(), Value::Array(evs));
        }

        let mut status = Map::new();
        status.insert("code".to_string(), Value::from(self.status_code.as_u8()));
        if !self.status_message.is_empty() {
            status.insert(
                "message".to_string(),
                Value::String(self.status_message.clone()),
            );
        }
        obj.insert("status".to_string(), Value::Object(status));
        Value::Object(obj)
    }
}

/// Checks whether a telemetry attribute or header key represents sensitive secret material.
pub fn is_sensitive_telemetry_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("x-api-key")
        || lower.contains("x-n8n-api-key")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("cookie")
        || lower.contains("credential")
        || lower.contains("private_key")
        || lower.contains("privatekey")
        || lower.contains("signature")
        || lower.contains("bearer")
        || lower == "key"
}

/// Strictly scrubs sensitive URL userinfo (`user:pass@host`) and sensitive query parameter values
/// (e.g. `?api_key=...&token=...`) before emitting a URL into OTLP span attributes.
pub fn redact_url_for_telemetry(
    url: &str,
    credentials: &BTreeMap<String, CredentialRecord>,
    secrets: Option<&SecretsManager>,
) -> String {
    let mut cleaned = redact_postgres_url(url);

    // Strip http/https embedded userinfo (`scheme://user:pass@host`)
    for scheme in ["http://", "https://"] {
        if let Some(rest) = cleaned.strip_prefix(scheme) {
            let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let authority = rest.get(..auth_end).unwrap_or("");
            if let Some(at_pos) = authority.rfind('@') {
                let host_part = authority.get(at_pos + 1..).unwrap_or("");
                let suffix = rest.get(auth_end..).unwrap_or("");
                cleaned = format!("{scheme}[REDACTED]@{host_part}{suffix}");
            }
            break;
        }
    }

    // Redact sensitive query parameter values
    if let Some(q_pos) = cleaned.find('?') {
        let base = cleaned.get(..q_pos).unwrap_or("").to_string();
        let after_q = cleaned.get(q_pos + 1..).unwrap_or("");
        let (query_part, frag_part) = match after_q.find('#') {
            Some(f_pos) => (
                after_q.get(..f_pos).unwrap_or(""),
                after_q.get(f_pos..).unwrap_or(""),
            ),
            None => (after_q, ""),
        };
        let mut rebuilt = Vec::new();
        for pair in query_part.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if is_sensitive_telemetry_key(k) {
                    rebuilt.push(format!("{k}=[REDACTED]"));
                } else {
                    rebuilt.push(format!("{k}={v}"));
                }
            } else {
                rebuilt.push(pair.to_string());
            }
        }
        cleaned = format!("{base}?{}{frag_part}", rebuilt.join("&"));
    }

    redact_telemetry_string(&cleaned, credentials, secrets)
}

/// Strictly redacts credentials, external secrets, Bearer/Basic tokens, and Postgres passwords
/// from any string destined for OTLP span names, attributes, events, or status messages.
pub fn redact_telemetry_string(
    input: &str,
    credentials: &BTreeMap<String, CredentialRecord>,
    secrets: Option<&SecretsManager>,
) -> String {
    let mut out = redact_postgres_url(input);
    out = redact_credential_secrets(&out, credentials);
    if let Some(mgr) = secrets {
        let list = mgr.collect_redaction_values();
        if !list.is_empty() {
            out = redact_string_with_list(&out, &list);
        }
    }
    // Scrub inline `Bearer <token>` / `Basic <token>` patterns
    out = scrub_auth_scheme_tokens(&out);
    out
}

fn scrub_auth_scheme_tokens(input: &str) -> String {
    let mut out = input.to_string();
    for scheme in ["Bearer ", "bearer ", "Basic ", "basic "] {
        let mut search_from = 0usize;
        while let Some(rel) = out.get(search_from..).and_then(|s| s.find(scheme)) {
            let tok_start = search_from + rel + scheme.len();
            let rest = out.get(tok_start..).unwrap_or("");
            if rest.starts_with("[REDACTED]") {
                search_from = tok_start + "[REDACTED]".len();
                continue;
            }
            let tok_len = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}')
                })
                .unwrap_or(rest.len());
            if tok_len > 0 {
                let tok_end = tok_start + tok_len;
                out.replace_range(tok_start..tok_end, "[REDACTED]");
                search_from = tok_start + "[REDACTED]".len();
            } else {
                search_from = tok_start;
            }
        }
    }
    out
}

/// Returns current wall-clock Unix nanoseconds (always non-zero).
pub fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(1_700_000_000_000_000_000)
}

/// Outcome of exporting an OTLP/JSON payload to an HTTP OTLP collector endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OtlpExportOutcome {
    pub endpoint: String,
    pub status: u16,
    pub spans_exported: usize,
    pub payload_bytes: usize,
}

/// Result of structurally validating an OTLP/JSON `resourceSpans` trace payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceTreeValidation {
    pub valid: bool,
    pub resource_span_count: usize,
    pub total_spans: usize,
    pub distinct_trace_ids: Vec<String>,
    pub root_span_ids: Vec<String>,
    pub external_parent_ids: Vec<String>,
    pub child_links_verified: usize,
    pub errors: Vec<String>,
}

/// Thread-safe OpenTelemetry OTLP/JSON span collector attached to [`crate::ExecutionOptions`]
/// and [`crate::ServerConfig`].
#[derive(Debug)]
pub struct TraceCollector {
    service_name: String,
    service_version: String,
    resource_attributes: BTreeMap<String, OtlpAnyValue>,
    max_spans: usize,
    spans: Mutex<Vec<OtlpSpan>>,
}

impl Default for TraceCollector {
    fn default() -> Self {
        Self::new("n8n-rs")
    }
}

impl TraceCollector {
    /// Creates a new OTLP trace collector for `service_name`.
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            resource_attributes: BTreeMap::new(),
            max_spans: DEFAULT_MAX_COLLECTED_SPANS,
            spans: Mutex::new(Vec::new()),
        }
    }

    /// Creates a new OTLP trace collector with custom resource attributes and span capacity cap.
    pub fn with_resource_attributes(
        service_name: impl Into<String>,
        resource_attributes: BTreeMap<String, OtlpAnyValue>,
        max_spans: usize,
    ) -> Self {
        Self {
            service_name: service_name.into(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            resource_attributes,
            max_spans: max_spans.max(1),
            spans: Mutex::new(Vec::new()),
        }
    }

    /// Records a span after applying strict secret redaction across span name, attributes,
    /// events, and status message.
    pub fn record_span(
        &self,
        mut span: OtlpSpan,
        credentials: &BTreeMap<String, CredentialRecord>,
        secrets: Option<&SecretsManager>,
    ) {
        if span.end_time_unix_nano < span.start_time_unix_nano {
            span.end_time_unix_nano = span.start_time_unix_nano;
        }
        span.name = redact_telemetry_string(&span.name, credentials, secrets);
        span.status_message = redact_telemetry_string(&span.status_message, credentials, secrets);

        let mut clean_attrs = BTreeMap::new();
        for (k, v) in span.attributes {
            let clean_val = if is_sensitive_telemetry_key(&k) {
                OtlpAnyValue::String("[REDACTED]".to_string())
            } else {
                match v {
                    OtlpAnyValue::String(s) => {
                        if k == "url.full" || k == "http.url" {
                            OtlpAnyValue::String(redact_url_for_telemetry(&s, credentials, secrets))
                        } else {
                            OtlpAnyValue::String(redact_telemetry_string(&s, credentials, secrets))
                        }
                    }
                    other => other,
                }
            };
            clean_attrs.insert(k, clean_val);
        }
        span.attributes = clean_attrs;

        for ev in &mut span.events {
            ev.name = redact_telemetry_string(&ev.name, credentials, secrets);
            let mut clean_ev_attrs = BTreeMap::new();
            for (k, v) in std::mem::take(&mut ev.attributes) {
                let cv = if is_sensitive_telemetry_key(&k) {
                    OtlpAnyValue::String("[REDACTED]".to_string())
                } else {
                    match v {
                        OtlpAnyValue::String(s) => {
                            OtlpAnyValue::String(redact_telemetry_string(&s, credentials, secrets))
                        }
                        other => other,
                    }
                };
                clean_ev_attrs.insert(k, cv);
            }
            ev.attributes = clean_ev_attrs;
        }

        if let Ok(mut guard) = self.spans.lock() {
            if guard.len() >= self.max_spans {
                let overflow = guard.len() + 1 - self.max_spans;
                guard.drain(0..overflow);
            }
            guard.push(span);
        }
    }

    /// Returns a cloned snapshot of all collected spans.
    pub fn all_spans(&self) -> Vec<OtlpSpan> {
        self.spans.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns all spans belonging to a specific W3C `trace_id`.
    pub fn spans_for_trace(&self, trace_id: &str) -> Vec<OtlpSpan> {
        self.spans
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|s| s.trace_id == trace_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns the number of currently stored spans.
    pub fn span_count(&self) -> usize {
        self.spans.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Clears all buffered spans.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.spans.lock() {
            guard.clear();
        }
    }

    /// Builds a deterministic OTLP/JSON (`opentelemetry.proto.trace.v1.TracesData`) payload
    /// containing all collected spans.
    pub fn export_otlp_json(&self) -> Value {
        let spans = self.all_spans();
        self.build_otlp_payload(&spans)
    }

    /// Builds a deterministic OTLP/JSON `resourceSpans` payload filtered to a single `trace_id`.
    pub fn export_otlp_for_trace(&self, trace_id: &str) -> Value {
        let spans = self.spans_for_trace(trace_id);
        self.build_otlp_payload(&spans)
    }

    fn build_otlp_payload(&self, spans: &[OtlpSpan]) -> Value {
        let mut res_attrs = BTreeMap::new();
        res_attrs.insert(
            "service.name".to_string(),
            OtlpAnyValue::String(self.service_name.clone()),
        );
        res_attrs.insert(
            "service.version".to_string(),
            OtlpAnyValue::String(self.service_version.clone()),
        );
        for (k, v) in &self.resource_attributes {
            if !is_sensitive_telemetry_key(k) {
                res_attrs.insert(k.clone(), v.clone());
            }
        }
        let resource_attr_json: Vec<Value> = res_attrs
            .iter()
            .map(|(k, v)| {
                json!({
                    "key": k,
                    "value": v.to_otlp_json()
                })
            })
            .collect();

        let span_values: Vec<Value> = spans.iter().map(OtlpSpan::to_otlp_json).collect();

        json!({
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": resource_attr_json
                    },
                    "scopeSpans": [
                        {
                            "scope": {
                                "name": "n8n-rs.engine",
                                "version": self.service_version
                            },
                            "spans": span_values
                        }
                    ]
                }
            ]
        })
    }

    /// Flushes the OTLP/JSON `resourceSpans` payload to an HTTP OTLP collector endpoint
    /// (e.g. `http://127.0.0.1:4318/v1/traces`) using the SSRF-guarded HTTP client.
    pub fn flush_to_otlp_endpoint(
        &self,
        endpoint_url: &str,
        extra_headers: &BTreeMap<String, String>,
        security_policy: &HttpSecurityPolicy,
    ) -> Result<OtlpExportOutcome, EngineError> {
        let spans = self.all_spans();
        let payload = self.build_otlp_payload(&spans);
        let body_str = serde_json::to_string(&payload)?;
        let payload_bytes = body_str.len();

        let mut headers = extra_headers.clone();
        if !headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            headers.insert("Content-Type".to_string(), "application/json".to_string());
        }

        let spec = HttpRequestSpec {
            method: "POST".to_string(),
            url: endpoint_url.to_string(),
            headers,
            query: BTreeMap::new(),
            body: Some(body_str),
            body_json: Some(payload),
            timeout_ms: 10_000,
        };
        let resp = execute_http_request_with_policy(&spec, security_policy)?;
        if resp.status >= 400 {
            return Err(EngineError::Http(format!(
                "OTLP/JSON export to '{}' failed with HTTP {}",
                redact_url_for_telemetry(endpoint_url, &BTreeMap::new(), None),
                resp.status
            )));
        }
        Ok(OtlpExportOutcome {
            endpoint: redact_url_for_telemetry(endpoint_url, &BTreeMap::new(), None),
            status: resp.status,
            spans_exported: spans.len(),
            payload_bytes,
        })
    }
}

/// Validates an OTLP/JSON `resourceSpans` document for structural compliance, valid W3C IDs,
/// monotonic timestamps, acyclic parent-child links, and optional external parent expectation.
pub fn validate_otlp_span_tree(
    otlp_json: &Value,
    expected_external_parent_id: Option<&str>,
) -> TraceTreeValidation {
    let mut errors = Vec::new();
    let mut distinct_trace_ids = BTreeSet::new();
    let mut span_by_id: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    let mut total_spans = 0usize;

    let Some(res_spans) = otlp_json.get("resourceSpans").and_then(Value::as_array) else {
        return TraceTreeValidation {
            valid: false,
            resource_span_count: 0,
            total_spans: 0,
            distinct_trace_ids: Vec::new(),
            root_span_ids: Vec::new(),
            external_parent_ids: Vec::new(),
            child_links_verified: 0,
            errors: vec!["missing top-level 'resourceSpans' array".into()],
        };
    };

    for (ri, rs) in res_spans.iter().enumerate() {
        let Some(scope_spans) = rs.get("scopeSpans").and_then(Value::as_array) else {
            errors.push(format!("resourceSpans[{ri}] missing 'scopeSpans' array"));
            continue;
        };
        for (si, ss) in scope_spans.iter().enumerate() {
            let Some(spans) = ss.get("spans").and_then(Value::as_array) else {
                errors.push(format!(
                    "resourceSpans[{ri}].scopeSpans[{si}] missing 'spans' array"
                ));
                continue;
            };
            for (idx, sp) in spans.iter().enumerate() {
                total_spans += 1;
                let tid = sp.get("traceId").and_then(Value::as_str).unwrap_or("");
                let sid = sp.get("spanId").and_then(Value::as_str).unwrap_or("");
                let pid = sp
                    .get("parentSpanId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(String::from);

                if tid.len() != 32 || !is_lowercase_hex_str(tid) || is_all_zero_hex(tid) {
                    errors.push(format!("span[{idx}] invalid traceId '{tid}'"));
                } else {
                    distinct_trace_ids.insert(tid.to_string());
                }
                if sid.len() != 16 || !is_lowercase_hex_str(sid) || is_all_zero_hex(sid) {
                    errors.push(format!("span[{idx}] invalid spanId '{sid}'"));
                }
                if let Some(ref p) = pid {
                    if p.len() != 16 || !is_lowercase_hex_str(p) || is_all_zero_hex(p) {
                        errors.push(format!("span[{idx}] invalid parentSpanId '{p}'"));
                    }
                    if p == sid {
                        errors.push(format!("span[{idx}] self-referential parentSpanId '{p}'"));
                    }
                }
                let start_ns = sp
                    .get("startTimeUnixNano")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<u64>().ok());
                let end_ns = sp
                    .get("endTimeUnixNano")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<u64>().ok());
                match (start_ns, end_ns) {
                    (Some(s), Some(e)) if e < s => {
                        errors.push(format!(
                            "span[{idx}] non-monotonic timestamps: start={s} > end={e}"
                        ));
                    }
                    (None, _) | (_, None) => {
                        errors.push(format!(
                            "span[{idx}] missing or non-numeric startTimeUnixNano/endTimeUnixNano"
                        ));
                    }
                    _ => {}
                }
                let status_code = sp
                    .get("status")
                    .and_then(|st| st.get("code"))
                    .and_then(Value::as_u64);
                if !matches!(status_code, Some(0..=2)) {
                    errors.push(format!("span[{idx}] invalid OTLP status.code"));
                }
                if span_by_id
                    .insert(sid.to_string(), (tid.to_string(), pid))
                    .is_some()
                {
                    errors.push(format!("duplicate spanId '{sid}'"));
                }
            }
        }
    }

    let mut root_span_ids = BTreeSet::new();
    let mut external_parent_ids = BTreeSet::new();
    let mut child_links_verified = 0usize;

    for (sid, (tid, pid_opt)) in &span_by_id {
        match pid_opt {
            None => {
                root_span_ids.insert(sid.clone());
            }
            Some(pid) => {
                if let Some((parent_tid, _)) = span_by_id.get(pid) {
                    if parent_tid != tid {
                        errors.push(format!(
                            "span '{sid}' traceId '{tid}' differs from parent '{pid}' traceId '{parent_tid}'"
                        ));
                    } else {
                        child_links_verified += 1;
                    }
                    // Cycle check
                    let mut seen = BTreeSet::new();
                    seen.insert(sid.as_str());
                    let mut cur = pid.as_str();
                    while let Some((_, next_p)) = span_by_id.get(cur) {
                        if !seen.insert(cur) {
                            errors.push(format!("parent-child cycle detected involving '{sid}'"));
                            break;
                        }
                        if let Some(ref np) = next_p {
                            cur = np.as_str();
                        } else {
                            break;
                        }
                    }
                } else {
                    external_parent_ids.insert(pid.clone());
                    if let Some(exp_ext) = expected_external_parent_id {
                        if pid != exp_ext {
                            errors.push(format!(
                                "span '{sid}' references unknown external parent '{pid}' (expected '{exp_ext}')"
                            ));
                        }
                    }
                }
            }
        }
    }

    TraceTreeValidation {
        valid: errors.is_empty(),
        resource_span_count: res_spans.len(),
        total_spans,
        distinct_trace_ids: distinct_trace_ids.into_iter().collect(),
        root_span_ids: root_span_ids.into_iter().collect(),
        external_parent_ids: external_parent_ids.into_iter().collect(),
        child_links_verified,
        errors,
    }
}
