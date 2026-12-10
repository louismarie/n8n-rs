use crate::ed25519_pure::{
    decode_crypto_bytes, ed25519_generate_keypair, ed25519_public_key, ed25519_sign, ed25519_verify,
};
use crate::error::EngineError;
use crate::expr::{
    evaluate_value, get_dot_path, value_to_f64, value_to_string, ExprContext, ExprRuntimeMeta,
};
use crate::nodes::NodeExecOutcome;
use crate::nodes_pass8::{
    aes_256_gcm_decrypt, aes_256_gcm_encrypt, derive_aes256_key, pbkdf2_hmac_sha256,
    pbkdf2_hmac_sha512,
};
use crate::workflow::WorkflowNode;
use base64::Engine as _;
use chrono::{
    DateTime, Datelike, Duration, FixedOffset, Months, NaiveDate, NaiveDateTime, TimeZone,
    Timelike, Utc, Weekday,
};
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet};

/// Custom HTTP response captured by `n8n-nodes-base.respondToWebhook`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebhookResponseSpec {
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub content_type: String,
    pub body: String,
    pub body_json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_bytes: Option<Vec<u8>>,
}

/// Deterministic resume token captured when an `n8n-nodes-base.wait` node pauses in `webhook` mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WaitResumeToken {
    pub token: String,
    pub resume_url: String,
    pub node_name: String,
    pub execution_id: String,
    pub workflow_id: String,
    pub resume_mode: String,
    pub paused_items: Vec<Value>,
}

// ============================================================================
// 1. ScheduleTrigger + 5-field Cron Expression Matcher
// ============================================================================

/// Parses and evaluates a standard 5-field cron expression (`min hour dom month dow`)
/// against a UTC [`DateTime`].
/// Supports `*`, `*/step`, `a-b`, `a-b/step`, comma lists, and `JAN-DEC` / `SUN-SAT` names.
pub fn cron_matches(expr: &str, dt: DateTime<Utc>) -> Result<bool, EngineError> {
    let trimmed = expr.trim();
    let expanded = match trimmed {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        other => other,
    };

    let fields: Vec<&str> = expanded.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(EngineError::InvalidWorkflow(format!(
            "cron expression '{expr}' must have exactly 5 fields (min hour dom month dow)"
        )));
    }

    let min_set = parse_cron_field(fields.first().copied().unwrap_or("*"), 0, 59, None)?;
    let hour_set = parse_cron_field(fields.get(1).copied().unwrap_or("*"), 0, 23, None)?;
    let dom_set = parse_cron_field(fields.get(2).copied().unwrap_or("*"), 1, 31, None)?;
    let month_set = parse_cron_field(
        fields.get(3).copied().unwrap_or("*"),
        1,
        12,
        Some(month_name),
    )?;
    let dow_set = parse_cron_field(fields.get(4).copied().unwrap_or("*"), 0, 7, Some(dow_name))?;

    let minute = dt.minute();
    let hour = dt.hour();
    let dom = dt.day();
    let month = dt.month();
    let dow = dt.weekday().num_days_from_sunday(); // 0=Sun..6=Sat

    let dow_match = dow_set.contains(&dow) || (dow == 0 && dow_set.contains(&7));

    // Standard Vixie cron semantics: if both DOM and DOW are restricted (not '*'),
    // either matching satisfies; otherwise both must match.
    let dom_star = fields.get(2).copied() == Some("*");
    let dow_star = fields.get(4).copied() == Some("*");
    let day_ok = if !dom_star && !dow_star {
        dom_set.contains(&dom) || dow_match
    } else {
        dom_set.contains(&dom) && dow_match
    };

    Ok(min_set.contains(&minute)
        && hour_set.contains(&hour)
        && month_set.contains(&month)
        && day_ok)
}

fn month_name(s: &str) -> Option<u32> {
    match s.to_ascii_uppercase().as_str() {
        "JAN" => Some(1),
        "FEB" => Some(2),
        "MAR" => Some(3),
        "APR" => Some(4),
        "MAY" => Some(5),
        "JUN" => Some(6),
        "JUL" => Some(7),
        "AUG" => Some(8),
        "SEP" => Some(9),
        "OCT" => Some(10),
        "NOV" => Some(11),
        "DEC" => Some(12),
        _ => None,
    }
}

fn dow_name(s: &str) -> Option<u32> {
    match s.to_ascii_uppercase().as_str() {
        "SUN" => Some(0),
        "MON" => Some(1),
        "TUE" => Some(2),
        "WED" => Some(3),
        "THU" => Some(4),
        "FRI" => Some(5),
        "SAT" => Some(6),
        _ => None,
    }
}

fn parse_cron_atom(
    s: &str,
    min: u32,
    max: u32,
    namer: Option<fn(&str) -> Option<u32>>,
) -> Result<u32, EngineError> {
    let val = if let Some(n) = namer.and_then(|f| f(s)) {
        n
    } else {
        s.parse::<u32>()
            .map_err(|_| EngineError::InvalidWorkflow(format!("invalid cron value '{s}'")))?
    };
    if val < min || val > max {
        return Err(EngineError::InvalidWorkflow(format!(
            "cron value {val} out of range [{min}..={max}]"
        )));
    }
    Ok(val)
}

fn parse_cron_field(
    field: &str,
    min: u32,
    max: u32,
    namer: Option<fn(&str) -> Option<u32>>,
) -> Result<BTreeSet<u32>, EngineError> {
    let mut set = BTreeSet::new();
    for part in field.split(',') {
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, step_str)) => {
                let st = step_str.parse::<u32>().map_err(|_| {
                    EngineError::InvalidWorkflow(format!("invalid cron step '{step_str}'"))
                })?;
                if st == 0 {
                    return Err(EngineError::InvalidWorkflow(
                        "cron step must be >= 1".into(),
                    ));
                }
                (lhs, st)
            }
            None => (part, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let s = parse_cron_atom(a, min, max, namer)?;
            let e = parse_cron_atom(b, min, max, namer)?;
            if s > e {
                return Err(EngineError::InvalidWorkflow(format!(
                    "invalid cron range '{range_part}'"
                )));
            }
            (s, e)
        } else {
            let v = parse_cron_atom(range_part, min, max, namer)?;
            if part.contains('/') {
                (v, max)
            } else {
                (v, v)
            }
        };

        let mut cur = start;
        while cur <= end {
            set.insert(cur);
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }
    Ok(set)
}

/// Extracts the cron expression from an `n8n-nodes-base.scheduleTrigger` node's parameters.
pub fn extract_schedule_cron(params: &Value) -> Option<String> {
    if let Some(expr) = params.get("cronExpression").and_then(Value::as_str) {
        return Some(expr.to_string());
    }
    if let Some(intervals) = params
        .get("rule")
        .and_then(|r| r.get("interval"))
        .and_then(Value::as_array)
    {
        for entry in intervals {
            if let Some(expr) = entry.get("expression").and_then(Value::as_str) {
                return Some(expr.to_string());
            }
            if let Some(expr) = entry.get("cronExpression").and_then(Value::as_str) {
                return Some(expr.to_string());
            }
            if let Some(field) = entry.get("field").and_then(Value::as_str) {
                match field {
                    "minutes" => {
                        let step = entry
                            .get("minutesInterval")
                            .and_then(Value::as_u64)
                            .unwrap_or(5)
                            .clamp(1, 59);
                        return Some(format!("*/{step} * * * *"));
                    }
                    "hours" => {
                        let step = entry
                            .get("hoursInterval")
                            .and_then(Value::as_u64)
                            .unwrap_or(1)
                            .clamp(1, 23);
                        let min = entry
                            .get("triggerAtMinute")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .min(59);
                        return Some(format!("{min} */{step} * * *"));
                    }
                    "days" => {
                        let hour = entry
                            .get("triggerAtHour")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .min(23);
                        let min = entry
                            .get("triggerAtMinute")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .min(59);
                        return Some(format!("{min} {hour} * * *"));
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

pub fn exec_schedule_trigger(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let cron_expr = extract_schedule_cron(&node.parameters);
    let source_items = if items.is_empty() {
        vec![Value::Object(Map::new())]
    } else {
        items.to_vec()
    };

    let mut out = Vec::with_capacity(source_items.len());
    for item in source_items {
        let mut obj = item.as_object().cloned().unwrap_or_default();
        let ts_str = obj
            .get("timestamp")
            .and_then(Value::as_str)
            .map(String::from);

        if let Some(ref expr) = cron_expr {
            let dt = match ts_str.as_deref() {
                Some(s) => {
                    parse_datetime_utc(s).ok_or_else(|| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid timestamp '{s}'"),
                    })?
                }
                None => Utc::now(),
            };
            let matched = cron_matches(expr, dt)?;
            obj.insert("cronExpression".into(), Value::String(expr.clone()));
            obj.insert("matched".into(), Value::Bool(matched));
            obj.insert(
                "timestamp".into(),
                Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            );
            obj.insert("Year".into(), Value::String(format!("{:04}", dt.year())));
            obj.insert("Month".into(), Value::String(format!("{:02}", dt.month())));
            obj.insert(
                "Day of week".into(),
                Value::String(dt.format("%A").to_string()),
            );
            if node
                .parameters
                .get("filterUnmatched")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && !matched
            {
                continue;
            }
        }
        out.push(Value::Object(obj));
    }

    Ok(NodeExecOutcome::single(out))
}

// ============================================================================
// 2. RespondToWebhook Node
// ============================================================================

pub fn exec_respond_to_webhook(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let empty = Value::Null;
    let first_item = items.first().unwrap_or(&empty);
    let ctx = ExprContext::new(first_item, items, 0, node_outputs, meta);

    let respond_with = params
        .get("respondWith")
        .and_then(Value::as_str)
        .unwrap_or("firstIncomingItem");

    let status_code = params
        .get("options")
        .and_then(|o| o.get("responseCode"))
        .or_else(|| params.get("responseCode"))
        .map(|v| evaluate_value(v, &ctx))
        .transpose()?
        .map(|v| (value_to_f64(&v) as u16).clamp(100, 599))
        .unwrap_or(200);

    let mut headers = BTreeMap::new();
    if let Some(entries) = params
        .get("options")
        .and_then(|o| o.get("responseHeaders"))
        .and_then(|h| h.get("entries"))
        .and_then(Value::as_array)
        .or_else(|| {
            params
                .get("responseHeaders")
                .and_then(|h| h.get("entries"))
                .and_then(Value::as_array)
        })
    {
        for entry in entries {
            let k = value_to_string(&evaluate_value(
                entry.get("name").unwrap_or(&Value::Null),
                &ctx,
            )?);
            let v = value_to_string(&evaluate_value(
                entry.get("value").unwrap_or(&Value::Null),
                &ctx,
            )?);
            if !k.is_empty() {
                headers.insert(k, v);
            }
        }
    }

    let mut body_bytes: Option<Vec<u8>> = None;
    let (mut content_type, body, body_json) = match respond_with {
        "noData" => ("text/plain".to_string(), String::new(), None),
        "text" => {
            let raw = params.get("responseBody").unwrap_or(&Value::Null);
            let s = value_to_string(&evaluate_value(raw, &ctx)?);
            ("text/plain; charset=utf-8".to_string(), s, None)
        }
        "json" => {
            let raw = params.get("responseBody").unwrap_or(&Value::Null);
            let evaluated = evaluate_value(raw, &ctx)?;
            let parsed = match evaluated {
                Value::String(ref s) => {
                    serde_json::from_str::<Value>(s).unwrap_or_else(|_| Value::String(s.clone()))
                }
                other => other,
            };
            let s = serde_json::to_string(&parsed).unwrap_or_default();
            ("application/json".to_string(), s, Some(parsed))
        }
        "allIncomingItems" => {
            let val = Value::Array(items.to_vec());
            let s = serde_json::to_string(&val).unwrap_or_default();
            ("application/json".to_string(), s, Some(val))
        }
        "binary" => {
            let bin_prop = params
                .get("inputDataFieldName")
                .or_else(|| params.get("binaryPropertyName"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("data");
            let bin_entry = first_item
                .get("binary")
                .and_then(|b| b.get(bin_prop))
                .or_else(|| {
                    first_item
                        .get("binary")
                        .and_then(Value::as_object)
                        .and_then(|m| m.values().next())
                })
                .ok_or_else(|| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!(
                        "respondToWebhook binary mode: missing binary property '{bin_prop}'"
                    ),
                })?;
            let b64 = bin_entry.get("data").and_then(Value::as_str).unwrap_or("");
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("respondToWebhook invalid base64 binary payload: {e}"),
                })?;
            let mime = bin_entry
                .get("mimeType")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("application/octet-stream")
                .to_string();
            if let Some(fname) = bin_entry
                .get("fileName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let has_disp = headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-disposition"));
                if !has_disp {
                    let safe_name = fname.replace(['"', '\r', '\n', '\\'], "_");
                    headers.insert(
                        "Content-Disposition".to_string(),
                        format!("attachment; filename=\"{safe_name}\""),
                    );
                }
            }
            let b64_preview = b64.trim().to_string();
            body_bytes = Some(decoded);
            (mime, b64_preview, None)
        }
        "redirect" => {
            let url = params
                .get("redirectURL")
                .map(|v| evaluate_value(v, &ctx))
                .transpose()?
                .map(|v| value_to_string(&v))
                .unwrap_or_default();
            headers.insert("Location".to_string(), url);
            ("text/plain".to_string(), String::new(), None)
        }
        _ => {
            // firstIncomingItem
            let val = items
                .first()
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            let s = serde_json::to_string(&val).unwrap_or_default();
            ("application/json".to_string(), s, Some(val))
        }
    };

    // Allow explicit Content-Type in custom responseHeaders to override the default MIME type
    let custom_ct_key = headers
        .keys()
        .find(|k| k.eq_ignore_ascii_case("content-type"))
        .cloned();
    if let Some(ct_key) = custom_ct_key {
        if let Some(ct_val) = headers.get(&ct_key).cloned() {
            if !ct_val.trim().is_empty() {
                content_type = ct_val;
            }
        }
    }

    let mut outcome = NodeExecOutcome::single(items.to_vec());
    outcome.webhook_response = Some(WebhookResponseSpec {
        status_code: if respond_with == "redirect" && status_code == 200 {
            302
        } else {
            status_code
        },
        headers,
        content_type,
        body,
        body_json,
        body_bytes,
    });
    Ok(outcome)
}

// ============================================================================
// 3. DateTime Node
// ============================================================================

pub fn exec_date_time(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let operation = params
        .get("operation")
        .or_else(|| params.get("action"))
        .and_then(Value::as_str)
        .unwrap_or("formatDate");

    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let mut obj = item.as_object().cloned().unwrap_or_default();
        let output_field = params
            .get("outputFieldName")
            .or_else(|| params.get("dataPropertyName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        match operation {
            "getCurrentDate" | "currentDate" => {
                let now_dt = meta.and_then(|m| m.now_override).unwrap_or_else(Utc::now);
                let offset = parse_tz_offset(
                    params
                        .get("toTimezone")
                        .or_else(|| params.get("timezone"))
                        .or_else(|| params.get("options").and_then(|o| o.get("timezone")))
                        .and_then(Value::as_str),
                );
                let now = match offset {
                    Some(off) => now_dt
                        .with_timezone(&off)
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, false),
                    None => now_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                };
                obj.insert(
                    output_field.unwrap_or("currentDate").to_string(),
                    Value::String(now),
                );
            }
            "convertTimezone" => {
                let raw = params
                    .get("date")
                    .or_else(|| params.get("value"))
                    .unwrap_or(&Value::Null);
                let s = value_to_string(&evaluate_value(raw, &ctx)?);
                let dt =
                    parse_datetime_utc(&s).ok_or_else(|| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid date string '{s}'"),
                    })?;
                let tz_str = params
                    .get("toTimezone")
                    .or_else(|| params.get("timezone"))
                    .or_else(|| params.get("options").and_then(|o| o.get("timezone")))
                    .and_then(Value::as_str);
                let formatted = match parse_tz_offset(tz_str) {
                    Some(off) => dt
                        .with_timezone(&off)
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, false),
                    None => dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                };
                obj.insert(
                    output_field.unwrap_or("convertedDate").to_string(),
                    Value::String(formatted),
                );
            }
            "formatDate" | "format" => {
                let raw = params
                    .get("date")
                    .or_else(|| params.get("value"))
                    .unwrap_or(&Value::Null);
                let s = value_to_string(&evaluate_value(raw, &ctx)?);
                let dt =
                    parse_datetime_utc(&s).ok_or_else(|| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid date string '{s}'"),
                    })?;
                let offset = parse_tz_offset(
                    params
                        .get("toTimezone")
                        .or_else(|| params.get("timezone"))
                        .or_else(|| params.get("options").and_then(|o| o.get("timezone")))
                        .and_then(Value::as_str),
                );
                let fmt = params
                    .get("customFormat")
                    .or_else(|| params.get("format"))
                    .or_else(|| params.get("toFormat"))
                    .and_then(Value::as_str)
                    .unwrap_or("iso");

                let formatted = match offset {
                    Some(off) => format_datetime_with_spec(dt.with_timezone(&off), fmt),
                    None => format_utc_datetime_with_spec(dt, fmt),
                };
                obj.insert(
                    output_field.unwrap_or("formattedDate").to_string(),
                    Value::String(formatted),
                );
            }
            "addToDate" | "subtractFromDate" => {
                let raw = params
                    .get("magnitude")
                    .or_else(|| params.get("date"))
                    .or_else(|| params.get("value"))
                    .unwrap_or(&Value::Null);
                let s = value_to_string(&evaluate_value(raw, &ctx)?);
                let dt =
                    parse_datetime_utc(&s).ok_or_else(|| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid date string '{s}'"),
                    })?;
                let dur_val = params
                    .get("duration")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_f64(&v) as i64)
                    .unwrap_or(0);
                let unit = params
                    .get("timeUnit")
                    .and_then(Value::as_str)
                    .unwrap_or("days");
                let signed = if operation == "subtractFromDate" {
                    -dur_val
                } else {
                    dur_val
                };
                let holidays = extract_holidays_set(params);
                let updated = if matches!(
                    unit,
                    "businessDays" | "businessDay" | "workdays" | "workday"
                ) {
                    shift_business_days(dt, signed, &holidays)
                } else {
                    shift_datetime(dt, signed, unit)
                };
                obj.insert(
                    output_field.unwrap_or("newDate").to_string(),
                    Value::String(updated.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
                );
            }
            "roundToDate" | "roundDate" | "startOf" | "endOf" => {
                let raw = params
                    .get("date")
                    .or_else(|| params.get("value"))
                    .unwrap_or(&Value::Null);
                let s = value_to_string(&evaluate_value(raw, &ctx)?);
                let dt =
                    parse_datetime_utc(&s).ok_or_else(|| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid date string '{s}'"),
                    })?;
                let mode = if operation == "startOf" {
                    "roundDown"
                } else if operation == "endOf" {
                    "roundUp"
                } else {
                    params
                        .get("mode")
                        .and_then(Value::as_str)
                        .unwrap_or("roundDown")
                };
                let period = params
                    .get("toNearest")
                    .or_else(|| params.get("to"))
                    .or_else(|| params.get("period"))
                    .or_else(|| params.get("unit"))
                    .and_then(Value::as_str)
                    .unwrap_or("day");
                let is_end = matches!(mode, "roundUp" | "endOf" | "end");
                let rounded = round_datetime_period(dt, period, is_end);
                let tz_str = params
                    .get("toTimezone")
                    .or_else(|| params.get("timezone"))
                    .or_else(|| params.get("options").and_then(|o| o.get("timezone")))
                    .and_then(Value::as_str);
                let formatted = match parse_tz_offset(tz_str) {
                    Some(off) => {
                        let local_dt = dt.with_timezone(&off);
                        let local_rounded = round_fixed_offset_period(local_dt, period, is_end);
                        local_rounded.to_rfc3339_opts(chrono::SecondsFormat::Millis, false)
                    }
                    None => rounded.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                };
                obj.insert(
                    output_field.unwrap_or("roundedDate").to_string(),
                    Value::String(formatted),
                );
            }
            "getTimeBetweenDates" => {
                let s1 = value_to_string(&evaluate_value(
                    params.get("startDate").unwrap_or(&Value::Null),
                    &ctx,
                )?);
                let s2 = value_to_string(&evaluate_value(
                    params.get("endDate").unwrap_or(&Value::Null),
                    &ctx,
                )?);
                let d1 =
                    parse_datetime_utc(&s1).ok_or_else(|| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid startDate '{s1}'"),
                    })?;
                let d2 =
                    parse_datetime_utc(&s2).ok_or_else(|| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid endDate '{s2}'"),
                    })?;
                let diff = d2.signed_duration_since(d1);
                let holidays = extract_holidays_set(params);
                let mut map = Map::new();
                if let Some(unit_arr) = params.get("units").and_then(Value::as_array) {
                    for u_val in unit_arr {
                        if let Some(u) = u_val.as_str() {
                            let val = compute_duration_unit(d1, d2, diff, u, &holidays);
                            map.insert(u.to_string(), Value::from(val));
                        }
                    }
                } else {
                    let unit = params
                        .get("units")
                        .and_then(Value::as_str)
                        .unwrap_or("days");
                    let val = compute_duration_unit(d1, d2, diff, unit, &holidays);
                    map.insert(unit.to_string(), Value::from(val));
                }
                obj.insert(
                    output_field.unwrap_or("timeDifference").to_string(),
                    Value::Object(map),
                );
            }
            "extractDate" => {
                let s = value_to_string(&evaluate_value(
                    params.get("date").unwrap_or(&Value::Null),
                    &ctx,
                )?);
                let dt =
                    parse_datetime_utc(&s).ok_or_else(|| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid date '{s}'"),
                    })?;
                let part = params.get("part").and_then(Value::as_str).unwrap_or("year");
                let extracted: i64 = match part {
                    "year" => i64::from(dt.year()),
                    "month" => i64::from(dt.month()),
                    "day" => i64::from(dt.day()),
                    "hour" => i64::from(dt.hour()),
                    "minute" => i64::from(dt.minute()),
                    "second" => i64::from(dt.second()),
                    "dayOfWeek" => i64::from(dt.weekday().num_days_from_sunday()),
                    _ => i64::from(dt.year()),
                };
                obj.insert(
                    output_field.unwrap_or("datePart").to_string(),
                    Value::from(extracted),
                );
            }
            _ => {}
        }

        out.push(Value::Object(obj));
    }

    Ok(NodeExecOutcome::single(out))
}

pub(crate) fn parse_datetime_utc(s: &str) -> Option<DateTime<Utc>> {
    let t = s.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(t) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S") {
        return Some(Utc.from_utc_datetime(&ndt));
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S") {
        return Some(Utc.from_utc_datetime(&ndt));
    }
    if let Ok(nd) = NaiveDate::parse_from_str(t, "%Y-%m-%d") {
        if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
            return Some(Utc.from_utc_datetime(&ndt));
        }
    }
    if let Ok(ms) = t.parse::<i64>() {
        return Utc.timestamp_millis_opt(ms).single();
    }
    None
}

fn parse_tz_offset(tz: Option<&str>) -> Option<FixedOffset> {
    let s = tz.map(str::trim).filter(|s| !s.is_empty())?;
    if s.eq_ignore_ascii_case("utc")
        || s.eq_ignore_ascii_case("z")
        || s.eq_ignore_ascii_case("gmt")
        || s.eq_ignore_ascii_case("etc/utc")
        || s.eq_ignore_ascii_case("europe/london")
    {
        return None;
    }
    // Common IANA standard offsets (deterministic without OS tzdata dependency)
    let named_secs: Option<i32> = match s.to_ascii_lowercase().as_str() {
        "america/new_york" | "est" => Some(-5 * 3600),
        "edt" => Some(-4 * 3600),
        "america/chicago" | "cst" => Some(-6 * 3600),
        "america/denver" | "mst" => Some(-7 * 3600),
        "america/los_angeles" | "pst" => Some(-8 * 3600),
        "pdt" => Some(-7 * 3600),
        "america/sao_paulo" => Some(-3 * 3600),
        "europe/paris" | "europe/berlin" | "europe/madrid" | "europe/rome" | "cet" => Some(3600),
        "cest" | "europe/athens" | "europe/helsinki" | "eet" => Some(2 * 3600),
        "asia/dubai" => Some(4 * 3600),
        "asia/kolkata" | "asia/calcutta" | "ist" => Some(5 * 3600 + 1800),
        "asia/singapore" | "asia/shanghai" | "asia/hong_kong" => Some(8 * 3600),
        "asia/tokyo" | "asia/seoul" | "jst" => Some(9 * 3600),
        "australia/sydney" | "aest" => Some(10 * 3600),
        "pacific/auckland" => Some(12 * 3600),
        _ => None,
    };
    if let Some(secs) = named_secs {
        return FixedOffset::east_opt(secs);
    }

    let stripped = s
        .strip_prefix("UTC")
        .or_else(|| s.strip_prefix("utc"))
        .or_else(|| s.strip_prefix("GMT"))
        .or_else(|| s.strip_prefix("gmt"))
        .unwrap_or(s);
    let sign: i32 = if stripped.starts_with('-') { -1 } else { 1 };
    let body = stripped.trim_start_matches(['+', '-']);
    let (h, m) = if let Some((hh, mm)) = body.split_once(':') {
        (hh.parse::<i32>().ok()?, mm.parse::<i32>().ok()?)
    } else if body.len() == 4 && body.bytes().all(|b| b.is_ascii_digit()) {
        (
            body.get(0..2).and_then(|x| x.parse::<i32>().ok())?,
            body.get(2..4).and_then(|x| x.parse::<i32>().ok())?,
        )
    } else {
        (body.parse::<i32>().ok()?, 0)
    };
    let secs = sign.checked_mul(h.checked_mul(3600)?.checked_add(m.checked_mul(60)?)?)?;
    FixedOffset::east_opt(secs)
}

fn extract_holidays_set(params: &Value) -> BTreeSet<NaiveDate> {
    let mut set = BTreeSet::new();
    let arr = params
        .get("holidays")
        .or_else(|| params.get("options").and_then(|o| o.get("holidays")))
        .and_then(Value::as_array);
    if let Some(list) = arr {
        for v in list {
            if let Some(s) = v.as_str() {
                if let Ok(nd) = NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d") {
                    set.insert(nd);
                }
            }
        }
    }
    set
}

fn is_business_day(d: NaiveDate, holidays: &BTreeSet<NaiveDate>) -> bool {
    !matches!(d.weekday(), Weekday::Sat | Weekday::Sun) && !holidays.contains(&d)
}

/// Shifts a UTC [`DateTime`] by `amount` business days (Mon-Fri, skipping optional `holidays`),
/// preserving the time-of-day component. Bounded safely to avoid runaway loops on extreme values.
pub fn shift_business_days(
    dt: DateTime<Utc>,
    amount: i64,
    holidays: &BTreeSet<NaiveDate>,
) -> DateTime<Utc> {
    if amount == 0 {
        return dt;
    }
    let capped = amount.clamp(-100_000, 100_000);
    let step = if capped > 0 { 1i64 } else { -1i64 };
    let mut remaining = capped.unsigned_abs();
    let mut cur = dt;
    let mut safety = 0u64;
    while remaining > 0 && safety < 500_000 {
        safety += 1;
        cur += Duration::days(step);
        if is_business_day(cur.date_naive(), holidays) {
            remaining -= 1;
        }
    }
    cur
}

/// Counts signed business days between `start` and `end` (excluding weekends & optional `holidays`).
pub fn business_days_between(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    holidays: &BTreeSet<NaiveDate>,
) -> i64 {
    let d1 = start.date_naive();
    let d2 = end.date_naive();
    if d1 == d2 {
        return 0;
    }
    let (forward, mut cur, target) = if d2 > d1 {
        (true, d1, d2)
    } else {
        (false, d2, d1)
    };
    let mut count = 0i64;
    let mut safety = 0u64;
    while cur < target && safety < 500_000 {
        safety += 1;
        if let Some(next) = cur.checked_add_signed(Duration::days(1)) {
            cur = next;
            if is_business_day(cur, holidays) {
                count += 1;
            }
        } else {
            break;
        }
    }
    if forward {
        count
    } else {
        -count
    }
}

fn compute_duration_unit(
    d1: DateTime<Utc>,
    d2: DateTime<Utc>,
    diff: Duration,
    unit: &str,
    holidays: &BTreeSet<NaiveDate>,
) -> i64 {
    match unit {
        "milliseconds" | "ms" => diff.num_milliseconds(),
        "seconds" | "second" => diff.num_seconds(),
        "minutes" | "minute" => diff.num_minutes(),
        "hours" | "hour" => diff.num_hours(),
        "weeks" | "week" => diff.num_weeks(),
        "businessDays" | "businessDay" | "workdays" => business_days_between(d1, d2, holidays),
        _ => diff.num_days(),
    }
}

fn last_day_of_month(year: i32, month: u32) -> u32 {
    let (next_y, next_m) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    NaiveDate::from_ymd_opt(next_y, next_m, 1)
        .and_then(|d| d.pred_opt())
        .map(|d| d.day())
        .unwrap_or(28)
}

/// Rounds a UTC [`DateTime`] to the start (`is_end = false`) or end (`is_end = true`)
/// of a calendar period (`year`, `quarter`, `month`, `week` [ISO Mon-Sun], `day`, `hour`, `minute`).
pub fn round_datetime_period(dt: DateTime<Utc>, period: &str, is_end: bool) -> DateTime<Utc> {
    let tz_dt = dt.fixed_offset();
    round_fixed_offset_period(tz_dt, period, is_end).with_timezone(&Utc)
}

fn round_fixed_offset_period(
    dt: DateTime<FixedOffset>,
    period: &str,
    is_end: bool,
) -> DateTime<FixedOffset> {
    let off = *dt.offset();
    let y = dt.year();
    let m = dt.month();
    let d = dt.day();
    let ndt_opt: Option<NaiveDateTime> = match period.to_ascii_lowercase().as_str() {
        "year" | "years" => {
            if is_end {
                NaiveDate::from_ymd_opt(y, 12, 31)
                    .and_then(|nd| nd.and_hms_milli_opt(23, 59, 59, 999))
            } else {
                NaiveDate::from_ymd_opt(y, 1, 1).and_then(|nd| nd.and_hms_milli_opt(0, 0, 0, 0))
            }
        }
        "quarter" | "quarters" => {
            let q_start_m = ((m - 1) / 3) * 3 + 1;
            if is_end {
                let q_end_m = q_start_m + 2;
                let ld = last_day_of_month(y, q_end_m);
                NaiveDate::from_ymd_opt(y, q_end_m, ld)
                    .and_then(|nd| nd.and_hms_milli_opt(23, 59, 59, 999))
            } else {
                NaiveDate::from_ymd_opt(y, q_start_m, 1)
                    .and_then(|nd| nd.and_hms_milli_opt(0, 0, 0, 0))
            }
        }
        "month" | "months" => {
            if is_end {
                let ld = last_day_of_month(y, m);
                NaiveDate::from_ymd_opt(y, m, ld)
                    .and_then(|nd| nd.and_hms_milli_opt(23, 59, 59, 999))
            } else {
                NaiveDate::from_ymd_opt(y, m, 1).and_then(|nd| nd.and_hms_milli_opt(0, 0, 0, 0))
            }
        }
        "week" | "weeks" => {
            let days_from_mon = i64::from(dt.weekday().num_days_from_monday());
            let monday = dt.date_naive() - Duration::days(days_from_mon);
            if is_end {
                let sunday = monday + Duration::days(6);
                sunday.and_hms_milli_opt(23, 59, 59, 999)
            } else {
                monday.and_hms_milli_opt(0, 0, 0, 0)
            }
        }
        "hour" | "hours" => {
            if is_end {
                dt.date_naive().and_hms_milli_opt(dt.hour(), 59, 59, 999)
            } else {
                dt.date_naive().and_hms_milli_opt(dt.hour(), 0, 0, 0)
            }
        }
        "minute" | "minutes" => {
            if is_end {
                dt.date_naive()
                    .and_hms_milli_opt(dt.hour(), dt.minute(), 59, 999)
            } else {
                dt.date_naive()
                    .and_hms_milli_opt(dt.hour(), dt.minute(), 0, 0)
            }
        }
        _ => {
            // day
            if is_end {
                NaiveDate::from_ymd_opt(y, m, d)
                    .and_then(|nd| nd.and_hms_milli_opt(23, 59, 59, 999))
            } else {
                NaiveDate::from_ymd_opt(y, m, d).and_then(|nd| nd.and_hms_milli_opt(0, 0, 0, 0))
            }
        }
    };
    ndt_opt
        .and_then(|ndt| off.from_local_datetime(&ndt).single())
        .unwrap_or(dt)
}

pub(crate) fn format_utc_datetime_with_spec(dt: DateTime<Utc>, fmt: &str) -> String {
    match fmt {
        "iso" | "iso8601" | "ISO" => dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "yyyy-MM-dd" | "YYYY-MM-DD" => dt.format("%Y-%m-%d").to_string(),
        "MM/dd/yyyy" | "MM/DD/YYYY" => dt.format("%m/%d/%Y").to_string(),
        "dd/MM/yyyy" | "DD/MM/YYYY" => dt.format("%d/%m/%Y").to_string(),
        "yyyy-MM-dd HH:mm:ss" | "YYYY-MM-DD HH:mm:ss" => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        other if other.contains('%') => dt.format(other).to_string(),
        other => {
            let converted = other
                .replace("yyyy", "%Y")
                .replace("YYYY", "%Y")
                .replace("MM", "%m")
                .replace("dd", "%d")
                .replace("DD", "%d")
                .replace("HH", "%H")
                .replace("mm", "%M")
                .replace("ss", "%S");
            dt.format(&converted).to_string()
        }
    }
}

fn format_datetime_with_spec(dt: DateTime<FixedOffset>, fmt: &str) -> String {
    match fmt {
        "iso" | "iso8601" | "ISO" => {
            if dt.offset().local_minus_utc() == 0 {
                dt.with_timezone(&Utc)
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            } else {
                dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
            }
        }
        "yyyy-MM-dd" | "YYYY-MM-DD" => dt.format("%Y-%m-%d").to_string(),
        "MM/dd/yyyy" | "MM/DD/YYYY" => dt.format("%m/%d/%Y").to_string(),
        "dd/MM/yyyy" | "DD/MM/YYYY" => dt.format("%d/%m/%Y").to_string(),
        "yyyy-MM-dd HH:mm:ss" | "YYYY-MM-DD HH:mm:ss" => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        other if other.contains('%') => dt.format(other).to_string(),
        other => {
            // Convert common Luxon/Moment tokens into chrono strftime
            let converted = other
                .replace("yyyy", "%Y")
                .replace("YYYY", "%Y")
                .replace("MM", "%m")
                .replace("dd", "%d")
                .replace("DD", "%d")
                .replace("HH", "%H")
                .replace("mm", "%M")
                .replace("ss", "%S");
            dt.format(&converted).to_string()
        }
    }
}

pub(crate) fn shift_datetime(dt: DateTime<Utc>, amount: i64, unit: &str) -> DateTime<Utc> {
    match unit {
        "milliseconds" | "ms" => dt + Duration::milliseconds(amount),
        "seconds" | "second" => dt + Duration::seconds(amount),
        "minutes" | "minute" => dt + Duration::minutes(amount),
        "hours" | "hour" => dt + Duration::hours(amount),
        "days" | "day" => dt + Duration::days(amount),
        "businessDays" | "businessDay" | "workdays" | "workday" => {
            shift_business_days(dt, amount, &BTreeSet::new())
        }
        "weeks" | "week" => dt + Duration::weeks(amount),
        "quarters" | "quarter" => {
            let m = Months::new((amount.unsigned_abs() as u32).saturating_mul(3));
            if amount >= 0 {
                dt.checked_add_months(m).unwrap_or(dt)
            } else {
                dt.checked_sub_months(m).unwrap_or(dt)
            }
        }
        "months" | "month" => {
            let m = Months::new(amount.unsigned_abs() as u32);
            if amount >= 0 {
                dt.checked_add_months(m).unwrap_or(dt)
            } else {
                dt.checked_sub_months(m).unwrap_or(dt)
            }
        }
        "years" | "year" => {
            let m = Months::new((amount.unsigned_abs() as u32).saturating_mul(12));
            if amount >= 0 {
                dt.checked_add_months(m).unwrap_or(dt)
            } else {
                dt.checked_sub_months(m).unwrap_or(dt)
            }
        }
        _ => dt + Duration::days(amount),
    }
}

// ============================================================================
// 4. Crypto Node (SHA-256, SHA-384, SHA-512, MD5, HMAC-SHA256, Base64)
// ============================================================================

pub fn exec_crypto(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let action = params
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("hash");
    let alg = params
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("SHA256")
        .to_ascii_uppercase();
    let encoding = params
        .get("encoding")
        .and_then(Value::as_str)
        .unwrap_or("hex")
        .to_ascii_lowercase();
    let prop_name = params
        .get("dataPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");

    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let mut obj = item.as_object().cloned().unwrap_or_default();
        let val_str = params
            .get("value")
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .unwrap_or_default();

        let result_val: Value = match action {
            "hash" => {
                let bytes: Vec<u8> = match alg.as_str() {
                    "MD5" => {
                        let mut h = Md5::new();
                        h.update(val_str.as_bytes());
                        h.finalize().to_vec()
                    }
                    "SHA384" => {
                        let mut h = Sha384::new();
                        h.update(val_str.as_bytes());
                        h.finalize().to_vec()
                    }
                    "SHA512" => {
                        let mut h = Sha512::new();
                        h.update(val_str.as_bytes());
                        h.finalize().to_vec()
                    }
                    _ => {
                        let mut h = Sha256::new();
                        h.update(val_str.as_bytes());
                        h.finalize().to_vec()
                    }
                };
                Value::String(encode_bytes(&bytes, &encoding))
            }
            "hmac" => {
                let secret = params
                    .get("secret")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let bytes = match alg.as_str() {
                    "SHA512" => {
                        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(secret.as_bytes())
                            .map_err(|e| EngineError::Crypto(format!("hmac init: {e}")))?;
                        mac.update(val_str.as_bytes());
                        mac.finalize().into_bytes().to_vec()
                    }
                    "SHA384" => {
                        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(secret.as_bytes())
                            .map_err(|e| EngineError::Crypto(format!("hmac init: {e}")))?;
                        mac.update(val_str.as_bytes());
                        mac.finalize().into_bytes().to_vec()
                    }
                    "MD5" => {
                        let mut mac = <Hmac<Md5> as Mac>::new_from_slice(secret.as_bytes())
                            .map_err(|e| EngineError::Crypto(format!("hmac init: {e}")))?;
                        mac.update(val_str.as_bytes());
                        mac.finalize().into_bytes().to_vec()
                    }
                    _ => {
                        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes())
                            .map_err(|e| EngineError::Crypto(format!("hmac init: {e}")))?;
                        mac.update(val_str.as_bytes());
                        mac.finalize().into_bytes().to_vec()
                    }
                };
                Value::String(encode_bytes(&bytes, &encoding))
            }
            "pbkdf2" => {
                let password = if params.get("password").is_some() {
                    params
                        .get("password")
                        .map(|v| evaluate_value(v, &ctx))
                        .transpose()?
                        .map(|v| value_to_string(&v))
                        .unwrap_or_default()
                } else {
                    val_str.clone()
                };
                let salt = params
                    .get("salt")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let iterations = params
                    .get("iterations")
                    .and_then(Value::as_u64)
                    .unwrap_or(100_000)
                    .min(u64::from(u32::MAX)) as u32;
                let key_len = params
                    .get("keyLength")
                    .and_then(Value::as_u64)
                    .unwrap_or(32) as usize;
                let derived = match alg.as_str() {
                    "SHA512" => pbkdf2_hmac_sha512(
                        password.as_bytes(),
                        salt.as_bytes(),
                        iterations,
                        key_len,
                    ),
                    _ => pbkdf2_hmac_sha256(
                        password.as_bytes(),
                        salt.as_bytes(),
                        iterations,
                        key_len,
                    ),
                }
                .map_err(|e| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: e.to_string(),
                })?;
                Value::String(encode_bytes(&derived, &encoding))
            }
            "ed25519Keypair" => {
                let (seed, pk) = if let Some(seed_param) = params.get("seed") {
                    let seed_str = value_to_string(&evaluate_value(seed_param, &ctx)?);
                    let raw = decode_crypto_bytes(&seed_str, Some(32)).map_err(|e| {
                        EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: e.to_string(),
                        }
                    })?;
                    let mut s = [0u8; 32];
                    s.copy_from_slice(&raw);
                    let p = ed25519_public_key(&s);
                    (s, p)
                } else {
                    ed25519_generate_keypair()
                };
                serde_json::json!({
                    "algorithm": "Ed25519",
                    "seed": encode_bytes(&seed, &encoding),
                    "privateKey": encode_bytes(&seed, &encoding),
                    "publicKey": encode_bytes(&pk, &encoding),
                })
            }
            "ed25519Sign" | "sign" => {
                let priv_raw = params
                    .get("privateKey")
                    .or_else(|| params.get("seed"))
                    .or_else(|| params.get("secret"))
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let seed_bytes = decode_crypto_bytes(&priv_raw, Some(32)).map_err(|e| {
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Ed25519 privateKey/seed error: {e}"),
                    }
                })?;
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&seed_bytes);
                let msg_bytes = if params
                    .get("valueEncoding")
                    .and_then(Value::as_str)
                    .is_some_and(|e| e.eq_ignore_ascii_case("hex"))
                {
                    hex::decode(val_str.trim()).map_err(|e| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid hex message: {e}"),
                    })?
                } else {
                    val_str.as_bytes().to_vec()
                };
                let sig = ed25519_sign(&seed, &msg_bytes);
                let pk = ed25519_public_key(&seed);
                obj.insert(
                    "publicKey".to_string(),
                    Value::String(encode_bytes(&pk, &encoding)),
                );
                Value::String(encode_bytes(&sig, &encoding))
            }
            "ed25519Verify" | "verify" => {
                let pub_raw = params
                    .get("publicKey")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let sig_raw = params
                    .get("signature")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let pk_bytes = decode_crypto_bytes(&pub_raw, Some(32)).unwrap_or_default();
                let sig_bytes = decode_crypto_bytes(&sig_raw, Some(64)).unwrap_or_default();
                let msg_bytes = if params
                    .get("valueEncoding")
                    .and_then(Value::as_str)
                    .is_some_and(|e| e.eq_ignore_ascii_case("hex"))
                {
                    hex::decode(val_str.trim()).unwrap_or_default()
                } else {
                    val_str.as_bytes().to_vec()
                };
                let valid = ed25519_verify(&pk_bytes, &msg_bytes, &sig_bytes);
                if !valid
                    && params
                        .get("throwOnInvalid")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: "Ed25519 signature verification failed".into(),
                    });
                }
                Value::Bool(valid)
            }
            "encrypt" | "aesGcmEncrypt" => {
                let secret = params
                    .get("secret")
                    .or_else(|| params.get("key"))
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let raw_key = params
                    .get("rawKey")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let key_bytes = derive_aes256_key(&secret, raw_key).map_err(|e| {
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: e.to_string(),
                    }
                })?;
                let aad = params
                    .get("aad")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let nonce_override = match params.get("nonce").or_else(|| params.get("iv")) {
                    Some(n) => {
                        let ns = value_to_string(&evaluate_value(n, &ctx)?);
                        if ns.trim().is_empty() {
                            None
                        } else {
                            Some(decode_crypto_bytes(&ns, Some(12)).map_err(|e| {
                                EngineError::NodeExecutionFailed {
                                    node: node.name.clone(),
                                    message: e.to_string(),
                                }
                            })?)
                        }
                    }
                    None => None,
                };
                let (nonce, ct) = aes_256_gcm_encrypt(
                    &key_bytes,
                    val_str.as_bytes(),
                    aad.as_bytes(),
                    nonce_override.as_deref(),
                )
                .map_err(|e| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: e.to_string(),
                })?;

                let out_fmt = params
                    .get("outputFormat")
                    .and_then(Value::as_str)
                    .unwrap_or("object");
                if out_fmt == "packed" {
                    let mut combined = Vec::with_capacity(nonce.len() + ct.len());
                    combined.extend_from_slice(&nonce);
                    combined.extend_from_slice(&ct);
                    Value::String(base64::engine::general_purpose::STANDARD.encode(combined))
                } else {
                    let ct_enc = if encoding == "hex" { "hex" } else { "base64" };
                    serde_json::json!({
                        "algorithm": "AES-256-GCM",
                        "nonce": encode_bytes(&nonce, ct_enc),
                        "ciphertext": encode_bytes(&ct, ct_enc),
                    })
                }
            }
            "decrypt" | "aesGcmDecrypt" => {
                let secret = params
                    .get("secret")
                    .or_else(|| params.get("key"))
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let raw_key = params
                    .get("rawKey")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let key_bytes = derive_aes256_key(&secret, raw_key).map_err(|e| {
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: e.to_string(),
                    }
                })?;
                let aad = params
                    .get("aad")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();

                let raw_input_val = params
                    .get("value")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .unwrap_or(Value::Null);

                let (nonce_bytes, ct_bytes) = if let Some(obj_in) = raw_input_val.as_object() {
                    let n_str = obj_in
                        .get("nonce")
                        .or_else(|| obj_in.get("iv"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let c_str = obj_in
                        .get("ciphertext")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    (
                        decode_crypto_bytes(n_str, Some(12)).map_err(|e| {
                            EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: e.to_string(),
                            }
                        })?,
                        decode_crypto_bytes(c_str, None).map_err(|e| {
                            EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: e.to_string(),
                            }
                        })?,
                    )
                } else if let Some(nonce_param) = params.get("nonce").or_else(|| params.get("iv")) {
                    let n_str = value_to_string(&evaluate_value(nonce_param, &ctx)?);
                    (
                        decode_crypto_bytes(&n_str, Some(12)).map_err(|e| {
                            EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: e.to_string(),
                            }
                        })?,
                        decode_crypto_bytes(&val_str, None).map_err(|e| {
                            EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: e.to_string(),
                            }
                        })?,
                    )
                } else {
                    // Packed format: base64(nonce_12 || ciphertext)
                    let combined = decode_crypto_bytes(&val_str, None).map_err(|e| {
                        EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: e.to_string(),
                        }
                    })?;
                    if combined.len() <= 12 {
                        return Err(EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: "packed AES-256-GCM payload too short".into(),
                        });
                    }
                    (
                        combined.get(..12).unwrap_or(&[]).to_vec(),
                        combined.get(12..).unwrap_or(&[]).to_vec(),
                    )
                };

                let plaintext =
                    aes_256_gcm_decrypt(&key_bytes, &nonce_bytes, &ct_bytes, aad.as_bytes())
                        .map_err(|e| EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: e.to_string(),
                        })?;
                Value::String(String::from_utf8_lossy(&plaintext).to_string())
            }
            "base64Encode" => {
                Value::String(base64::engine::general_purpose::STANDARD.encode(val_str.as_bytes()))
            }
            "base64Decode" => {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(val_str.trim().as_bytes())
                    .map_err(|e| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid base64 input: {e}"),
                    })?;
                Value::String(String::from_utf8_lossy(&decoded).to_string())
            }
            "generate" => {
                let len = params
                    .get("stringLength")
                    .and_then(Value::as_u64)
                    .unwrap_or(16)
                    .clamp(1, 256) as usize;
                let mut raw = vec![0u8; len];
                rand::rngs::OsRng.fill_bytes(&mut raw);
                Value::String(encode_bytes(&raw, &encoding))
            }
            other => {
                return Err(EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("unsupported crypto action '{other}'"),
                });
            }
        };

        obj.insert(prop_name.to_string(), result_val);
        out.push(Value::Object(obj));
    }

    Ok(NodeExecOutcome::single(out))
}

fn encode_bytes(bytes: &[u8], encoding: &str) -> String {
    match encoding {
        "base64" => base64::engine::general_purpose::STANDARD.encode(bytes),
        _ => hex::encode(bytes),
    }
}

// ============================================================================
// 5. HTML Node (Pure-Rust DOM parser + CSS-like selector extraction + table)
// ============================================================================

#[derive(Debug, Clone)]
struct HtmlNode {
    tag: String,
    attrs: BTreeMap<String, String>,
    children: Vec<HtmlChild>,
}

#[derive(Debug, Clone)]
enum HtmlChild {
    Text(String),
    Elem(HtmlNode),
}

impl HtmlNode {
    fn inner_text(&self) -> String {
        let mut s = String::new();
        for ch in &self.children {
            match ch {
                HtmlChild::Text(t) => s.push_str(t),
                HtmlChild::Elem(e) => s.push_str(&e.inner_text()),
            }
        }
        s
    }

    fn inner_html(&self) -> String {
        let mut s = String::new();
        for ch in &self.children {
            match ch {
                HtmlChild::Text(t) => s.push_str(t),
                HtmlChild::Elem(e) => {
                    s.push('<');
                    s.push_str(&e.tag);
                    for (k, v) in &e.attrs {
                        s.push(' ');
                        s.push_str(k);
                        s.push_str("=\"");
                        s.push_str(v);
                        s.push('"');
                    }
                    s.push('>');
                    s.push_str(&e.inner_html());
                    s.push_str("</");
                    s.push_str(&e.tag);
                    s.push('>');
                }
            }
        }
        s
    }
}

fn parse_html_dom(html: &str) -> HtmlNode {
    let bytes = html.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<HtmlNode> = vec![HtmlNode {
        tag: "__root__".into(),
        attrs: BTreeMap::new(),
        children: Vec::new(),
    }];

    while pos < bytes.len() {
        let rest = html.get(pos..).unwrap_or("");
        if let Some(lt) = rest.find('<') {
            if lt > 0 {
                let text = decode_xml_entities(rest.get(..lt).unwrap_or(""));
                if let Some(top) = stack.last_mut() {
                    top.children.push(HtmlChild::Text(text));
                }
                pos += lt;
            }
            let tag_rest = html.get(pos..).unwrap_or("");
            // Comment <!-- ... -->
            if tag_rest.starts_with("<!--") {
                if let Some(end) = tag_rest.find("-->") {
                    pos += end + 3;
                } else {
                    break;
                }
                continue;
            }
            // DOCTYPE or processing instruction
            if tag_rest.starts_with("<!") || tag_rest.starts_with("<?") {
                if let Some(end) = tag_rest.find('>') {
                    pos += end + 1;
                } else {
                    break;
                }
                continue;
            }
            let Some(gt) = find_tag_end(tag_rest) else {
                break;
            };
            let inside = tag_rest.get(1..gt).unwrap_or("").trim();
            pos += gt + 1;

            if let Some(close_name) = inside.strip_prefix('/') {
                let target = close_name.trim().to_ascii_lowercase();
                if let Some(idx) = stack.iter().rposition(|n| n.tag == target) {
                    if idx > 0 {
                        while stack.len() > idx {
                            if let Some(finished) = stack.pop() {
                                if let Some(parent) = stack.last_mut() {
                                    parent.children.push(HtmlChild::Elem(finished));
                                }
                            }
                        }
                    }
                }
            } else if !inside.is_empty() {
                let self_closing = inside.ends_with('/');
                let clean = inside.trim_end_matches('/').trim();
                let (tag_name, attrs) = parse_tag_and_attrs(clean);
                let tag_lower = tag_name.to_ascii_lowercase();
                let is_void = self_closing
                    || matches!(
                        tag_lower.as_str(),
                        "br" | "hr" | "img" | "input" | "meta" | "link" | "area" | "base" | "col"
                    );
                let elem = HtmlNode {
                    tag: tag_lower,
                    attrs,
                    children: Vec::new(),
                };
                if is_void {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(HtmlChild::Elem(elem));
                    }
                } else {
                    stack.push(elem);
                }
            }
        } else {
            let text = decode_xml_entities(rest);
            if let Some(top) = stack.last_mut() {
                top.children.push(HtmlChild::Text(text));
            }
            break;
        }
    }

    while stack.len() > 1 {
        if let Some(finished) = stack.pop() {
            if let Some(parent) = stack.last_mut() {
                parent.children.push(HtmlChild::Elem(finished));
            }
        }
    }
    stack.pop().unwrap_or(HtmlNode {
        tag: "__root__".into(),
        attrs: BTreeMap::new(),
        children: Vec::new(),
    })
}

fn find_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '>' {
            return Some(idx);
        }
    }
    None
}

fn parse_tag_and_attrs(s: &str) -> (String, BTreeMap<String, String>) {
    let mut attrs = BTreeMap::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() && !chars.get(i).is_some_and(|c| c.is_whitespace()) {
        i += 1;
    }
    let tag: String = chars.get(..i).unwrap_or(&[]).iter().collect();

    while i < chars.len() {
        while i < chars.len() && chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let key_start = i;
        while i < chars.len() && !chars.get(i).is_some_and(|c| c.is_whitespace() || *c == '=') {
            i += 1;
        }
        let key: String = chars
            .get(key_start..i)
            .unwrap_or(&[])
            .iter()
            .collect::<String>()
            .to_ascii_lowercase();
        while i < chars.len() && chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        let val = if chars.get(i) == Some(&'=') {
            i += 1;
            while i < chars.len() && chars.get(i).is_some_and(|c| c.is_whitespace()) {
                i += 1;
            }
            if let Some(&q @ ('"' | '\'')) = chars.get(i) {
                i += 1;
                let v_start = i;
                while i < chars.len() && chars.get(i) != Some(&q) {
                    i += 1;
                }
                let raw: String = chars.get(v_start..i).unwrap_or(&[]).iter().collect();
                if i < chars.len() {
                    i += 1;
                }
                decode_xml_entities(&raw)
            } else {
                let v_start = i;
                while i < chars.len() && !chars.get(i).is_some_and(|c| c.is_whitespace()) {
                    i += 1;
                }
                let raw: String = chars.get(v_start..i).unwrap_or(&[]).iter().collect();
                decode_xml_entities(&raw)
            }
        } else {
            String::new()
        };
        if !key.is_empty() {
            attrs.insert(key, val);
        }
    }
    (tag, attrs)
}

#[derive(Debug, Clone)]
enum AttrMatcher {
    Exists,
    Equals(String),
    StartsWith(String),
    EndsWith(String),
    Contains(String),
}

#[derive(Debug, Clone)]
enum ChildPseudo {
    First,
    Last,
    Nth(usize),
}

#[derive(Debug, Clone)]
struct SimpleSelector {
    tag: Option<String>,
    id: Option<String>,
    classes: Vec<String>,
    attr: Option<(String, AttrMatcher)>,
    pseudo: Option<ChildPseudo>,
}

impl SimpleSelector {
    fn parse(raw: &str) -> Self {
        let mut s = raw.trim();
        let mut pseudo = None;
        if let Some(colon_idx) = s.find(':') {
            let p_str = s.get(colon_idx + 1..).unwrap_or("").trim();
            if p_str.eq_ignore_ascii_case("first-child") {
                pseudo = Some(ChildPseudo::First);
            } else if p_str.eq_ignore_ascii_case("last-child") {
                pseudo = Some(ChildPseudo::Last);
            } else if let Some(inner) = p_str
                .strip_prefix("nth-child(")
                .and_then(|x| x.strip_suffix(')'))
            {
                if let Ok(n) = inner.trim().parse::<usize>() {
                    if n >= 1 {
                        pseudo = Some(ChildPseudo::Nth(n));
                    }
                }
            }
            s = s.get(..colon_idx).unwrap_or("");
        }

        let mut attr = None;
        if let (Some(open), Some(close)) = (s.find('['), s.rfind(']')) {
            if close > open {
                let inner = s.get(open + 1..close).unwrap_or("").trim();
                if let Some((k, v)) = inner.split_once("^=") {
                    let clean_v = v.trim().trim_matches(['"', '\'']).to_string();
                    attr = Some((
                        k.trim().to_ascii_lowercase(),
                        AttrMatcher::StartsWith(clean_v),
                    ));
                } else if let Some((k, v)) = inner.split_once("$=") {
                    let clean_v = v.trim().trim_matches(['"', '\'']).to_string();
                    attr = Some((
                        k.trim().to_ascii_lowercase(),
                        AttrMatcher::EndsWith(clean_v),
                    ));
                } else if let Some((k, v)) = inner.split_once("*=") {
                    let clean_v = v.trim().trim_matches(['"', '\'']).to_string();
                    attr = Some((
                        k.trim().to_ascii_lowercase(),
                        AttrMatcher::Contains(clean_v),
                    ));
                } else if let Some((k, v)) = inner.split_once('=') {
                    let clean_v = v.trim().trim_matches(['"', '\'']).to_string();
                    attr = Some((k.trim().to_ascii_lowercase(), AttrMatcher::Equals(clean_v)));
                } else if !inner.is_empty() {
                    attr = Some((inner.to_ascii_lowercase(), AttrMatcher::Exists));
                }
                s = s.get(..open).unwrap_or("");
            }
        }

        let mut tag = None;
        let mut id = None;
        let mut classes = Vec::new();
        let mut cur = String::new();
        let mut mode = 't'; // 't' tag, '#' id, '.' class

        let flush = |mode: char,
                     cur: &mut String,
                     tag: &mut Option<String>,
                     id: &mut Option<String>,
                     classes: &mut Vec<String>| {
            if cur.is_empty() {
                return;
            }
            let val = std::mem::take(cur);
            match mode {
                't' if val != "*" => *tag = Some(val.to_ascii_lowercase()),
                '#' => *id = Some(val),
                '.' => classes.push(val),
                _ => {}
            }
        };

        for ch in s.chars() {
            if ch == '#' || ch == '.' {
                flush(mode, &mut cur, &mut tag, &mut id, &mut classes);
                mode = ch;
            } else {
                cur.push(ch);
            }
        }
        flush(mode, &mut cur, &mut tag, &mut id, &mut classes);

        Self {
            tag,
            id,
            classes,
            attr,
            pseudo,
        }
    }

    fn matches(&self, node: &HtmlNode, elem_idx_1based: usize, sibling_elem_count: usize) -> bool {
        if let Some(ref t) = self.tag {
            if &node.tag != t {
                return false;
            }
        }
        if let Some(ref id) = self.id {
            if node.attrs.get("id") != Some(id) {
                return false;
            }
        }
        if !self.classes.is_empty() {
            let node_classes: Vec<&str> = node
                .attrs
                .get("class")
                .map(|c| c.split_whitespace().collect())
                .unwrap_or_default();
            for req in &self.classes {
                if !node_classes.contains(&req.as_str()) {
                    return false;
                }
            }
        }
        if let Some((ref ak, ref matcher)) = self.attr {
            match node.attrs.get(ak) {
                None => return false,
                Some(actual) => match matcher {
                    AttrMatcher::Exists => {}
                    AttrMatcher::Equals(exp) => {
                        if actual != exp {
                            return false;
                        }
                    }
                    AttrMatcher::StartsWith(exp) => {
                        if !actual.starts_with(exp.as_str()) {
                            return false;
                        }
                    }
                    AttrMatcher::EndsWith(exp) => {
                        if !actual.ends_with(exp.as_str()) {
                            return false;
                        }
                    }
                    AttrMatcher::Contains(exp) => {
                        if !actual.contains(exp.as_str()) {
                            return false;
                        }
                    }
                },
            }
        }
        if let Some(ref p) = self.pseudo {
            match p {
                ChildPseudo::First => {
                    if elem_idx_1based != 1 {
                        return false;
                    }
                }
                ChildPseudo::Last => {
                    if elem_idx_1based != sibling_elem_count {
                        return false;
                    }
                }
                ChildPseudo::Nth(n) => {
                    if elem_idx_1based != *n {
                        return false;
                    }
                }
            }
        }
        true
    }
}

fn select_html<'a>(root: &'a HtmlNode, selector: &str) -> Vec<&'a HtmlNode> {
    let mut results = Vec::new();
    for group in selector.split(',') {
        let tokens: Vec<&str> = group.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        // Parse sequence of (direct_child_only, SimpleSelector)
        let mut steps: Vec<(bool, SimpleSelector)> = Vec::new();
        let mut next_direct = false;
        for tok in tokens {
            if tok == ">" {
                next_direct = true;
            } else {
                steps.push((next_direct, SimpleSelector::parse(tok)));
                next_direct = false;
            }
        }
        let mut current: Vec<&HtmlNode> = vec![root];
        for (direct, sel) in steps {
            let mut next_nodes = Vec::new();
            for parent in current {
                if direct {
                    let elem_children: Vec<&HtmlNode> = parent
                        .children
                        .iter()
                        .filter_map(|c| match c {
                            HtmlChild::Elem(e) => Some(e),
                            HtmlChild::Text(_) => None,
                        })
                        .collect();
                    let total = elem_children.len();
                    for (idx, e) in elem_children.into_iter().enumerate() {
                        if sel.matches(e, idx + 1, total) {
                            next_nodes.push(e);
                        }
                    }
                } else {
                    collect_descendants(parent, &sel, &mut next_nodes);
                }
            }
            current = next_nodes;
        }
        results.extend(current);
    }
    results
}

fn collect_descendants<'a>(node: &'a HtmlNode, sel: &SimpleSelector, out: &mut Vec<&'a HtmlNode>) {
    let elem_children: Vec<&HtmlNode> = node
        .children
        .iter()
        .filter_map(|c| match c {
            HtmlChild::Elem(e) => Some(e),
            HtmlChild::Text(_) => None,
        })
        .collect();
    let total = elem_children.len();
    for (idx, e) in elem_children.into_iter().enumerate() {
        if sel.matches(e, idx + 1, total) {
            out.push(e);
        }
        collect_descendants(e, sel, out);
    }
}

fn prune_skipped_selectors(node: &HtmlNode, skip_selectors: &[SimpleSelector]) -> HtmlNode {
    let mut kept_children = Vec::new();
    let elem_count = node
        .children
        .iter()
        .filter(|c| matches!(c, HtmlChild::Elem(_)))
        .count();
    let mut elem_idx = 0usize;
    for ch in &node.children {
        match ch {
            HtmlChild::Text(t) => kept_children.push(HtmlChild::Text(t.clone())),
            HtmlChild::Elem(e) => {
                elem_idx += 1;
                if skip_selectors
                    .iter()
                    .any(|s| s.matches(e, elem_idx, elem_count))
                {
                    continue;
                }
                kept_children.push(HtmlChild::Elem(prune_skipped_selectors(e, skip_selectors)));
            }
        }
    }
    HtmlNode {
        tag: node.tag.clone(),
        attrs: node.attrs.clone(),
        children: kept_children,
    }
}

pub fn exec_html(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let operation = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("extractHtmlContent");

    if operation == "convertToHtmlTable" {
        let mut headers = BTreeSet::new();
        for item in items {
            if let Some(obj) = item.as_object() {
                for k in obj.keys() {
                    headers.insert(k.clone());
                }
            }
        }
        let cols: Vec<String> = headers.into_iter().collect();
        let mut html = String::from("<table><thead><tr>");
        for c in &cols {
            html.push_str(&format!("<th>{}</th>", escape_xml(c)));
        }
        html.push_str("</tr></thead><tbody>");
        for item in items {
            html.push_str("<tr>");
            for c in &cols {
                let v = item.get(c).map(value_to_string).unwrap_or_default();
                html.push_str(&format!("<td>{}</td>", escape_xml(&v)));
            }
            html.push_str("</tr>");
        }
        html.push_str("</tbody></table>");
        let mut out_obj = Map::new();
        out_obj.insert("table".into(), Value::String(html));
        return Ok(NodeExecOutcome::single(vec![Value::Object(out_obj)]));
    }

    if operation == "generateHtmlTemplate" {
        let mut out = Vec::with_capacity(items.len());
        let raw_tpl = params.get("html").unwrap_or(&Value::Null);
        for (idx, item) in items.iter().enumerate() {
            let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
            let rendered = value_to_string(&evaluate_value(raw_tpl, &ctx)?);
            let mut m = Map::new();
            m.insert("html".into(), Value::String(rendered));
            out.push(Value::Object(m));
        }
        return Ok(NodeExecOutcome::single(out));
    }

    // extractHtmlContent
    let prop = params
        .get("dataPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let trim_default = params
        .get("options")
        .and_then(|o| o.get("trimValues"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let extractions = params
        .get("extractionValues")
        .and_then(|e| e.get("values"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let html_str = get_dot_path(item, prop)
            .or_else(|| item.get("html"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let dom = parse_html_dom(html_str);
        let mut extracted = Map::new();
        for rule in &extractions {
            let key = rule.get("key").and_then(Value::as_str).unwrap_or("");
            let selector = rule
                .get("cssSelector")
                .and_then(Value::as_str)
                .unwrap_or("");
            if key.is_empty() || selector.is_empty() {
                continue;
            }
            let return_val = rule
                .get("returnValue")
                .and_then(Value::as_str)
                .unwrap_or("text");
            let attr_name = rule
                .get("attribute")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let return_array = rule
                .get("returnArray")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let skip_raw = rule
                .get("skipSelectors")
                .and_then(Value::as_str)
                .unwrap_or("");
            let skip_sels: Vec<SimpleSelector> = skip_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(SimpleSelector::parse)
                .collect();

            let matched = select_html(&dom, selector);
            let values: Vec<String> = matched
                .into_iter()
                .map(|el| {
                    let pruned;
                    let target = if skip_sels.is_empty() {
                        el
                    } else {
                        pruned = prune_skipped_selectors(el, &skip_sels);
                        &pruned
                    };
                    let raw = match return_val {
                        "html" => target.inner_html(),
                        "attribute" => target.attrs.get(&attr_name).cloned().unwrap_or_default(),
                        "value" => target.attrs.get("value").cloned().unwrap_or_default(),
                        _ => target.inner_text(),
                    };
                    if trim_default {
                        raw.trim().to_string()
                    } else {
                        raw
                    }
                })
                .collect();

            if return_array {
                extracted.insert(
                    key.to_string(),
                    Value::Array(values.into_iter().map(Value::String).collect()),
                );
            } else {
                extracted.insert(
                    key.to_string(),
                    Value::String(values.into_iter().next().unwrap_or_default()),
                );
            }
        }
        out.push(Value::Object(extracted));
    }

    Ok(NodeExecOutcome::single(out))
}

// ============================================================================
// 6. XML Node (JSON <-> XML)
// ============================================================================

pub fn exec_xml(node: &WorkflowNode, items: &[Value]) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("xmlToJson");
    let data_prop = params
        .get("dataPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");

    let mut out = Vec::with_capacity(items.len());
    if mode == "jsonToXml" {
        let root_name = params
            .get("options")
            .and_then(|o| o.get("rootName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let headless = params
            .get("options")
            .and_then(|o| o.get("headless"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        for item in items {
            let mut xml = String::new();
            if !headless {
                xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
            }
            if let Some(rn) = root_name {
                write_xml_element(&mut xml, rn, item);
            } else if let Some(obj) = item.as_object() {
                if obj.len() == 1 {
                    if let Some((k, v)) = obj.iter().next() {
                        write_xml_element(&mut xml, k, v);
                    }
                } else {
                    write_xml_element(&mut xml, "root", item);
                }
            } else {
                write_xml_element(&mut xml, "root", item);
            }
            let mut m = Map::new();
            m.insert(data_prop.to_string(), Value::String(xml));
            out.push(Value::Object(m));
        }
    } else {
        // xmlToJson
        for item in items {
            let xml_str = get_dot_path(item, data_prop)
                .or_else(|| item.get("xml"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let parsed =
                parse_xml_to_json(xml_str).map_err(|msg| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: msg,
                })?;
            out.push(parsed);
        }
    }

    Ok(NodeExecOutcome::single(out))
}

fn write_xml_element(out: &mut String, tag: &str, val: &Value) {
    match val {
        Value::Array(arr) => {
            for elem in arr {
                write_xml_element(out, tag, elem);
            }
        }
        Value::Object(map) => {
            out.push('<');
            out.push_str(tag);
            if let Some(Value::Object(attrs)) = map.get("$") {
                for (ak, av) in attrs {
                    out.push(' ');
                    out.push_str(ak);
                    out.push_str("=\"");
                    out.push_str(&escape_xml(&value_to_string(av)));
                    out.push('"');
                }
            }
            out.push('>');
            if let Some(text) = map.get("_") {
                out.push_str(&escape_xml(&value_to_string(text)));
            }
            for (k, v) in map {
                if k == "$" || k == "_" {
                    continue;
                }
                write_xml_element(out, k, v);
            }
            out.push_str("</");
            out.push_str(tag);
            out.push('>');
        }
        Value::Null => {
            out.push('<');
            out.push_str(tag);
            out.push_str("/>");
        }
        primitive => {
            out.push('<');
            out.push_str(tag);
            out.push('>');
            out.push_str(&escape_xml(&value_to_string(primitive)));
            out.push_str("</");
            out.push_str(tag);
            out.push('>');
        }
    }
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[derive(Debug)]
struct XmlElem {
    tag: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<XmlElem>,
}

impl XmlElem {
    fn to_json(&self) -> Value {
        let trimmed_text = self.text.trim();
        if self.children.is_empty() && self.attrs.is_empty() {
            return Value::String(trimmed_text.to_string());
        }
        let mut obj = Map::new();
        if !self.attrs.is_empty() {
            let mut amap = Map::new();
            for (k, v) in &self.attrs {
                amap.insert(k.clone(), Value::String(v.clone()));
            }
            obj.insert("$".into(), Value::Object(amap));
        }
        if !trimmed_text.is_empty() {
            obj.insert("_".into(), Value::String(trimmed_text.to_string()));
        }
        for child in &self.children {
            let child_val = child.to_json();
            match obj.get_mut(&child.tag) {
                Some(Value::Array(arr)) => arr.push(child_val),
                Some(existing) => {
                    let prev = existing.take();
                    *existing = Value::Array(vec![prev, child_val]);
                }
                None => {
                    obj.insert(child.tag.clone(), child_val);
                }
            }
        }
        Value::Object(obj)
    }
}

fn parse_xml_to_json(xml: &str) -> Result<Value, String> {
    let mut pos = 0usize;
    let mut stack: Vec<XmlElem> = Vec::new();
    let mut roots: Vec<XmlElem> = Vec::new();

    while pos < xml.len() {
        let rest = xml.get(pos..).unwrap_or("");
        if let Some(lt) = rest.find('<') {
            if lt > 0 {
                let text = decode_xml_entities(rest.get(..lt).unwrap_or(""));
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&text);
                }
                pos += lt;
            }
            let tag_rest = xml.get(pos..).unwrap_or("");
            if tag_rest.starts_with("<![CDATA[") {
                if let Some(end) = tag_rest.find("]]>") {
                    let cdata = tag_rest.get(9..end).unwrap_or("");
                    if let Some(top) = stack.last_mut() {
                        top.text.push_str(cdata);
                    }
                    pos += end + 3;
                    continue;
                } else {
                    return Err("unterminated CDATA section".into());
                }
            }
            if tag_rest.starts_with("<!--") {
                if let Some(end) = tag_rest.find("-->") {
                    pos += end + 3;
                    continue;
                } else {
                    return Err("unterminated XML comment".into());
                }
            }
            if tag_rest.starts_with("<?") || tag_rest.starts_with("<!") {
                if let Some(end) = tag_rest.find('>') {
                    pos += end + 1;
                    continue;
                } else {
                    return Err("unterminated XML declaration".into());
                }
            }
            let Some(gt) = find_tag_end(tag_rest) else {
                return Err("unterminated XML tag".into());
            };
            let inside = tag_rest.get(1..gt).unwrap_or("").trim();
            pos += gt + 1;

            if let Some(close_name) = inside.strip_prefix('/') {
                let close_tag = close_name.trim();
                let popped = stack
                    .pop()
                    .ok_or_else(|| format!("unexpected closing tag </{close_tag}>"))?;
                if popped.tag != close_tag {
                    return Err(format!(
                        "mismatched XML tag: expected </{}>, got </{close_tag}>",
                        popped.tag
                    ));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(popped);
                } else {
                    roots.push(popped);
                }
            } else {
                let self_closing = inside.ends_with('/');
                let clean = inside.trim_end_matches('/').trim();
                let (tag, attrs) = parse_tag_and_attrs(clean);
                let elem = XmlElem {
                    tag,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if self_closing {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(elem);
                    } else {
                        roots.push(elem);
                    }
                } else {
                    stack.push(elem);
                }
            }
        } else {
            break;
        }
    }

    if !stack.is_empty() {
        return Err("unclosed XML element".into());
    }

    let mut out = Map::new();
    for root in roots {
        out.insert(root.tag.clone(), root.to_json());
    }
    Ok(Value::Object(out))
}

// ============================================================================
// 7. SpreadsheetFile / ExtractFromFile / ConvertToFile (RFC 4180 CSV)
// ============================================================================

pub fn exec_csv_node(
    node: &WorkflowNode,
    items: &[Value],
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let default_op = if matches!(
        node.node_type.as_str(),
        "n8n-nodes-base.convertToFile" | "n8n-nodes-base.extractFromFile"
    ) {
        "csv"
    } else {
        "fromFile"
    };
    let op = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or(default_op);

    let delimiter = params
        .get("options")
        .and_then(|o| o.get("delimiter"))
        .or_else(|| params.get("delimiter"))
        .and_then(Value::as_str)
        .and_then(|s| s.chars().next())
        .unwrap_or(',');
    let header_row = params
        .get("options")
        .and_then(|o| o.get("headerRow"))
        .or_else(|| params.get("headerRow"))
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let is_write = (node.node_type == "n8n-nodes-base.spreadsheetFile"
        && matches!(op, "toFile" | "write"))
        || node.node_type == "n8n-nodes-base.convertToFile";

    if is_write {
        let dest_prop = params
            .get("binaryPropertyName")
            .or_else(|| params.get("dataPropertyName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("data");
        if op == "toJson" {
            let mut m = Map::new();
            m.insert(
                dest_prop.to_string(),
                Value::String(serde_json::to_string(items).unwrap_or_default()),
            );
            return Ok(NodeExecOutcome::single(vec![Value::Object(m)]));
        }
        let csv_text = stringify_csv(items, delimiter, header_row);
        let mut m = Map::new();
        m.insert(dest_prop.to_string(), Value::String(csv_text));
        return Ok(NodeExecOutcome::single(vec![Value::Object(m)]));
    }

    // Read / Extract mode (CSV -> items)
    let src_prop = params
        .get("binaryPropertyName")
        .or_else(|| params.get("dataPropertyName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");

    let mut out = Vec::new();
    for item in items {
        let decoded_binary = item
            .get("binary")
            .and_then(|b| b.get(src_prop))
            .and_then(|e| e.get("data"))
            .and_then(Value::as_str)
            .and_then(|b64| {
                base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .ok()
            })
            .map(|bytes| String::from_utf8_lossy(&bytes).to_string());
        let raw_text_owned = decoded_binary.unwrap_or_else(|| {
            get_dot_path(item, src_prop)
                .or_else(|| item.get("csv"))
                .or_else(|| item.get("data"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        });
        let raw_text = raw_text_owned.as_str();
        if op == "fromJson" {
            let parsed: Value =
                serde_json::from_str(raw_text).map_err(|e| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("invalid JSON file content: {e}"),
                })?;
            match parsed {
                Value::Array(arr) => out.extend(arr),
                other => out.push(other),
            }
            continue;
        }
        if op == "fromNdjson" || op == "ndjson" {
            for line in raw_text.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let parsed: Value =
                    serde_json::from_str(t).map_err(|e| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid NDJSON line: {e}"),
                    })?;
                out.push(parsed);
            }
            continue;
        }
        if op == "text" {
            let mut m = Map::new();
            m.insert("data".to_string(), Value::String(raw_text.to_string()));
            out.push(Value::Object(m));
            continue;
        }
        let rows = parse_csv(raw_text, delimiter);
        if rows.is_empty() {
            continue;
        }
        if header_row {
            let headers = rows.first().cloned().unwrap_or_default();
            for row in rows.into_iter().skip(1) {
                if row.len() == 1 && row.first().is_some_and(String::is_empty) {
                    continue;
                }
                let mut m = Map::new();
                for (i, h) in headers.iter().enumerate() {
                    let cell = row.get(i).cloned().unwrap_or_default();
                    m.insert(h.clone(), Value::String(cell));
                }
                out.push(Value::Object(m));
                if out.len() > max_items {
                    return Err(EngineError::MaxItemsExceeded {
                        max_items,
                        actual_items: out.len(),
                        node: node.name.clone(),
                    });
                }
            }
        } else {
            for row in rows {
                let mut m = Map::new();
                for (i, cell) in row.into_iter().enumerate() {
                    m.insert(format!("col_{i}"), Value::String(cell));
                }
                out.push(Value::Object(m));
                if out.len() > max_items {
                    return Err(EngineError::MaxItemsExceeded {
                        max_items,
                        actual_items: out.len(),
                        node: node.name.clone(),
                    });
                }
            }
        }
    }

    Ok(NodeExecOutcome::single(out))
}

/// RFC 4180 CSV parser supporting quoted fields, embedded commas/newlines, and `""` escapes.
pub fn parse_csv(input: &str, delimiter: char) -> Vec<Vec<String>> {
    let chars: Vec<char> = input.chars().collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = match chars.get(i) {
            Some(&c) => c,
            None => break,
        };
        if in_quotes {
            if ch == '"' {
                if chars.get(i + 1) == Some(&'"') {
                    field.push('"');
                    i += 2;
                } else {
                    in_quotes = false;
                    i += 1;
                }
            } else {
                field.push(ch);
                i += 1;
            }
        } else if ch == '"' && field.is_empty() {
            in_quotes = true;
            i += 1;
        } else if ch == delimiter {
            row.push(std::mem::take(&mut field));
            i += 1;
        } else if ch == '\r' {
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
            if chars.get(i + 1) == Some(&'\n') {
                i += 2;
            } else {
                i += 1;
            }
        } else if ch == '\n' {
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
            i += 1;
        } else {
            field.push(ch);
            i += 1;
        }
    }

    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// Deterministic RFC 4180 CSV serializer.
pub fn stringify_csv(items: &[Value], delimiter: char, header_row: bool) -> String {
    let mut header_set = BTreeSet::new();
    for item in items {
        if let Some(obj) = item.as_object() {
            for k in obj.keys() {
                header_set.insert(k.clone());
            }
        }
    }
    let headers: Vec<String> = header_set.into_iter().collect();
    let mut lines = Vec::new();
    if header_row && !headers.is_empty() {
        lines.push(
            headers
                .iter()
                .map(|h| escape_csv_cell(h, delimiter))
                .collect::<Vec<_>>()
                .join(&delimiter.to_string()),
        );
    }
    for item in items {
        let cells: Vec<String> = headers
            .iter()
            .map(|h| {
                let raw = item.get(h).map(value_to_string).unwrap_or_default();
                escape_csv_cell(&raw, delimiter)
            })
            .collect();
        lines.push(cells.join(&delimiter.to_string()));
    }
    lines.join("\n")
}

fn escape_csv_cell(cell: &str, delimiter: char) -> String {
    if cell.contains(delimiter) || cell.contains('"') || cell.contains('\n') || cell.contains('\r')
    {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell.to_string()
    }
}

// ============================================================================
// 8. Wait Node (Deterministic Timer & Resume-Webhook Token)
// ============================================================================

/// Generates a deterministic 24-character hex resume-webhook token for a Wait node.
pub fn compute_wait_resume_token(execution_id: &str, node_name: &str, suffix: &str) -> String {
    let mut h = Sha256::new();
    h.update(execution_id.as_bytes());
    h.update(b":");
    h.update(node_name.as_bytes());
    h.update(b":");
    h.update(suffix.as_bytes());
    let digest = hex::encode(h.finalize());
    digest.get(..24).unwrap_or(&digest).to_string()
}

pub fn exec_wait(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    resume_token: Option<&str>,
    resume_payload: Option<&Value>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let empty = Value::Null;
    let ctx = ExprContext::new(
        items.first().unwrap_or(&empty),
        items,
        0,
        node_outputs,
        meta,
    );

    let resume_mode = params
        .get("resume")
        .and_then(Value::as_str)
        .unwrap_or("timeInterval");

    if resume_mode == "webhook" {
        let exec_id = meta
            .map(|m| m.execution_id.as_str())
            .unwrap_or("exec-local");
        let wf_id = meta.map(|m| m.workflow_id.as_str()).unwrap_or("");
        let suffix = params
            .get("options")
            .and_then(|o| o.get("webhookSuffix"))
            .or_else(|| params.get("webhookSuffix"))
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .unwrap_or_default();
        let expected_token = params
            .get("resumeToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| compute_wait_resume_token(exec_id, &node.name, &suffix));

        if let Some(supplied) = resume_token {
            if !crate::nodes_pass3::constant_time_eq(
                supplied.trim().as_bytes(),
                expected_token.as_bytes(),
            ) {
                return Err(EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: "invalid wait resume-webhook token".into(),
                });
            }
            let payload_val = resume_payload.cloned().unwrap_or(Value::Object(Map::new()));
            let out_items: Vec<Value> = if items.is_empty() {
                vec![payload_val]
            } else {
                items
                    .iter()
                    .map(|it| {
                        let mut obj = it.as_object().cloned().unwrap_or_default();
                        obj.insert(
                            "resumeToken".to_string(),
                            Value::String(expected_token.clone()),
                        );
                        obj.insert("webhookData".to_string(), payload_val.clone());
                        if let Some(pmap) = payload_val.as_object() {
                            for (k, v) in pmap {
                                if !obj.contains_key(k) {
                                    obj.insert(k.clone(), v.clone());
                                }
                            }
                        }
                        Value::Object(obj)
                    })
                    .collect()
            };
            return Ok(NodeExecOutcome::single(out_items));
        }

        let resume_url = if suffix.is_empty() {
            format!("/webhook-waiting/{expected_token}")
        } else {
            format!(
                "/webhook-waiting/{expected_token}/{}",
                suffix.trim_matches('/')
            )
        };
        let mut out_obj = Map::new();
        out_obj.insert("waiting".to_string(), Value::Bool(true));
        out_obj.insert(
            "resumeToken".to_string(),
            Value::String(expected_token.clone()),
        );
        out_obj.insert("resumeUrl".to_string(), Value::String(resume_url.clone()));
        let mut outcome = NodeExecOutcome::single(vec![Value::Object(out_obj)]);
        outcome.pending_resume = Some(WaitResumeToken {
            token: expected_token,
            resume_url,
            node_name: node.name.clone(),
            execution_id: exec_id.to_string(),
            workflow_id: wf_id.to_string(),
            resume_mode: "webhook".to_string(),
            paused_items: items.to_vec(),
        });
        return Ok(outcome);
    }

    let amount = params
        .get("amount")
        .map(|v| evaluate_value(v, &ctx))
        .transpose()?
        .map(|v| value_to_f64(&v).max(0.0))
        .unwrap_or(0.0);
    let unit = params
        .get("unit")
        .and_then(Value::as_str)
        .unwrap_or("seconds");

    let millis = match unit {
        "milliseconds" | "ms" => amount as u64,
        "seconds" => (amount * 1000.0) as u64,
        "minutes" => (amount * 60_000.0) as u64,
        "hours" => (amount * 3_600_000.0) as u64,
        _ => (amount * 1000.0) as u64,
    };

    let deterministic_skip = params
        .get("deterministic")
        .or_else(|| params.get("options").and_then(|o| o.get("deterministic")))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // Safety cap at 5 seconds in synchronous execution unless deterministic dry-wait is enabled
    let capped_ms = millis.min(5_000);
    if capped_ms > 0 && !deterministic_skip {
        std::thread::sleep(std::time::Duration::from_millis(capped_ms));
    }

    Ok(NodeExecOutcome::single(items.to_vec()))
}

// ============================================================================
// 9. CompareDatasets Node (4 outputs: inAOnly / same / different / inBOnly)
// ============================================================================

pub fn exec_compare_datasets(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let input_a = inputs.get(&0).map(Vec::as_slice).unwrap_or(&[]);
    let input_b = inputs.get(&1).map(Vec::as_slice).unwrap_or(&[]);

    let mut pairs: Vec<(String, String)> = Vec::new();
    if let Some(arr) = params
        .get("mergeByFields")
        .and_then(|m| m.get("values"))
        .and_then(Value::as_array)
    {
        for entry in arr {
            let f1 = entry
                .get("field1")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let f2 = entry
                .get("field2")
                .and_then(Value::as_str)
                .unwrap_or(f1)
                .trim();
            if !f1.is_empty() && !f2.is_empty() {
                pairs.push((f1.to_string(), f2.to_string()));
            }
        }
    }

    let skip_fields: BTreeSet<String> = params
        .get("options")
        .and_then(|o| o.get("skipFields"))
        .and_then(Value::as_str)
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let fuzzy_compare = params
        .get("options")
        .and_then(|o| o.get("fuzzyCompare"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let resolve = params
        .get("resolve")
        .and_then(Value::as_str)
        .unwrap_or("includeBoth");
    let prefer_when_mix = params
        .get("preferWhenMix")
        .and_then(Value::as_str)
        .unwrap_or("input1");

    let mut in_a_only = Vec::new();
    let mut same = Vec::new();
    let mut different = Vec::new();
    let mut in_b_only = Vec::new();
    let mut matched_b = vec![false; input_b.len()];

    for item_a in input_a {
        let mut found_match = None;
        for (j, item_b) in input_b.iter().enumerate() {
            if matched_b.get(j).copied().unwrap_or(false) {
                continue;
            }
            if compare_keys_match(item_a, item_b, &pairs, fuzzy_compare) {
                found_match = Some((j, item_b));
                break;
            }
        }

        match found_match {
            None => in_a_only.push(item_a.clone()),
            Some((j, item_b)) => {
                if let Some(slot) = matched_b.get_mut(j) {
                    *slot = true;
                }
                if datasets_equal(item_a, item_b, &skip_fields, fuzzy_compare) {
                    same.push(item_a.clone());
                } else {
                    let resolved = match resolve {
                        "preferInput1" => item_a.clone(),
                        "preferInput2" => item_b.clone(),
                        "mix" => {
                            let mut merged = Map::new();
                            let (first, second) = if prefer_when_mix == "input2" {
                                (item_a, item_b)
                            } else {
                                (item_b, item_a)
                            };
                            if let Some(m) = first.as_object() {
                                for (k, v) in m {
                                    merged.insert(k.clone(), v.clone());
                                }
                            }
                            if let Some(m) = second.as_object() {
                                for (k, v) in m {
                                    merged.insert(k.clone(), v.clone());
                                }
                            }
                            Value::Object(merged)
                        }
                        _ => {
                            let mut diff_obj = Map::new();
                            diff_obj.insert(
                                "different".into(),
                                build_diff_map(item_a, item_b, &skip_fields, fuzzy_compare),
                            );
                            diff_obj.insert("inputA".into(), item_a.clone());
                            diff_obj.insert("inputB".into(), item_b.clone());
                            Value::Object(diff_obj)
                        }
                    };
                    different.push(resolved);
                }
            }
        }
    }

    for (j, item_b) in input_b.iter().enumerate() {
        if !matched_b.get(j).copied().unwrap_or(false) {
            in_b_only.push(item_b.clone());
        }
    }

    // n8n CompareDatasets output branches: 0=inAOnly, 1=same, 2=different, 3=inBOnly
    Ok(NodeExecOutcome::branches(vec![
        in_a_only, same, different, in_b_only,
    ]))
}

fn values_equal_mode(a: &Value, b: &Value, fuzzy: bool) -> bool {
    if a == b {
        return true;
    }
    if !fuzzy {
        return false;
    }
    match (a, b) {
        (Value::Number(na), Value::String(sb)) => sb
            .trim()
            .parse::<f64>()
            .ok()
            .zip(na.as_f64())
            .is_some_and(|(fb, fa)| (fa - fb).abs() < f64::EPSILON),
        (Value::String(sa), Value::Number(nb)) => sa
            .trim()
            .parse::<f64>()
            .ok()
            .zip(nb.as_f64())
            .is_some_and(|(fa, fb)| (fa - fb).abs() < f64::EPSILON),
        (Value::Bool(ba), Value::String(sb)) => sb.trim().eq_ignore_ascii_case(&ba.to_string()),
        (Value::String(sa), Value::Bool(bb)) => sa.trim().eq_ignore_ascii_case(&bb.to_string()),
        _ => false,
    }
}

fn compare_keys_match(a: &Value, b: &Value, pairs: &[(String, String)], fuzzy: bool) -> bool {
    if pairs.is_empty() {
        return values_equal_mode(a, b, fuzzy);
    }
    pairs.iter().all(
        |(f1, f2)| match (get_dot_path(a, f1), get_dot_path(b, f2)) {
            (Some(v1), Some(v2)) => {
                !v1.is_null() && !v2.is_null() && values_equal_mode(v1, v2, fuzzy)
            }
            _ => false,
        },
    )
}

fn datasets_equal(a: &Value, b: &Value, skip: &BTreeSet<String>, fuzzy: bool) -> bool {
    match (a.as_object(), b.as_object()) {
        (Some(ma), Some(mb)) => {
            let keys_a: BTreeSet<&String> = ma.keys().filter(|k| !skip.contains(*k)).collect();
            let keys_b: BTreeSet<&String> = mb.keys().filter(|k| !skip.contains(*k)).collect();
            if keys_a != keys_b {
                return false;
            }
            keys_a.into_iter().all(|k| match (ma.get(k), mb.get(k)) {
                (Some(va), Some(vb)) => values_equal_mode(va, vb, fuzzy),
                _ => false,
            })
        }
        _ => values_equal_mode(a, b, fuzzy),
    }
}

fn build_diff_map(a: &Value, b: &Value, skip: &BTreeSet<String>, fuzzy: bool) -> Value {
    let mut diff = Map::new();
    let ma = a.as_object();
    let mb = b.as_object();
    let mut all_keys = BTreeSet::new();
    if let Some(m) = ma {
        for k in m.keys() {
            if !skip.contains(k) {
                all_keys.insert(k.clone());
            }
        }
    }
    if let Some(m) = mb {
        for k in m.keys() {
            if !skip.contains(k) {
                all_keys.insert(k.clone());
            }
        }
    }
    for k in all_keys {
        let va = ma.and_then(|m| m.get(&k)).cloned().unwrap_or(Value::Null);
        let vb = mb.and_then(|m| m.get(&k)).cloned().unwrap_or(Value::Null);
        if !values_equal_mode(&va, &vb, fuzzy) {
            let mut entry = Map::new();
            entry.insert("inputA".into(), va);
            entry.insert("inputB".into(), vb);
            diff.insert(k, Value::Object(entry));
        }
    }
    Value::Object(diff)
}
