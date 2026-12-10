use crate::aws_sigv4::{aws_uri_encode, sign_aws_v4, SigV4Request};
use crate::error::EngineError;
use crate::expr::{evaluate_value, value_to_string, ExprContext, ExprRuntimeMeta};
use crate::http_client::{
    execute_http_request_bytes_with_policy, execute_http_request_with_policy, percent_encode,
    HttpRequestSpec, HttpSecurityPolicy, RecordedHttpRequest,
};
use crate::nodes::NodeExecOutcome;
use crate::nodes_pass3::{make_binary_entry, read_binary_entry};
use crate::redis_resp::{RedisClient, RedisConfig, RespValue};
use crate::storage::{redact_credential_secrets, redact_secrets_in_value, CredentialRecord};
use crate::workflow::{OnErrorMode, WorkflowNode};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Number, Value};
use sha2::Sha256;
use std::collections::BTreeMap;

/// Default Stripe webhook timestamp replay tolerance (300 seconds = 5 minutes).
pub const DEFAULT_STRIPE_TOLERANCE_SECONDS: u64 = 300;

/// Verified metadata extracted from a `Stripe-Signature` webhook header.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeSignatureInfo {
    pub timestamp: i64,
    pub age_seconds: i64,
    pub scheme: String,
}

fn find_cred<'a>(
    node: &WorkflowNode,
    credentials: &'a BTreeMap<String, CredentialRecord>,
    preferred_types: &[&str],
) -> Option<&'a CredentialRecord> {
    let cred_obj = node.credentials.as_ref()?.as_object()?;
    for pref in preferred_types {
        if let Some(ref_val) = cred_obj.get(*pref) {
            let id = ref_val.get("id").and_then(Value::as_str);
            let name = ref_val.get("name").and_then(Value::as_str);
            if let Some(c) = id
                .and_then(|k| credentials.get(k))
                .or_else(|| name.and_then(|n| credentials.get(n)))
            {
                return Some(c);
            }
        }
    }
    for ref_val in cred_obj.values() {
        let id = ref_val.get("id").and_then(Value::as_str);
        let name = ref_val.get("name").and_then(Value::as_str);
        if let Some(c) = id
            .and_then(|k| credentials.get(k))
            .or_else(|| name.and_then(|n| credentials.get(n)))
        {
            return Some(c);
        }
    }
    None
}

fn eval_param_str(params: &Value, keys: &[&str], ctx: &ExprContext<'_>) -> String {
    for &k in keys {
        if let Some(v) = params.get(k) {
            if let Ok(ev) = evaluate_value(v, ctx) {
                if !ev.is_null() {
                    let s = value_to_string(&ev);
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
        }
    }
    String::new()
}

fn eval_param_val(params: &Value, keys: &[&str], ctx: &ExprContext<'_>) -> Option<Value> {
    for &k in keys {
        if let Some(v) = params.get(k) {
            if let Ok(ev) = evaluate_value(v, ctx) {
                if !ev.is_null() {
                    return Some(ev);
                }
            }
        }
    }
    None
}

fn redacted_headers(
    headers: &BTreeMap<String, String>,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let safe_v = redact_credential_secrets(v, credentials);
        out.insert(k.clone(), safe_v);
    }
    out
}

fn handle_node_item_error(
    node: &WorkflowNode,
    item_idx: usize,
    err: EngineError,
    credentials: &BTreeMap<String, CredentialRecord>,
    regular_out: &mut Vec<Value>,
    error_out: &mut Vec<Value>,
    captured_errors: &mut Vec<(Option<usize>, String)>,
) -> Result<(), EngineError> {
    if matches!(
        err,
        EngineError::SsrfBlocked { .. } | EngineError::HttpResponseLimitExceeded { .. }
    ) {
        return Err(err);
    }
    let safe_msg = redact_credential_secrets(&err.to_string(), credentials);
    match node.effective_on_error() {
        OnErrorMode::StopWorkflow => Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: safe_msg,
        }),
        OnErrorMode::ContinueRegularOutput => {
            captured_errors.push((Some(item_idx), safe_msg.clone()));
            regular_out.push(json!({"error": safe_msg}));
            Ok(())
        }
        OnErrorMode::ContinueErrorOutput => {
            captured_errors.push((Some(item_idx), safe_msg.clone()));
            error_out.push(json!({"error": safe_msg}));
            Ok(())
        }
    }
}

fn finalize_outcome(
    node: &WorkflowNode,
    regular_out: Vec<Value>,
    error_out: Vec<Value>,
    captured_errors: Vec<(Option<usize>, String)>,
    http_requests: Vec<RecordedHttpRequest>,
) -> NodeExecOutcome {
    let outputs = if node.effective_on_error() == OnErrorMode::ContinueErrorOutput {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };
    NodeExecOutcome {
        outputs,
        errors: captured_errors,
        http_requests,
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    }
}

// ============================================================================
// 1. AWS S3 Node (`n8n-nodes-base.awsS3`) with Genuine AWS SigV4
// ============================================================================

fn extract_host_from_http_url(url: &str) -> String {
    let rest = url
        .trim()
        .strip_prefix("http://")
        .or_else(|| url.trim().strip_prefix("https://"))
        .unwrap_or(url.trim());
    let authority = rest
        .split(['/', '?'])
        .next()
        .unwrap_or("")
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or_else(|| rest.split(['/', '?']).next().unwrap_or(""));
    authority.to_string()
}

fn parse_s3_list_xml(xml: &str) -> Vec<Value> {
    let mut objects = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let after_start = rest.get(start + "<Contents>".len()..).unwrap_or("");
        let Some(end) = after_start.find("</Contents>") else {
            break;
        };
        let block = after_start.get(..end).unwrap_or("");
        let key = extract_xml_tag(block, "Key").unwrap_or_default();
        let etag = extract_xml_tag(block, "ETag")
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let size = extract_xml_tag(block, "Size")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let last_modified = extract_xml_tag(block, "LastModified").unwrap_or_default();
        let mut obj = Map::new();
        obj.insert("key".to_string(), Value::String(key));
        obj.insert("etag".to_string(), Value::String(etag));
        obj.insert("size".to_string(), Value::Number(Number::from(size)));
        if !last_modified.is_empty() {
            obj.insert("lastModified".to_string(), Value::String(last_modified));
        }
        objects.push(Value::Object(obj));
        rest = after_start.get(end + "</Contents>".len()..).unwrap_or("");
    }
    objects
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let after = xml.get(start + open.len()..)?;
    let end = after.find(&close)?;
    Some(after.get(..end)?.to_string())
}

pub(crate) fn exec_aws_s3(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
    http_policy: &HttpSecurityPolicy,
) -> Result<NodeExecOutcome, EngineError> {
    let cred = find_cred(node, credentials, &["aws", "s3"]);
    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();
    let mut recorded_http = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let params = &node.parameters;

        let op_raw = eval_param_str(params, &["operation"], &ctx);
        let operation = if op_raw.is_empty() {
            "getAll".to_string()
        } else {
            op_raw
        };

        let endpoint = {
            let p = eval_param_str(params, &["endpoint", "customEndpoint", "baseUrl"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| {
                    c.data
                        .get("customEndpoint")
                        .or_else(|| c.data.get("endpoint"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("https://s3.us-east-1.amazonaws.com")
                .to_string()
            }
        };
        let region = {
            let p = eval_param_str(params, &["region"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| c.data.get("region").and_then(Value::as_str))
                    .unwrap_or("us-east-1")
                    .to_string()
            }
        };
        let access_key_id = {
            let p = eval_param_str(params, &["accessKeyId"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| c.data.get("accessKeyId").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string()
            }
        };
        let secret_access_key = {
            let p = eval_param_str(params, &["secretAccessKey"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| c.data.get("secretAccessKey").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string()
            }
        };
        let session_token = {
            let p = eval_param_str(params, &["sessionToken"], &ctx);
            if !p.is_empty() {
                Some(p)
            } else {
                cred.and_then(|c| c.data.get("sessionToken").and_then(Value::as_str))
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            }
        };

        let bucket = eval_param_str(params, &["bucketName", "bucket"], &ctx);
        let key = eval_param_str(params, &["fileKey", "key", "fileName"], &ctx);
        let binary_prop = {
            let p = eval_param_str(params, &["binaryPropertyName"], &ctx);
            if p.is_empty() {
                "data".to_string()
            } else {
                p
            }
        };

        if bucket.is_empty() {
            handle_node_item_error(
                node,
                idx,
                EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: "awsS3 requires 'bucketName' (or 'bucket')".into(),
                },
                credentials,
                &mut regular_out,
                &mut error_out,
                &mut captured_errors,
            )?;
            continue;
        }

        let amz_date = {
            let explicit = eval_param_str(params, &["amzDate"], &ctx);
            if !explicit.is_empty() {
                explicit
            } else {
                ctx.current_time().format("%Y%m%dT%H%M%SZ").to_string()
            }
        };

        let base = endpoint.trim_end_matches('/');
        let host_hdr = extract_host_from_http_url(base);

        let (method, canonical_uri, query_vec, payload_bytes, content_type_opt) =
            match operation.as_str() {
                "upload" | "putObject" | "put" => {
                    let clean_key = key.trim_start_matches('/');
                    let uri = format!("/{bucket}/{clean_key}");
                    let use_binary = params
                        .get("binaryData")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || item
                            .get("binary")
                            .and_then(|b| b.get(&binary_prop))
                            .is_some();
                    let (bytes, ct) = if use_binary {
                        match read_binary_entry(item, &binary_prop, &node.name) {
                            Ok((b, mime, _fname)) => (b, mime),
                            Err(e) => {
                                handle_node_item_error(
                                    node,
                                    idx,
                                    e,
                                    credentials,
                                    &mut regular_out,
                                    &mut error_out,
                                    &mut captured_errors,
                                )?;
                                continue;
                            }
                        }
                    } else {
                        let content = eval_param_val(params, &["fileContent", "body"], &ctx)
                            .unwrap_or_else(|| item.clone());
                        let s = match content {
                            Value::String(s) => s,
                            other => serde_json::to_string(&other).unwrap_or_default(),
                        };
                        let ct = eval_param_str(params, &["contentType"], &ctx);
                        let mime = if ct.is_empty() {
                            "application/octet-stream".to_string()
                        } else {
                            ct
                        };
                        (s.into_bytes(), mime)
                    };
                    ("PUT", uri, Vec::new(), bytes, Some(ct))
                }
                "download" | "getObject" | "get" => {
                    let clean_key = key.trim_start_matches('/');
                    let uri = format!("/{bucket}/{clean_key}");
                    ("GET", uri, Vec::new(), Vec::new(), None)
                }
                "delete" | "deleteObject" => {
                    let clean_key = key.trim_start_matches('/');
                    let uri = format!("/{bucket}/{clean_key}");
                    ("DELETE", uri, Vec::new(), Vec::new(), None)
                }
                "head" | "headObject" => {
                    let clean_key = key.trim_start_matches('/');
                    let uri = format!("/{bucket}/{clean_key}");
                    ("HEAD", uri, Vec::new(), Vec::new(), None)
                }
                "getAll" | "list" | "listObjectsV2" => {
                    let uri = format!("/{bucket}");
                    let mut q = vec![("list-type".to_string(), "2".to_string())];
                    let prefix = eval_param_str(params, &["prefix"], &ctx);
                    if !prefix.is_empty() {
                        q.push(("prefix".to_string(), prefix));
                    }
                    let max_keys = eval_param_str(params, &["maxKeys", "limit"], &ctx);
                    if !max_keys.is_empty() {
                        q.push(("max-keys".to_string(), max_keys));
                    }
                    ("GET", uri, q, Vec::new(), None)
                }
                other => {
                    handle_node_item_error(
                        node,
                        idx,
                        EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: format!("unsupported awsS3 operation '{other}'"),
                        },
                        credentials,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                    continue;
                }
            };

        let mut headers = BTreeMap::new();
        headers.insert("host".to_string(), host_hdr);
        if let Some(ref ct) = content_type_opt {
            headers.insert("content-type".to_string(), ct.clone());
        }

        let signed = match sign_aws_v4(&SigV4Request {
            method,
            canonical_uri: &canonical_uri,
            query_params: &query_vec,
            headers: &headers,
            payload: &payload_bytes,
            access_key_id: &access_key_id,
            secret_access_key: &secret_access_key,
            session_token: session_token.as_deref(),
            region: &region,
            service: "s3",
            amz_date: &amz_date,
        }) {
            Ok(s) => s,
            Err(e) => {
                handle_node_item_error(
                    node,
                    idx,
                    e,
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        let mut wire_headers = BTreeMap::new();
        if let Some(ct) = content_type_opt {
            wire_headers.insert("Content-Type".to_string(), ct);
        }
        wire_headers.insert("x-amz-date".to_string(), signed.amz_date.clone());
        wire_headers.insert(
            "x-amz-content-sha256".to_string(),
            signed.payload_sha256.clone(),
        );
        if let Some(ref tok) = session_token {
            wire_headers.insert("x-amz-security-token".to_string(), tok.clone());
        }
        wire_headers.insert(
            "Authorization".to_string(),
            signed.authorization_header.clone(),
        );

        let mut query_map = BTreeMap::new();
        for (qk, qv) in &query_vec {
            query_map.insert(qk.clone(), qv.clone());
        }
        let encoded_uri = aws_uri_encode(&canonical_uri, false);
        let url = format!("{base}{encoded_uri}");
        let spec = HttpRequestSpec {
            method: method.to_string(),
            url: url.clone(),
            headers: wire_headers.clone(),
            query: query_map.clone(),
            body: None,
            body_json: None,
            timeout_ms: 10_000,
        };

        let body_slice = if payload_bytes.is_empty() {
            None
        } else {
            Some(payload_bytes.as_slice())
        };

        let resp = match execute_http_request_bytes_with_policy(&spec, body_slice, http_policy) {
            Ok(r) => r,
            Err(e) => {
                recorded_http.push(RecordedHttpRequest {
                    node_name: node.name.clone(),
                    item_index: idx,
                    method: method.to_string(),
                    url,
                    headers: redacted_headers(&wire_headers, credentials),
                    query: query_map,
                    body: None,
                    status: None,
                    response_body: None,
                    error: Some(redact_credential_secrets(&e.to_string(), credentials)),
                });
                handle_node_item_error(
                    node,
                    idx,
                    e,
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        recorded_http.push(RecordedHttpRequest {
            node_name: node.name.clone(),
            item_index: idx,
            method: method.to_string(),
            url,
            headers: redacted_headers(&wire_headers, credentials),
            query: query_map,
            body: None,
            status: Some(resp.status),
            response_body: Some(redact_secrets_in_value(&resp.body_json, credentials)),
            error: None,
        });

        if resp.status >= 400 && operation != "head" && operation != "headObject" {
            handle_node_item_error(
                node,
                idx,
                EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!(
                        "awsS3 {operation} HTTP {} : {}",
                        resp.status, resp.body_text
                    ),
                },
                credentials,
                &mut regular_out,
                &mut error_out,
                &mut captured_errors,
            )?;
            continue;
        }

        let etag = resp
            .headers
            .get("etag")
            .cloned()
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let resp_ct = resp
            .headers
            .get("content-type")
            .cloned()
            .unwrap_or_else(|| "application/octet-stream".to_string());

        match operation.as_str() {
            "upload" | "putObject" | "put" => {
                regular_out.push(json!({
                    "bucket": bucket,
                    "key": key.trim_start_matches('/'),
                    "etag": etag,
                    "size": payload_bytes.len(),
                    "statusCode": resp.status,
                    "signature": signed.signature,
                }));
            }
            "download" | "getObject" | "get" => {
                let file_name = key
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("object.bin");
                let bin_entry = make_binary_entry(&resp.body_bytes, file_name, &resp_ct);
                let mut bin_map = Map::new();
                bin_map.insert(binary_prop.clone(), bin_entry);
                let mut out = Map::new();
                out.insert("bucket".to_string(), Value::String(bucket));
                out.insert(
                    "key".to_string(),
                    Value::String(key.trim_start_matches('/').to_string()),
                );
                out.insert("etag".to_string(), Value::String(etag));
                out.insert("contentType".to_string(), Value::String(resp_ct));
                out.insert(
                    "contentLength".to_string(),
                    Value::Number(Number::from(resp.body_bytes.len() as u64)),
                );
                out.insert(
                    "statusCode".to_string(),
                    Value::Number(Number::from(resp.status)),
                );
                out.insert("binary".to_string(), Value::Object(bin_map));
                regular_out.push(Value::Object(out));
            }
            "delete" | "deleteObject" => {
                regular_out.push(json!({
                    "deleted": true,
                    "bucket": bucket,
                    "key": key.trim_start_matches('/'),
                    "statusCode": resp.status,
                }));
            }
            "head" | "headObject" => {
                let cl = resp
                    .headers
                    .get("content-length")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                regular_out.push(json!({
                    "exists": resp.status < 400,
                    "bucket": bucket,
                    "key": key.trim_start_matches('/'),
                    "etag": etag,
                    "contentType": resp_ct,
                    "contentLength": cl,
                    "statusCode": resp.status,
                }));
            }
            "getAll" | "list" | "listObjectsV2" => {
                let listed = if resp.body_text.contains("<Contents>") {
                    parse_s3_list_xml(&resp.body_text)
                } else if let Some(arr) = resp
                    .body_json
                    .get("objects")
                    .or_else(|| resp.body_json.get("Contents"))
                    .and_then(Value::as_array)
                {
                    arr.clone()
                } else {
                    Vec::new()
                };
                for obj in listed {
                    regular_out.push(obj);
                }
            }
            _ => {}
        }
    }

    Ok(finalize_outcome(
        node,
        regular_out,
        error_out,
        captured_errors,
        recorded_http,
    ))
}

// ============================================================================
// 2. Stripe Node (`n8n-nodes-base.stripe`) + Replay-Window Webhook Verifier
// ============================================================================

/// Verifies a `Stripe-Signature: t=<unix>,v1=<hmac>` header using constant-time HMAC-SHA256
/// and enforces the replay protection timestamp tolerance window (`tolerance_seconds`).
///
/// When `tolerance_seconds > 0`, rejects both stale (`now_unix - t > tolerance_seconds`)
/// and far-future (`t - now_unix > tolerance_seconds`) timestamps.
pub fn verify_stripe_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    sig_header: &str,
    now_unix: i64,
    tolerance_seconds: u64,
) -> Result<StripeSignatureInfo, EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "Stripe webhook secret must not be empty".into(),
        ));
    }
    let mut timestamp_str: Option<&str> = None;
    let mut v1_sigs: Vec<&str> = Vec::new();
    for part in sig_header.split(',') {
        let trimmed = part.trim();
        if let Some(t) = trimmed.strip_prefix("t=") {
            timestamp_str = Some(t.trim());
        } else if let Some(v1) = trimmed.strip_prefix("v1=") {
            v1_sigs.push(v1.trim());
        }
    }
    let ts_raw = timestamp_str.ok_or_else(|| {
        EngineError::Crypto("missing 't=' timestamp in Stripe-Signature header".into())
    })?;
    let ts = ts_raw.parse::<i64>().map_err(|_| {
        EngineError::Crypto(format!(
            "invalid numeric timestamp '{ts_raw}' in Stripe-Signature header"
        ))
    })?;
    if v1_sigs.is_empty() {
        return Err(EngineError::Crypto(
            "missing 'v1=' signature in Stripe-Signature header".into(),
        ));
    }

    let age = now_unix.saturating_sub(ts);
    if tolerance_seconds > 0 {
        let abs_age = age.unsigned_abs();
        if abs_age > tolerance_seconds {
            return Err(EngineError::Crypto(format!(
                "Stripe webhook timestamp outside replay tolerance window (age={age}s, tolerance={tolerance_seconds}s)"
            )));
        }
    }

    let mut signed_payload = Vec::with_capacity(ts_raw.len() + 1 + payload.len());
    signed_payload.extend_from_slice(ts_raw.as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(payload);

    let mut matched = false;
    for candidate in &v1_sigs {
        if let Ok(supplied) = hex::decode(candidate) {
            if let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) {
                mac.update(&signed_payload);
                if mac.verify_slice(&supplied).is_ok() {
                    matched = true;
                }
            }
        }
    }

    if !matched {
        return Err(EngineError::Crypto(
            "invalid Stripe webhook v1 HMAC-SHA256 signature".into(),
        ));
    }

    Ok(StripeSignatureInfo {
        timestamp: ts,
        age_seconds: age,
        scheme: "v1".to_string(),
    })
}

/// Deterministically encodes a JSON object into Stripe's bracketed `application/x-www-form-urlencoded`
/// format (e.g. `metadata[order_id]=ORD-1&amount=4900`).
pub fn stripe_form_encode(obj: &Map<String, Value>) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (k, v) in obj {
        collect_stripe_form_pairs(k, v, &mut pairs);
    }
    pairs
        .into_iter()
        .map(|(k, v)| format!("{}={}", percent_encode(&k), percent_encode(&v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn collect_stripe_form_pairs(prefix: &str, val: &Value, out: &mut Vec<(String, String)>) {
    match val {
        Value::Null => {}
        Value::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        Value::Number(n) => out.push((prefix.to_string(), n.to_string())),
        Value::String(s) => out.push((prefix.to_string(), s.clone())),
        Value::Array(arr) => {
            for (i, elem) in arr.iter().enumerate() {
                collect_stripe_form_pairs(&format!("{prefix}[{i}]"), elem, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                collect_stripe_form_pairs(&format!("{prefix}[{k}]"), v, out);
            }
        }
    }
}

pub(crate) fn exec_stripe(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
    http_policy: &HttpSecurityPolicy,
) -> Result<NodeExecOutcome, EngineError> {
    let cred = find_cred(node, credentials, &["stripeApi", "httpBearerAuth"]);
    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();
    let mut recorded_http = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let params = &node.parameters;

        let resource = eval_param_str(params, &["resource"], &ctx);
        let operation = eval_param_str(params, &["operation"], &ctx);

        // Local cryptographic webhook replay-window verification mode
        if resource.eq_ignore_ascii_case("webhook")
            || operation.eq_ignore_ascii_case("verifySignature")
            || operation.eq_ignore_ascii_case("verifyWebhook")
        {
            let secret = {
                let p = eval_param_str(params, &["webhookSecret", "secret"], &ctx);
                if !p.is_empty() {
                    p
                } else {
                    cred.and_then(|c| {
                        c.data
                            .get("webhookSecret")
                            .or_else(|| c.data.get("secret"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("")
                    .to_string()
                }
            };
            let sig_header = {
                let p = eval_param_str(params, &["signatureHeader", "stripeSignature"], &ctx);
                if !p.is_empty() {
                    p
                } else {
                    item.get("headers")
                        .and_then(|h| {
                            h.get("stripe-signature")
                                .or_else(|| h.get("Stripe-Signature"))
                        })
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                }
            };
            let raw_payload = {
                let p = eval_param_val(params, &["payload", "rawBody"], &ctx);
                match p {
                    Some(Value::String(s)) => s,
                    Some(other) => serde_json::to_string(&other).unwrap_or_default(),
                    None => {
                        if let Some(raw) = item.get("rawBody").and_then(Value::as_str) {
                            raw.to_string()
                        } else if let Some(b) = item.get("body") {
                            match b {
                                Value::String(s) => s.clone(),
                                other => serde_json::to_string(other).unwrap_or_default(),
                            }
                        } else {
                            serde_json::to_string(item).unwrap_or_default()
                        }
                    }
                }
            };
            let tolerance = params
                .get("toleranceSeconds")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_STRIPE_TOLERANCE_SECONDS);
            let now_unix = ctx.current_time().timestamp();

            match verify_stripe_webhook_signature(
                secret.as_bytes(),
                raw_payload.as_bytes(),
                &sig_header,
                now_unix,
                tolerance,
            ) {
                Ok(info) => {
                    let parsed_event = serde_json::from_str::<Value>(&raw_payload)
                        .unwrap_or_else(|_| Value::String(raw_payload.clone()));
                    regular_out.push(json!({
                        "verified": true,
                        "timestamp": info.timestamp,
                        "ageSeconds": info.age_seconds,
                        "scheme": info.scheme,
                        "event": parsed_event,
                    }));
                }
                Err(e) => {
                    handle_node_item_error(
                        node,
                        idx,
                        e,
                        credentials,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
            continue;
        }

        let base_url = {
            let p = eval_param_str(params, &["baseUrl", "endpoint"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| c.data.get("baseUrl").and_then(Value::as_str))
                    .unwrap_or("https://api.stripe.com")
                    .to_string()
            }
        };
        let api_key = {
            let p = eval_param_str(params, &["apiKey", "secretKey"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| {
                    c.data
                        .get("secretKey")
                        .or_else(|| c.data.get("apiKey"))
                        .or_else(|| c.data.get("token"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("")
                .to_string()
            }
        };

        let resource_path = match resource.as_str() {
            "customer" | "customers" => "customers",
            "charge" | "charges" => "charges",
            "paymentIntent" | "paymentIntents" | "payment_intent" => "payment_intents",
            "invoice" | "invoices" => "invoices",
            other => {
                handle_node_item_error(
                    node,
                    idx,
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("unsupported Stripe resource '{other}'"),
                    },
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        let object_id = eval_param_str(
            params,
            &[
                "id",
                "customerId",
                "chargeId",
                "paymentIntentId",
                "invoiceId",
            ],
            &ctx,
        );

        let (method, path) = match operation.as_str() {
            "create" => ("POST", format!("/v1/{resource_path}")),
            "get" => ("GET", format!("/v1/{resource_path}/{object_id}")),
            "update" => ("POST", format!("/v1/{resource_path}/{object_id}")),
            "delete" => ("DELETE", format!("/v1/{resource_path}/{object_id}")),
            "getAll" | "list" => ("GET", format!("/v1/{resource_path}")),
            "confirm" => ("POST", format!("/v1/{resource_path}/{object_id}/confirm")),
            "cancel" => ("POST", format!("/v1/{resource_path}/{object_id}/cancel")),
            "finalize" => ("POST", format!("/v1/{resource_path}/{object_id}/finalize")),
            "pay" => ("POST", format!("/v1/{resource_path}/{object_id}/pay")),
            other => {
                handle_node_item_error(
                    node,
                    idx,
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("unsupported Stripe operation '{other}'"),
                    },
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        let mut headers = BTreeMap::new();
        if !api_key.is_empty() {
            headers.insert("Authorization".to_string(), format!("Bearer {api_key}"));
        }
        let idem_key = eval_param_str(params, &["idempotencyKey"], &ctx);
        if !idem_key.is_empty() {
            headers.insert("Idempotency-Key".to_string(), idem_key);
        }
        let stripe_ver = eval_param_str(params, &["stripeVersion"], &ctx);
        if !stripe_ver.is_empty() {
            headers.insert("Stripe-Version".to_string(), stripe_ver);
        }

        let mut query = BTreeMap::new();
        let mut form_body: Option<String> = None;

        if method == "POST" {
            let mut form_fields = Map::new();
            // Collect explicit `fields` / `additionalFields` object plus common top-level Stripe params
            if let Some(Value::Object(map)) =
                eval_param_val(params, &["fields", "additionalFields", "body"], &ctx)
            {
                for (k, v) in map {
                    form_fields.insert(k, v);
                }
            }
            for field_key in [
                "name",
                "email",
                "description",
                "amount",
                "currency",
                "customer",
                "source",
                "payment_method",
                "payment_method_types",
                "capture_method",
                "metadata",
                "auto_advance",
                "collection_method",
            ] {
                if let Some(val) = eval_param_val(params, &[field_key], &ctx) {
                    form_fields.entry(field_key.to_string()).or_insert(val);
                }
            }
            headers.insert(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            );
            form_body = Some(stripe_form_encode(&form_fields));
        } else if operation == "getAll" || operation == "list" {
            if let Some(lim) = eval_param_val(params, &["limit"], &ctx) {
                query.insert("limit".to_string(), value_to_string(&lim));
            }
            let cust = eval_param_str(params, &["customer"], &ctx);
            if !cust.is_empty() {
                query.insert("customer".to_string(), cust);
            }
        }

        let url = format!("{}{path}", base_url.trim_end_matches('/'));
        let spec = HttpRequestSpec {
            method: method.to_string(),
            url: url.clone(),
            headers: headers.clone(),
            query: query.clone(),
            body: form_body.clone(),
            body_json: None,
            timeout_ms: 10_000,
        };

        let resp = match execute_http_request_with_policy(&spec, http_policy) {
            Ok(r) => r,
            Err(e) => {
                recorded_http.push(RecordedHttpRequest {
                    node_name: node.name.clone(),
                    item_index: idx,
                    method: method.to_string(),
                    url,
                    headers: redacted_headers(&headers, credentials),
                    query,
                    body: form_body.map(Value::String),
                    status: None,
                    response_body: None,
                    error: Some(redact_credential_secrets(&e.to_string(), credentials)),
                });
                handle_node_item_error(
                    node,
                    idx,
                    e,
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        recorded_http.push(RecordedHttpRequest {
            node_name: node.name.clone(),
            item_index: idx,
            method: method.to_string(),
            url,
            headers: redacted_headers(&headers, credentials),
            query,
            body: form_body.map(Value::String),
            status: Some(resp.status),
            response_body: Some(redact_secrets_in_value(&resp.body_json, credentials)),
            error: None,
        });

        if resp.status >= 400 {
            handle_node_item_error(
                node,
                idx,
                EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("Stripe API HTTP {}: {}", resp.status, resp.body_text),
                },
                credentials,
                &mut regular_out,
                &mut error_out,
                &mut captured_errors,
            )?;
            continue;
        }

        if (operation == "getAll" || operation == "list")
            && resp
                .body_json
                .get("data")
                .and_then(Value::as_array)
                .is_some()
        {
            if let Some(arr) = resp.body_json.get("data").and_then(Value::as_array) {
                for elem in arr {
                    regular_out.push(elem.clone());
                }
            }
        } else {
            regular_out.push(resp.body_json);
        }
    }

    Ok(finalize_outcome(
        node,
        regular_out,
        error_out,
        captured_errors,
        recorded_http,
    ))
}

// ============================================================================
// 3. GitHub Node (`n8n-nodes-base.github`) + `X-Hub-Signature-256` Verifier
// ============================================================================

/// Constant-time verification of GitHub's `X-Hub-Signature-256: sha256=<hex>` header.
pub fn verify_github_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    sig_header: &str,
) -> Result<bool, EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "GitHub webhook secret must not be empty".into(),
        ));
    }
    let trimmed = sig_header.trim();
    let hex_part = trimmed
        .strip_prefix("sha256=")
        .or_else(|| trimmed.strip_prefix("SHA256="))
        .ok_or_else(|| {
            EngineError::Crypto("missing 'sha256=' prefix in X-Hub-Signature-256 header".into())
        })?;
    let Ok(supplied) = hex::decode(hex_part) else {
        return Ok(false);
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|e| EngineError::Crypto(format!("HMAC init error: {e}")))?;
    mac.update(payload);
    Ok(mac.verify_slice(&supplied).is_ok())
}

pub(crate) fn exec_github(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
    http_policy: &HttpSecurityPolicy,
) -> Result<NodeExecOutcome, EngineError> {
    let cred = find_cred(
        node,
        credentials,
        &["githubApi", "githubOAuth2Api", "httpBearerAuth"],
    );
    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();
    let mut recorded_http = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let params = &node.parameters;

        let resource = eval_param_str(params, &["resource"], &ctx);
        let operation = eval_param_str(params, &["operation"], &ctx);

        if resource.eq_ignore_ascii_case("webhook")
            || operation.eq_ignore_ascii_case("verifySignature")
        {
            let secret = {
                let p = eval_param_str(params, &["webhookSecret", "secret"], &ctx);
                if !p.is_empty() {
                    p
                } else {
                    cred.and_then(|c| {
                        c.data
                            .get("webhookSecret")
                            .or_else(|| c.data.get("secret"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("")
                    .to_string()
                }
            };
            let sig_header = {
                let p = eval_param_str(params, &["signatureHeader", "signature"], &ctx);
                if !p.is_empty() {
                    p
                } else {
                    item.get("headers")
                        .and_then(|h| {
                            h.get("x-hub-signature-256")
                                .or_else(|| h.get("X-Hub-Signature-256"))
                        })
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                }
            };
            let raw_payload = match eval_param_val(params, &["payload", "rawBody"], &ctx) {
                Some(Value::String(s)) => s,
                Some(other) => serde_json::to_string(&other).unwrap_or_default(),
                None => item
                    .get("rawBody")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| serde_json::to_string(item).unwrap_or_default()),
            };
            match verify_github_webhook_signature(
                secret.as_bytes(),
                raw_payload.as_bytes(),
                &sig_header,
            ) {
                Ok(true) => {
                    let event = serde_json::from_str::<Value>(&raw_payload)
                        .unwrap_or(Value::String(raw_payload));
                    regular_out.push(json!({ "verified": true, "event": event }));
                }
                Ok(false) => {
                    handle_node_item_error(
                        node,
                        idx,
                        EngineError::Crypto("invalid GitHub X-Hub-Signature-256 signature".into()),
                        credentials,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
                Err(e) => {
                    handle_node_item_error(
                        node,
                        idx,
                        e,
                        credentials,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
            continue;
        }

        let base_url = {
            let p = eval_param_str(params, &["baseUrl", "server", "endpoint"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| {
                    c.data
                        .get("server")
                        .or_else(|| c.data.get("baseUrl"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("https://api.github.com")
                .to_string()
            }
        };
        let token = {
            let p = eval_param_str(params, &["accessToken", "token"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| {
                    c.data
                        .get("accessToken")
                        .or_else(|| c.data.get("token"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("")
                .to_string()
            }
        };

        let owner = eval_param_str(params, &["owner"], &ctx);
        let repo = eval_param_str(params, &["repository", "repo"], &ctx);
        let issue_num = eval_param_str(params, &["issueNumber", "pullNumber", "number"], &ctx);
        let comment_id = eval_param_str(params, &["commentId"], &ctx);
        let release_id = eval_param_str(params, &["releaseId"], &ctx);

        let mut payload = Map::new();
        if let Some(Value::Object(extra)) =
            eval_param_val(params, &["additionalFields", "fields"], &ctx)
        {
            for (k, v) in extra {
                payload.insert(k, v);
            }
        }
        for key in [
            "title",
            "body",
            "state",
            "labels",
            "assignees",
            "head",
            "base",
            "tag_name",
            "tagName",
            "name",
            "draft",
            "prerelease",
            "commit_title",
            "merge_method",
        ] {
            if let Some(v) = eval_param_val(params, &[key], &ctx) {
                let target_key = if key == "tagName" { "tag_name" } else { key };
                payload.entry(target_key.to_string()).or_insert(v);
            }
        }

        let (method, path, has_body) = match (resource.as_str(), operation.as_str()) {
            ("issue", "create") => ("POST", format!("/repos/{owner}/{repo}/issues"), true),
            ("issue", "get") => (
                "GET",
                format!("/repos/{owner}/{repo}/issues/{issue_num}"),
                false,
            ),
            ("issue", "update" | "edit") => (
                "PATCH",
                format!("/repos/{owner}/{repo}/issues/{issue_num}"),
                true,
            ),
            ("issue", "getAll" | "list") => ("GET", format!("/repos/{owner}/{repo}/issues"), false),
            ("issue", "createComment" | "comment")
            | ("comment", "create")
            | ("pullRequest" | "pr", "createComment" | "comment") => (
                "POST",
                format!("/repos/{owner}/{repo}/issues/{issue_num}/comments"),
                true,
            ),
            ("comment", "getAll" | "list") => (
                "GET",
                format!("/repos/{owner}/{repo}/issues/{issue_num}/comments"),
                false,
            ),
            ("comment", "update" | "edit") => (
                "PATCH",
                format!("/repos/{owner}/{repo}/issues/comments/{comment_id}"),
                true,
            ),
            ("comment", "delete") => (
                "DELETE",
                format!("/repos/{owner}/{repo}/issues/comments/{comment_id}"),
                false,
            ),
            ("pullRequest" | "pr", "create") => {
                ("POST", format!("/repos/{owner}/{repo}/pulls"), true)
            }
            ("pullRequest" | "pr", "get") => (
                "GET",
                format!("/repos/{owner}/{repo}/pulls/{issue_num}"),
                false,
            ),
            ("pullRequest" | "pr", "update" | "edit") => (
                "PATCH",
                format!("/repos/{owner}/{repo}/pulls/{issue_num}"),
                true,
            ),
            ("pullRequest" | "pr", "getAll" | "list") => {
                ("GET", format!("/repos/{owner}/{repo}/pulls"), false)
            }
            ("pullRequest" | "pr", "merge") => (
                "PUT",
                format!("/repos/{owner}/{repo}/pulls/{issue_num}/merge"),
                true,
            ),
            ("release", "create") => ("POST", format!("/repos/{owner}/{repo}/releases"), true),
            ("release", "get") => (
                "GET",
                format!("/repos/{owner}/{repo}/releases/{release_id}"),
                false,
            ),
            ("release", "update" | "edit") => (
                "PATCH",
                format!("/repos/{owner}/{repo}/releases/{release_id}"),
                true,
            ),
            ("release", "delete") => (
                "DELETE",
                format!("/repos/{owner}/{repo}/releases/{release_id}"),
                false,
            ),
            ("release", "getAll" | "list") => {
                ("GET", format!("/repos/{owner}/{repo}/releases"), false)
            }
            (r, o) => {
                handle_node_item_error(
                    node,
                    idx,
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("unsupported GitHub resource/operation '{r}/{o}'"),
                    },
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        let mut headers = BTreeMap::new();
        headers.insert(
            "Accept".to_string(),
            "application/vnd.github+json".to_string(),
        );
        headers.insert("X-GitHub-Api-Version".to_string(), "2022-11-28".to_string());
        if !token.is_empty() {
            headers.insert("Authorization".to_string(), format!("Bearer {token}"));
        }
        let body_json_val = if has_body {
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            Some(Value::Object(payload))
        } else {
            None
        };
        let body_str = body_json_val
            .as_ref()
            .and_then(|v| serde_json::to_string(v).ok());

        let url = format!("{}{path}", base_url.trim_end_matches('/'));
        let spec = HttpRequestSpec {
            method: method.to_string(),
            url: url.clone(),
            headers: headers.clone(),
            query: BTreeMap::new(),
            body: body_str,
            body_json: body_json_val.clone(),
            timeout_ms: 10_000,
        };

        let resp = match execute_http_request_with_policy(&spec, http_policy) {
            Ok(r) => r,
            Err(e) => {
                recorded_http.push(RecordedHttpRequest {
                    node_name: node.name.clone(),
                    item_index: idx,
                    method: method.to_string(),
                    url,
                    headers: redacted_headers(&headers, credentials),
                    query: BTreeMap::new(),
                    body: body_json_val,
                    status: None,
                    response_body: None,
                    error: Some(redact_credential_secrets(&e.to_string(), credentials)),
                });
                handle_node_item_error(
                    node,
                    idx,
                    e,
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        recorded_http.push(RecordedHttpRequest {
            node_name: node.name.clone(),
            item_index: idx,
            method: method.to_string(),
            url,
            headers: redacted_headers(&headers, credentials),
            query: BTreeMap::new(),
            body: body_json_val,
            status: Some(resp.status),
            response_body: Some(redact_secrets_in_value(&resp.body_json, credentials)),
            error: None,
        });

        if resp.status >= 400 {
            handle_node_item_error(
                node,
                idx,
                EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("GitHub API HTTP {}: {}", resp.status, resp.body_text),
                },
                credentials,
                &mut regular_out,
                &mut error_out,
                &mut captured_errors,
            )?;
            continue;
        }

        if let Some(arr) = resp.body_json.as_array() {
            for elem in arr {
                regular_out.push(elem.clone());
            }
        } else {
            regular_out.push(resp.body_json);
        }
    }

    Ok(finalize_outcome(
        node,
        regular_out,
        error_out,
        captured_errors,
        recorded_http,
    ))
}

// ============================================================================
// 4. Slack Node (`n8n-nodes-base.slack`) + Block Kit JSON Builders
// ============================================================================

/// Deterministically builds a Slack Block Kit JSON array from declarative parameters
/// (`headerText`, `sectionText`, `fields`, `divider`, `contextElements`, `actions`).
pub fn build_slack_blocks(
    params: &Value,
    ctx: &ExprContext<'_>,
) -> Result<Option<Vec<Value>>, EngineError> {
    if let Some(raw_blocks) = params.get("blocks") {
        let evaluated = evaluate_value(raw_blocks, ctx)?;
        if let Some(arr) = evaluated.as_array() {
            return Ok(Some(arr.clone()));
        }
        if let Some(s) = evaluated.as_str() {
            if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(s) {
                return Ok(Some(arr));
            }
        }
    }

    let mut blocks = Vec::new();
    let header_text = eval_param_str(params, &["headerText"], &ctx.clone());
    if !header_text.is_empty() {
        blocks.push(json!({
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": header_text,
                "emoji": true
            }
        }));
    }

    let section_text = eval_param_str(params, &["sectionText"], ctx);
    let fields_val = eval_param_val(params, &["blockFields", "fields"], ctx);
    if !section_text.is_empty() || fields_val.is_some() {
        let mut sec = Map::new();
        sec.insert("type".to_string(), Value::String("section".to_string()));
        if !section_text.is_empty() {
            sec.insert(
                "text".to_string(),
                json!({
                    "type": "mrkdwn",
                    "text": section_text
                }),
            );
        }
        if let Some(Value::Array(field_items)) = fields_val {
            let mut mrkdwn_fields = Vec::with_capacity(field_items.len());
            for f in field_items {
                if let Some(obj) = f.as_object() {
                    if obj.get("type").is_some() {
                        mrkdwn_fields.push(Value::Object(obj.clone()));
                    } else {
                        let title = obj.get("title").and_then(Value::as_str).unwrap_or("");
                        let val = obj.get("value").map(value_to_string).unwrap_or_default();
                        mrkdwn_fields.push(json!({
                            "type": "mrkdwn",
                            "text": format!("*{title}*\n{val}")
                        }));
                    }
                } else {
                    mrkdwn_fields.push(json!({
                        "type": "mrkdwn",
                        "text": value_to_string(&f)
                    }));
                }
            }
            if !mrkdwn_fields.is_empty() {
                sec.insert("fields".to_string(), Value::Array(mrkdwn_fields));
            }
        }
        blocks.push(Value::Object(sec));
    }

    if params
        .get("divider")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        blocks.push(json!({ "type": "divider" }));
    }

    if let Some(Value::Array(actions)) = eval_param_val(params, &["actions", "buttons"], ctx) {
        let mut elements = Vec::with_capacity(actions.len());
        for (i, act) in actions.iter().enumerate() {
            if let Some(obj) = act.as_object() {
                if obj.get("type").is_some() {
                    elements.push(Value::Object(obj.clone()));
                } else {
                    let label = obj
                        .get("text")
                        .or_else(|| obj.get("label"))
                        .map(value_to_string)
                        .unwrap_or_else(|| format!("Action {i}"));
                    let action_id = obj
                        .get("actionId")
                        .or_else(|| obj.get("action_id"))
                        .map(value_to_string)
                        .unwrap_or_else(|| format!("action_{i}"));
                    let mut btn = Map::new();
                    btn.insert("type".to_string(), Value::String("button".to_string()));
                    btn.insert(
                        "text".to_string(),
                        json!({"type": "plain_text", "text": label}),
                    );
                    btn.insert("action_id".to_string(), Value::String(action_id));
                    if let Some(u) = obj.get("url").and_then(Value::as_str) {
                        btn.insert("url".to_string(), Value::String(u.to_string()));
                    }
                    if let Some(v) = obj.get("value").map(value_to_string) {
                        btn.insert("value".to_string(), Value::String(v));
                    }
                    if let Some(st) = obj.get("style").and_then(Value::as_str) {
                        btn.insert("style".to_string(), Value::String(st.to_string()));
                    }
                    elements.push(Value::Object(btn));
                }
            }
        }
        if !elements.is_empty() {
            blocks.push(json!({
                "type": "actions",
                "elements": elements
            }));
        }
    }

    if let Some(Value::Array(ctx_elems)) = eval_param_val(params, &["contextElements"], ctx) {
        let elements: Vec<Value> = ctx_elems
            .into_iter()
            .map(|e| {
                if e.is_object() && e.get("type").is_some() {
                    e
                } else {
                    json!({"type": "mrkdwn", "text": value_to_string(&e)})
                }
            })
            .collect();
        if !elements.is_empty() {
            blocks.push(json!({
                "type": "context",
                "elements": elements
            }));
        }
    }

    if blocks.is_empty() {
        Ok(None)
    } else {
        Ok(Some(blocks))
    }
}

pub(crate) fn exec_slack(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
    http_policy: &HttpSecurityPolicy,
) -> Result<NodeExecOutcome, EngineError> {
    let cred = find_cred(
        node,
        credentials,
        &["slackApi", "slackOAuth2Api", "httpBearerAuth"],
    );
    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();
    let mut recorded_http = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let params = &node.parameters;

        let resource = eval_param_str(params, &["resource"], &ctx);
        let operation = eval_param_str(params, &["operation"], &ctx);

        if resource.eq_ignore_ascii_case("webhook")
            || operation.eq_ignore_ascii_case("verifySignature")
        {
            let secret = {
                let p = eval_param_str(params, &["signingSecret", "webhookSecret", "secret"], &ctx);
                if !p.is_empty() {
                    p
                } else {
                    cred.and_then(|c| {
                        c.data
                            .get("signingSecret")
                            .or_else(|| c.data.get("webhookSecret"))
                            .or_else(|| c.data.get("secret"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("")
                    .to_string()
                }
            };
            let payload_str = {
                let p = eval_param_str(params, &["payload", "rawBody", "body"], &ctx);
                if !p.is_empty() {
                    p
                } else {
                    item.get("rawBody")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                }
            };
            let sig_hdr = {
                let p = eval_param_str(params, &["signatureHeader", "signature"], &ctx);
                if !p.is_empty() {
                    p
                } else {
                    item.get("headers")
                        .and_then(|h| h.get("x-slack-signature"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                }
            };
            let ts_hdr = {
                let p = eval_param_str(params, &["timestampHeader", "timestamp"], &ctx);
                if !p.is_empty() {
                    p
                } else {
                    item.get("headers")
                        .and_then(|h| h.get("x-slack-request-timestamp"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                }
            };
            let tol = params
                .get("toleranceSeconds")
                .and_then(Value::as_u64)
                .unwrap_or(crate::webhooks_verify::DEFAULT_SLACK_TOLERANCE_SECONDS);
            let now_unix = params
                .get("nowUnix")
                .and_then(Value::as_i64)
                .unwrap_or_else(|| ctx.current_time().timestamp());

            match crate::webhooks_verify::verify_slack_v0_webhook_signature(
                secret.as_bytes(),
                &ts_hdr,
                payload_str.as_bytes(),
                &sig_hdr,
                now_unix,
                tol,
            ) {
                Ok(info) => {
                    regular_out.push(json!({
                        "valid": true,
                        "provider": "slack_v0",
                        "timestamp": info.timestamp,
                        "ageSeconds": info.age_seconds,
                        "version": info.version
                    }));
                }
                Err(e) => {
                    handle_node_item_error(
                        node,
                        idx,
                        e,
                        credentials,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
            continue;
        }

        let base_url = {
            let p = eval_param_str(params, &["baseUrl", "endpoint"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| c.data.get("baseUrl").and_then(Value::as_str))
                    .unwrap_or("https://slack.com/api")
                    .to_string()
            }
        };
        let token = {
            let p = eval_param_str(params, &["accessToken", "token", "botToken"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| {
                    c.data
                        .get("accessToken")
                        .or_else(|| c.data.get("token"))
                        .or_else(|| c.data.get("botToken"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("")
                .to_string()
            }
        };

        let api_method = match (resource.as_str(), operation.as_str()) {
            ("message" | "", "post" | "chat.postMessage" | "") => "chat.postMessage",
            ("message" | "", "update" | "chat.update") => "chat.update",
            ("message" | "", "delete" | "chat.delete") => "chat.delete",
            ("reaction", "add" | "reactions.add" | "") | (_, "reactions.add") => "reactions.add",
            ("reaction", "remove" | "reactions.remove") | (_, "reactions.remove") => {
                "reactions.remove"
            }
            (r, o) => {
                handle_node_item_error(
                    node,
                    idx,
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("unsupported Slack resource/operation '{r}/{o}'"),
                    },
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        let mut payload = Map::new();
        let channel = eval_param_str(params, &["channel", "channelId"], &ctx);
        if !channel.is_empty() {
            payload.insert("channel".to_string(), Value::String(channel));
        }

        match api_method {
            "chat.postMessage" | "chat.update" => {
                let text = eval_param_str(params, &["text", "message"], &ctx);
                if !text.is_empty() {
                    payload.insert("text".to_string(), Value::String(text));
                }
                if api_method == "chat.update" {
                    let ts = eval_param_str(params, &["ts", "timestamp"], &ctx);
                    if !ts.is_empty() {
                        payload.insert("ts".to_string(), Value::String(ts));
                    }
                }
                let thread_ts = eval_param_str(params, &["thread_ts", "threadTs"], &ctx);
                if !thread_ts.is_empty() {
                    payload.insert("thread_ts".to_string(), Value::String(thread_ts));
                }
                if let Some(blocks) = build_slack_blocks(params, &ctx)? {
                    payload.insert("blocks".to_string(), Value::Array(blocks));
                }
            }
            "chat.delete" => {
                let ts = eval_param_str(params, &["ts", "timestamp"], &ctx);
                payload.insert("ts".to_string(), Value::String(ts));
            }
            "reactions.add" | "reactions.remove" => {
                let name = eval_param_str(params, &["name", "emoji"], &ctx);
                let ts = eval_param_str(params, &["timestamp", "ts"], &ctx);
                payload.insert("name".to_string(), Value::String(name));
                payload.insert("timestamp".to_string(), Value::String(ts));
            }
            _ => {}
        }

        let webhook_override = eval_param_str(params, &["webhookUrl"], &ctx);
        let url = if !webhook_override.is_empty() {
            webhook_override.clone()
        } else {
            let trimmed = base_url.trim_end_matches('/');
            if trimmed.ends_with("/api") {
                format!("{trimmed}/{api_method}")
            } else {
                format!("{trimmed}/api/{api_method}")
            }
        };

        let mut headers = BTreeMap::new();
        headers.insert(
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        );
        if !token.is_empty() && webhook_override.is_empty() {
            headers.insert("Authorization".to_string(), format!("Bearer {token}"));
        }

        let body_val = Value::Object(payload);
        let body_str = serde_json::to_string(&body_val).unwrap_or_else(|_| "{}".to_string());
        let spec = HttpRequestSpec {
            method: "POST".to_string(),
            url: url.clone(),
            headers: headers.clone(),
            query: BTreeMap::new(),
            body: Some(body_str),
            body_json: Some(body_val.clone()),
            timeout_ms: 10_000,
        };

        let resp = match execute_http_request_with_policy(&spec, http_policy) {
            Ok(r) => r,
            Err(e) => {
                recorded_http.push(RecordedHttpRequest {
                    node_name: node.name.clone(),
                    item_index: idx,
                    method: "POST".to_string(),
                    url,
                    headers: redacted_headers(&headers, credentials),
                    query: BTreeMap::new(),
                    body: Some(body_val),
                    status: None,
                    response_body: None,
                    error: Some(redact_credential_secrets(&e.to_string(), credentials)),
                });
                handle_node_item_error(
                    node,
                    idx,
                    e,
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        recorded_http.push(RecordedHttpRequest {
            node_name: node.name.clone(),
            item_index: idx,
            method: "POST".to_string(),
            url,
            headers: redacted_headers(&headers, credentials),
            query: BTreeMap::new(),
            body: Some(body_val),
            status: Some(resp.status),
            response_body: Some(redact_secrets_in_value(&resp.body_json, credentials)),
            error: None,
        });

        let slack_ok_false = resp.body_json.get("ok").and_then(Value::as_bool) == Some(false);
        if resp.status >= 400 || slack_ok_false {
            let err_code = resp
                .body_json
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or(&resp.body_text);
            handle_node_item_error(
                node,
                idx,
                EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!(
                        "Slack {api_method} failed (HTTP {}): {err_code}",
                        resp.status
                    ),
                },
                credentials,
                &mut regular_out,
                &mut error_out,
                &mut captured_errors,
            )?;
            continue;
        }

        regular_out.push(resp.body_json);
    }

    Ok(finalize_outcome(
        node,
        regular_out,
        error_out,
        captured_errors,
        recorded_http,
    ))
}

// ============================================================================
// 5. Redis Node (`n8n-nodes-base.redis`) over Pure-Rust RESP2/RESP3 TCP
// ============================================================================

pub(crate) fn exec_redis(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Result<NodeExecOutcome, EngineError> {
    let cred = find_cred(node, credentials, &["redis"]);
    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let params = &node.parameters;

        let host = {
            let p = eval_param_str(params, &["host"], &ctx);
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| c.data.get("host").and_then(Value::as_str))
                    .unwrap_or("127.0.0.1")
                    .to_string()
            }
        };
        let port = eval_param_val(params, &["port"], &ctx)
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .or_else(|| cred.and_then(|c| c.data.get("port").and_then(Value::as_u64)))
            .unwrap_or(6379) as u16;
        let username = {
            let p = eval_param_str(params, &["username", "user"], &ctx);
            if !p.is_empty() {
                Some(p)
            } else {
                cred.and_then(|c| {
                    c.data
                        .get("user")
                        .or_else(|| c.data.get("username"))
                        .and_then(Value::as_str)
                })
                .filter(|s| !s.is_empty())
                .map(String::from)
            }
        };
        let password = {
            let p = eval_param_str(params, &["password"], &ctx);
            if !p.is_empty() {
                Some(p)
            } else {
                cred.and_then(|c| c.data.get("password").and_then(Value::as_str))
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            }
        };
        let database = params
            .get("database")
            .and_then(Value::as_u64)
            .or_else(|| cred.and_then(|c| c.data.get("database").and_then(Value::as_u64)))
            .map(|d| d as u32);
        let resp3 = params
            .get("respVersion")
            .and_then(Value::as_u64)
            .is_some_and(|v| v == 3)
            || eval_param_str(params, &["protocol"], &ctx).eq_ignore_ascii_case("resp3");

        let cfg = RedisConfig {
            host,
            port,
            username,
            password,
            database,
            resp3,
            timeout_ms: 5_000,
        };

        let mut client = match RedisClient::connect(&cfg) {
            Ok(c) => c,
            Err(e) => {
                handle_node_item_error(
                    node,
                    idx,
                    e,
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
                continue;
            }
        };

        let op_raw = eval_param_str(params, &["operation"], &ctx);
        let op = op_raw.to_ascii_lowercase();
        let key = eval_param_str(params, &["key", "list", "channel"], &ctx);
        let prop_name = {
            let p = eval_param_str(params, &["propertyName"], &ctx);
            if p.is_empty() {
                "value".to_string()
            } else {
                p
            }
        };

        let reply_res: Result<Value, EngineError> = (|| match op.as_str() {
            "ping" => {
                let r = client.command(&[b"PING"])?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis PING error: {e}"),
                    });
                }
                Ok(json!({ "reply": r.to_json() }))
            }
            "get" => {
                let r = client.command(&[b"GET", key.as_bytes()])?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis GET error: {e}"),
                    });
                }
                let mut val = r.to_json();
                if params
                    .get("parseJson")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    if let Some(s) = val.as_str() {
                        if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                            val = parsed;
                        }
                    }
                }
                let mut m = Map::new();
                m.insert("key".to_string(), Value::String(key.clone()));
                m.insert(prop_name.clone(), val);
                Ok(Value::Object(m))
            }
            "set" => {
                let val_str = match eval_param_val(params, &["value"], &ctx) {
                    Some(Value::String(s)) => s,
                    Some(other) => serde_json::to_string(&other).unwrap_or_default(),
                    None => String::new(),
                };
                let ttl = eval_param_val(params, &["ttl", "expireSeconds"], &ctx)
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                    })
                    .filter(|&n| n > 0);
                let r = if let Some(ex) = ttl {
                    let ex_s = ex.to_string();
                    client.command(&[
                        b"SET",
                        key.as_bytes(),
                        val_str.as_bytes(),
                        b"EX",
                        ex_s.as_bytes(),
                    ])?
                } else {
                    client.command(&[b"SET", key.as_bytes(), val_str.as_bytes()])?
                };
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis SET error: {e}"),
                    });
                }
                Ok(json!({
                    "key": key,
                    "status": r.to_json(),
                    "ttl": ttl,
                }))
            }
            "delete" | "del" => {
                let r = client.command(&[b"DEL", key.as_bytes()])?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis DEL error: {e}"),
                    });
                }
                Ok(json!({ "key": key, "deleted": r.to_json() }))
            }
            "incr" | "increment" => {
                let amount = params.get("amount").and_then(Value::as_i64);
                let r = if let Some(amt) = amount {
                    let amt_s = amt.to_string();
                    client.command(&[b"INCRBY", key.as_bytes(), amt_s.as_bytes()])?
                } else {
                    client.command(&[b"INCR", key.as_bytes()])?
                };
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis INCR error: {e}"),
                    });
                }
                let mut m = Map::new();
                m.insert("key".to_string(), Value::String(key.clone()));
                m.insert(prop_name.clone(), r.to_json());
                Ok(Value::Object(m))
            }
            "hset" => {
                let mut args_owned: Vec<Vec<u8>> = vec![b"HSET".to_vec(), key.as_bytes().to_vec()];
                if let Some(Value::Object(fields)) =
                    eval_param_val(params, &["fields", "value"], &ctx)
                {
                    for (fk, fv) in fields {
                        args_owned.push(fk.into_bytes());
                        let vs = match fv {
                            Value::String(s) => s,
                            other => serde_json::to_string(&other).unwrap_or_default(),
                        };
                        args_owned.push(vs.into_bytes());
                    }
                } else {
                    let field = eval_param_str(params, &["field"], &ctx);
                    let val = eval_param_str(params, &["value"], &ctx);
                    args_owned.push(field.into_bytes());
                    args_owned.push(val.into_bytes());
                }
                let refs: Vec<&[u8]> = args_owned.iter().map(Vec::as_slice).collect();
                let r = client.command(&refs)?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis HSET error: {e}"),
                    });
                }
                Ok(json!({ "key": key, "fieldsAdded": r.to_json() }))
            }
            "hgetall" => {
                let r = client.command(&[b"HGETALL", key.as_bytes()])?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis HGETALL error: {e}"),
                    });
                }
                Ok(json!({
                    "key": key,
                    "hash": r.to_hash_object(),
                }))
            }
            "lpush" | "push" => {
                let mut args_owned: Vec<Vec<u8>> = vec![b"LPUSH".to_vec(), key.as_bytes().to_vec()];
                if let Some(Value::Array(vals)) = eval_param_val(params, &["values"], &ctx) {
                    for v in vals {
                        let s = match v {
                            Value::String(s) => s,
                            other => serde_json::to_string(&other).unwrap_or_default(),
                        };
                        args_owned.push(s.into_bytes());
                    }
                } else {
                    let val = eval_param_str(params, &["messageData", "value"], &ctx);
                    args_owned.push(val.into_bytes());
                }
                let refs: Vec<&[u8]> = args_owned.iter().map(Vec::as_slice).collect();
                let r = client.command(&refs)?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis LPUSH error: {e}"),
                    });
                }
                Ok(json!({ "key": key, "length": r.to_json() }))
            }
            "rpop" | "pop" => {
                let r = client.command(&[b"RPOP", key.as_bytes()])?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis RPOP error: {e}"),
                    });
                }
                let mut m = Map::new();
                m.insert("key".to_string(), Value::String(key.clone()));
                m.insert(prop_name.clone(), r.to_json());
                Ok(Value::Object(m))
            }
            "publish" => {
                let msg = match eval_param_val(params, &["messageData", "message", "value"], &ctx) {
                    Some(Value::String(s)) => s,
                    Some(other) => serde_json::to_string(&other).unwrap_or_default(),
                    None => String::new(),
                };
                let r = client.command(&[b"PUBLISH", key.as_bytes(), msg.as_bytes()])?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis PUBLISH error: {e}"),
                    });
                }
                Ok(json!({
                    "channel": key,
                    "receivers": r.to_json(),
                }))
            }
            "keys" => {
                let pattern = {
                    let p = eval_param_str(params, &["keyPattern", "pattern"], &ctx);
                    if p.is_empty() {
                        "*".to_string()
                    } else {
                        p
                    }
                };
                let r = client.command(&[b"KEYS", pattern.as_bytes()])?;
                if let RespValue::Error(e) = r {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("Redis KEYS error: {e}"),
                    });
                }
                Ok(json!({ "pattern": pattern, "keys": r.to_json() }))
            }
            other => Err(EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("unsupported Redis operation '{other}'"),
            }),
        })();

        match reply_res {
            Ok(out) => regular_out.push(out),
            Err(e) => {
                handle_node_item_error(
                    node,
                    idx,
                    e,
                    credentials,
                    &mut regular_out,
                    &mut error_out,
                    &mut captured_errors,
                )?;
            }
        }
    }

    Ok(finalize_outcome(
        node,
        regular_out,
        error_out,
        captured_errors,
        Vec::new(),
    ))
}
