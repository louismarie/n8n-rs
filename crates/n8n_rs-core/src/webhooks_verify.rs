use crate::ed25519_pure::{decode_crypto_bytes, ed25519_verify};
use crate::error::EngineError;
use crate::expr::{evaluate_value, value_to_string, ExprContext, ExprRuntimeMeta};
use crate::nodes::NodeExecOutcome;
use crate::nodes_pass3::constant_time_eq;
use crate::storage::{redact_credential_secrets, CredentialRecord};
use crate::workflow::{OnErrorMode, WorkflowNode};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::BTreeMap;

/// Default Slack webhook replay protection tolerance (300 seconds = 5 minutes).
pub const DEFAULT_SLACK_TOLERANCE_SECONDS: u64 = 300;
/// Default Linear webhook replay protection tolerance (60,000 ms = 60 seconds).
pub const DEFAULT_LINEAR_TOLERANCE_MS: u64 = 60_000;

/// Verified metadata extracted from a `Linear-Signature` webhook.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinearSignatureInfo {
    pub verified: bool,
    pub webhook_timestamp_ms: Option<i64>,
    pub age_ms: Option<i64>,
}

/// Verified metadata extracted from a Slack v0 webhook (`X-Slack-Signature` + `X-Slack-Request-Timestamp`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlackSignatureInfo {
    pub timestamp: i64,
    pub age_seconds: i64,
    pub version: String,
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-1 & RFC 2104 HMAC-SHA1 (zero unsafe, zero panics)
// ============================================================================

/// Computes the 20-byte FIPS 180-4 SHA-1 digest of `data` in pure safe Rust.
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len: u64 = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len().saturating_add(72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word_slot) in w.iter_mut().take(16).enumerate() {
            let base = i * 4;
            let b0 = *chunk.get(base).unwrap_or(&0);
            let b1 = *chunk.get(base + 1).unwrap_or(&0);
            let b2 = *chunk.get(base + 2).unwrap_or(&0);
            let b3 = *chunk.get(base + 3).unwrap_or(&0);
            *word_slot = u32::from_be_bytes([b0, b1, b2, b3]);
        }
        for i in 16..80 {
            let v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = v.rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    digest[0..4].copy_from_slice(&h0.to_be_bytes());
    digest[4..8].copy_from_slice(&h1.to_be_bytes());
    digest[8..12].copy_from_slice(&h2.to_be_bytes());
    digest[12..16].copy_from_slice(&h3.to_be_bytes());
    digest[16..20].copy_from_slice(&h4.to_be_bytes());
    digest
}

/// Computes the 20-byte RFC 2104 HMAC-SHA1 tag of `message` under `key`.
pub fn hmac_sha1_bytes(key: &[u8], message: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha1_bytes(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; BLOCK_SIZE];
    let mut opad = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }

    let mut inner = Vec::with_capacity(BLOCK_SIZE.saturating_add(message.len()));
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha1_bytes(&inner);

    let mut outer = Vec::with_capacity(BLOCK_SIZE + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_bytes(&outer)
}

// ============================================================================
// 1. Linear (`Linear-Signature`) HMAC-SHA256 Hex + Optional Replay Guard
// ============================================================================

/// Computes Linear's lowercase hex HMAC-SHA256 `Linear-Signature` value.
pub fn compute_linear_webhook_signature(
    secret: &[u8],
    payload: &[u8],
) -> Result<String, EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "Linear webhook secret must not be empty".into(),
        ));
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(payload);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of Linear's `Linear-Signature` header (hex HMAC-SHA256 of raw body).
///
/// When `tolerance_ms > 0` and `now_unix_ms` is provided, also checks the JSON body's
/// `webhookTimestamp` (Unix milliseconds) against the replay window (rejecting both stale and
/// far-future timestamps).
pub fn verify_linear_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    sig_header: &str,
    now_unix_ms: Option<i64>,
    tolerance_ms: u64,
) -> Result<LinearSignatureInfo, EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "Linear webhook secret must not be empty".into(),
        ));
    }
    let trimmed = sig_header.trim();
    if trimmed.is_empty() {
        return Err(EngineError::Crypto(
            "missing Linear-Signature header value".into(),
        ));
    }
    let supplied = hex::decode(trimmed)
        .map_err(|_| EngineError::Crypto("invalid hex in Linear-Signature header".into()))?;
    if supplied.len() != 32 {
        return Err(EngineError::Crypto(
            "invalid Linear-Signature digest length".into(),
        ));
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(payload);
    if mac.verify_slice(&supplied).is_err() {
        return Err(EngineError::Crypto(
            "invalid Linear-Signature HMAC-SHA256 digest".into(),
        ));
    }

    let webhook_ts_ms = serde_json::from_slice::<Value>(payload)
        .ok()
        .and_then(|v| v.get("webhookTimestamp").and_then(Value::as_i64));

    let age_ms = match (now_unix_ms, webhook_ts_ms) {
        (Some(now_ms), Some(ts_ms)) => {
            let age = now_ms.saturating_sub(ts_ms);
            if tolerance_ms > 0 && age.unsigned_abs() > tolerance_ms {
                return Err(EngineError::Crypto(format!(
                    "Linear webhookTimestamp outside replay tolerance window (age={age}ms, tolerance={tolerance_ms}ms)"
                )));
            }
            Some(age)
        }
        (Some(_), None) if tolerance_ms > 0 => {
            return Err(EngineError::Crypto(
                "missing numeric webhookTimestamp in Linear payload for replay guard".into(),
            ));
        }
        _ => None,
    };

    Ok(LinearSignatureInfo {
        verified: true,
        webhook_timestamp_ms: webhook_ts_ms,
        age_ms,
    })
}

// ============================================================================
// 2. Shopify (`X-Shopify-Hmac-Sha256`) Base64 HMAC-SHA256
// ============================================================================

/// Computes Shopify's standard Base64 HMAC-SHA256 `X-Shopify-Hmac-Sha256` value.
pub fn compute_shopify_webhook_signature(
    secret: &[u8],
    payload: &[u8],
) -> Result<String, EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "Shopify webhook secret must not be empty".into(),
        ));
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(payload);
    let tag = mac.finalize().into_bytes();
    Ok(base64::engine::general_purpose::STANDARD.encode(tag))
}

/// Constant-time verification of Shopify's `X-Shopify-Hmac-Sha256` Base64 header.
pub fn verify_shopify_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    sig_header: &str,
) -> Result<bool, EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "Shopify webhook secret must not be empty".into(),
        ));
    }
    let trimmed = sig_header.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let Ok(supplied) = base64::engine::general_purpose::STANDARD.decode(trimmed) else {
        return Ok(false);
    };
    if supplied.len() != 32 {
        return Ok(false);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(payload);
    Ok(mac.verify_slice(&supplied).is_ok())
}

// ============================================================================
// 3. Slack v0 (`X-Slack-Signature` + `X-Slack-Request-Timestamp`)
// ============================================================================

/// Computes Slack's `v0=<hex>` signature for `v0:<timestamp>:<raw_body>`.
pub fn compute_slack_v0_signature(
    secret: &[u8],
    timestamp: i64,
    payload: &[u8],
) -> Result<String, EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "Slack signing secret must not be empty".into(),
        ));
    }
    let ts_str = timestamp.to_string();
    let mut basestring = Vec::with_capacity(4 + ts_str.len() + payload.len());
    basestring.extend_from_slice(b"v0:");
    basestring.extend_from_slice(ts_str.as_bytes());
    basestring.push(b':');
    basestring.extend_from_slice(payload);

    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(&basestring);
    Ok(format!("v0={}", hex::encode(mac.finalize().into_bytes())))
}

/// Constant-time verification of Slack's `X-Slack-Signature: v0=<hex>` header and
/// `X-Slack-Request-Timestamp` replay guard.
pub fn verify_slack_v0_webhook_signature(
    secret: &[u8],
    timestamp_header: &str,
    payload: &[u8],
    sig_header: &str,
    now_unix: i64,
    tolerance_seconds: u64,
) -> Result<SlackSignatureInfo, EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "Slack signing secret must not be empty".into(),
        ));
    }
    let ts_trimmed = timestamp_header.trim();
    if ts_trimmed.is_empty() {
        return Err(EngineError::Crypto(
            "missing X-Slack-Request-Timestamp header".into(),
        ));
    }
    let ts = ts_trimmed.parse::<i64>().map_err(|_| {
        EngineError::Crypto(format!(
            "invalid numeric X-Slack-Request-Timestamp '{ts_trimmed}'"
        ))
    })?;

    let age = now_unix.saturating_sub(ts);
    if tolerance_seconds > 0 && age.unsigned_abs() > tolerance_seconds {
        return Err(EngineError::Crypto(format!(
            "Slack webhook timestamp outside replay tolerance window (age={age}s, tolerance={tolerance_seconds}s)"
        )));
    }

    let sig_trimmed = sig_header.trim();
    let hex_part = sig_trimmed.strip_prefix("v0=").ok_or_else(|| {
        EngineError::Crypto("missing 'v0=' prefix in X-Slack-Signature header".into())
    })?;
    let supplied = hex::decode(hex_part)
        .map_err(|_| EngineError::Crypto("invalid hex in X-Slack-Signature header".into()))?;
    if supplied.len() != 32 {
        return Err(EngineError::Crypto(
            "invalid X-Slack-Signature digest length".into(),
        ));
    }

    let mut basestring = Vec::with_capacity(4 + ts_trimmed.len() + payload.len());
    basestring.extend_from_slice(b"v0:");
    basestring.extend_from_slice(ts_trimmed.as_bytes());
    basestring.push(b':');
    basestring.extend_from_slice(payload);

    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(&basestring);
    if mac.verify_slice(&supplied).is_err() {
        return Err(EngineError::Crypto(
            "invalid Slack v0 HMAC-SHA256 signature".into(),
        ));
    }

    Ok(SlackSignatureInfo {
        timestamp: ts,
        age_seconds: age,
        version: "v0".to_string(),
    })
}

// ============================================================================
// 4. Twilio (`X-Twilio-Signature`) URL + Sorted POST Params HMAC-SHA1 Base64
// ============================================================================

/// Percent-decodes an `application/x-www-form-urlencoded` field (turning `+` into space).
pub fn form_url_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses an `application/x-www-form-urlencoded` body into deterministically sorted key-value pairs.
pub fn parse_form_urlencoded_params(body: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        return map;
    }
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let k = form_url_decode(k_raw);
        let v = form_url_decode(v_raw);
        map.insert(k, v);
    }
    map
}

/// Computes Twilio's `X-Twilio-Signature` header value:
/// `Base64(HMAC-SHA1(auth_token, url + concat(sorted_key + value)))`.
pub fn compute_twilio_webhook_signature(
    auth_token: &[u8],
    url: &str,
    params: &BTreeMap<String, String>,
) -> String {
    let mut signing_input = String::from(url);
    for (k, v) in params {
        signing_input.push_str(k);
        signing_input.push_str(v);
    }
    let tag = hmac_sha1_bytes(auth_token, signing_input.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(tag)
}

/// Constant-time verification of Twilio's `X-Twilio-Signature` header against the exact
/// full request URL and lexicographically sorted form parameters.
pub fn verify_twilio_webhook_signature(
    auth_token: &[u8],
    url: &str,
    params: &BTreeMap<String, String>,
    sig_header: &str,
) -> Result<bool, EngineError> {
    if auth_token.is_empty() {
        return Err(EngineError::Crypto(
            "Twilio auth token must not be empty".into(),
        ));
    }
    if url.trim().is_empty() {
        return Err(EngineError::Crypto(
            "Twilio webhook URL must not be empty".into(),
        ));
    }
    let trimmed = sig_header.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let Ok(supplied) = base64::engine::general_purpose::STANDARD.decode(trimmed) else {
        return Ok(false);
    };
    if supplied.len() != 20 {
        return Ok(false);
    }
    let mut signing_input = String::from(url);
    for (k, v) in params {
        signing_input.push_str(k);
        signing_input.push_str(v);
    }
    let expected = hmac_sha1_bytes(auth_token, signing_input.as_bytes());
    Ok(constant_time_eq(&supplied, &expected))
}

// ============================================================================
// 5. Ed25519 Webhook Verification (`X-Signature-Ed25519` + `X-Signature-Timestamp`)
// ============================================================================

/// Verifies an Ed25519 webhook signature (e.g. Discord-style `timestamp || body`) using
/// pure-Rust RFC 8032 `ed25519_verify`, with optional timestamp replay window.
pub fn verify_ed25519_webhook_signature(
    public_key_encoded: &str,
    timestamp_header: &str,
    payload: &[u8],
    sig_header: &str,
    now_unix: Option<i64>,
    tolerance_seconds: u64,
) -> Result<bool, EngineError> {
    let pk_bytes = decode_crypto_bytes(public_key_encoded.trim(), Some(32))?;
    let Ok(sig_bytes) = decode_crypto_bytes(sig_header.trim(), Some(64)) else {
        return Ok(false);
    };
    let ts_trimmed = timestamp_header.trim();
    if let Some(now) = now_unix {
        if tolerance_seconds > 0 {
            let ts = ts_trimmed.parse::<i64>().map_err(|_| {
                EngineError::Crypto(format!(
                    "invalid numeric Ed25519 signature timestamp '{ts_trimmed}'"
                ))
            })?;
            let age = now.saturating_sub(ts);
            if age.unsigned_abs() > tolerance_seconds {
                return Err(EngineError::Crypto(format!(
                    "Ed25519 webhook timestamp outside replay tolerance window (age={age}s, tolerance={tolerance_seconds}s)"
                )));
            }
        }
    }
    let mut message = Vec::with_capacity(ts_trimmed.len().saturating_add(payload.len()));
    message.extend_from_slice(ts_trimmed.as_bytes());
    message.extend_from_slice(payload);
    Ok(ed25519_verify(&pk_bytes, &message, &sig_bytes))
}

// ============================================================================
// 6. Workflow Node Executor (`n8n-nodes-base.webhookVerify` / linear / shopify / twilio)
// ============================================================================

fn find_cred_for_verify<'a>(
    node: &WorkflowNode,
    credentials: &'a BTreeMap<String, CredentialRecord>,
) -> Option<&'a CredentialRecord> {
    let cred_obj = node.credentials.as_ref()?.as_object()?;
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

fn eval_str_param(params: &Value, keys: &[&str], ctx: &ExprContext<'_>) -> String {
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

pub(crate) fn exec_webhook_verify_node(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Result<NodeExecOutcome, EngineError> {
    let cred = find_cred_for_verify(node, credentials);
    let default_provider = match node.node_type.as_str() {
        "n8n-nodes-base.linear" | "n8n-nodes-base.linearTrigger" => "linear",
        "n8n-nodes-base.shopify" | "n8n-nodes-base.shopifyTrigger" => "shopify",
        "n8n-nodes-base.twilio" | "n8n-nodes-base.twilioTrigger" => "twilio",
        _ => "",
    };

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let params = &node.parameters;

        let provider = {
            let p = eval_str_param(params, &["provider", "scheme"], &ctx);
            if p.is_empty() {
                default_provider.to_string()
            } else {
                p
            }
        }
        .to_ascii_lowercase();

        let secret = {
            let p = eval_str_param(
                params,
                &[
                    "secret",
                    "webhookSecret",
                    "signingSecret",
                    "authToken",
                    "publicKey",
                ],
                &ctx,
            );
            if !p.is_empty() {
                p
            } else {
                cred.and_then(|c| {
                    c.data
                        .get("webhookSecret")
                        .or_else(|| c.data.get("signingSecret"))
                        .or_else(|| c.data.get("authToken"))
                        .or_else(|| c.data.get("secret"))
                        .or_else(|| c.data.get("publicKey"))
                        .or_else(|| c.data.get("value"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("")
                .to_string()
            }
        };

        let payload_str = {
            let p = eval_str_param(params, &["payload", "rawBody", "body"], &ctx);
            if !p.is_empty() {
                p
            } else {
                item.get("rawBody")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .or_else(|| {
                        item.get("body").map(|b| {
                            b.as_str()
                                .map(String::from)
                                .unwrap_or_else(|| b.to_string())
                        })
                    })
                    .unwrap_or_default()
            }
        };

        let header_lookup = |name: &str| -> String {
            item.get("headers")
                .and_then(Value::as_object)
                .and_then(|h| {
                    h.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .and_then(|(_, v)| v.as_str())
                })
                .unwrap_or("")
                .to_string()
        };

        let result: Result<Value, EngineError> = match provider.as_str() {
            "linear" => {
                let sig = {
                    let p = eval_str_param(params, &["signatureHeader", "signature"], &ctx);
                    if !p.is_empty() {
                        p
                    } else {
                        header_lookup("linear-signature")
                    }
                };
                let tol_ms = params
                    .get("toleranceMs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let now_ms = params
                    .get("nowUnixMs")
                    .and_then(Value::as_i64)
                    .or_else(|| (tol_ms > 0).then(|| ctx.current_time().timestamp_millis()));
                verify_linear_webhook_signature(
                    secret.as_bytes(),
                    payload_str.as_bytes(),
                    &sig,
                    now_ms,
                    tol_ms,
                )
                .map(|info| {
                    json!({
                        "valid": info.verified,
                        "provider": "linear",
                        "webhookTimestamp": info.webhook_timestamp_ms,
                        "ageMs": info.age_ms
                    })
                })
            }
            "shopify" => {
                let sig = {
                    let p = eval_str_param(params, &["signatureHeader", "signature"], &ctx);
                    if !p.is_empty() {
                        p
                    } else {
                        header_lookup("x-shopify-hmac-sha256")
                    }
                };
                verify_shopify_webhook_signature(secret.as_bytes(), payload_str.as_bytes(), &sig)
                    .and_then(|ok| {
                        if ok {
                            Ok(json!({
                                "valid": true,
                                "provider": "shopify"
                            }))
                        } else {
                            Err(EngineError::Crypto(
                                "invalid X-Shopify-Hmac-Sha256 signature".into(),
                            ))
                        }
                    })
            }
            "slack" | "slack_v0" | "slackv0" => {
                let sig = {
                    let p = eval_str_param(params, &["signatureHeader", "signature"], &ctx);
                    if !p.is_empty() {
                        p
                    } else {
                        header_lookup("x-slack-signature")
                    }
                };
                let ts_hdr = {
                    let p = eval_str_param(params, &["timestampHeader", "timestamp"], &ctx);
                    if !p.is_empty() {
                        p
                    } else {
                        header_lookup("x-slack-request-timestamp")
                    }
                };
                let tol_secs = params
                    .get("toleranceSeconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(DEFAULT_SLACK_TOLERANCE_SECONDS);
                let now_unix = params
                    .get("nowUnix")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(|| ctx.current_time().timestamp());
                verify_slack_v0_webhook_signature(
                    secret.as_bytes(),
                    &ts_hdr,
                    payload_str.as_bytes(),
                    &sig,
                    now_unix,
                    tol_secs,
                )
                .map(|info| {
                    json!({
                        "valid": true,
                        "provider": "slack_v0",
                        "timestamp": info.timestamp,
                        "ageSeconds": info.age_seconds,
                        "version": info.version
                    })
                })
            }
            "twilio" => {
                let sig = {
                    let p = eval_str_param(params, &["signatureHeader", "signature"], &ctx);
                    if !p.is_empty() {
                        p
                    } else {
                        header_lookup("x-twilio-signature")
                    }
                };
                let url = eval_str_param(params, &["url", "webhookUrl"], &ctx);
                let mut form_params = BTreeMap::new();
                if let Some(p_val) = params.get("params").or_else(|| params.get("formParams")) {
                    if let Ok(ev) = evaluate_value(p_val, &ctx) {
                        if let Some(obj) = ev.as_object() {
                            for (k, v) in obj {
                                form_params.insert(k.clone(), value_to_string(v));
                            }
                        }
                    }
                } else if !payload_str.is_empty() {
                    form_params = parse_form_urlencoded_params(payload_str.as_bytes());
                }
                verify_twilio_webhook_signature(secret.as_bytes(), &url, &form_params, &sig)
                    .and_then(|ok| {
                        if ok {
                            Ok(json!({
                                "valid": true,
                                "provider": "twilio",
                                "paramCount": form_params.len()
                            }))
                        } else {
                            Err(EngineError::Crypto(
                                "invalid X-Twilio-Signature HMAC-SHA1 signature".into(),
                            ))
                        }
                    })
            }
            "ed25519" => {
                let sig = {
                    let p = eval_str_param(params, &["signatureHeader", "signature"], &ctx);
                    if !p.is_empty() {
                        p
                    } else {
                        header_lookup("x-signature-ed25519")
                    }
                };
                let ts_hdr = {
                    let p = eval_str_param(params, &["timestampHeader", "timestamp"], &ctx);
                    if !p.is_empty() {
                        p
                    } else {
                        header_lookup("x-signature-timestamp")
                    }
                };
                let tol_secs = params
                    .get("toleranceSeconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let now_unix = params
                    .get("nowUnix")
                    .and_then(Value::as_i64)
                    .or_else(|| (tol_secs > 0).then(|| ctx.current_time().timestamp()));
                verify_ed25519_webhook_signature(
                    &secret,
                    &ts_hdr,
                    payload_str.as_bytes(),
                    &sig,
                    now_unix,
                    tol_secs,
                )
                .and_then(|ok| {
                    if ok {
                        Ok(json!({
                            "valid": true,
                            "provider": "ed25519"
                        }))
                    } else {
                        Err(EngineError::Crypto(
                            "invalid Ed25519 webhook signature".into(),
                        ))
                    }
                })
            }
            other => Err(EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("unsupported webhook verification provider '{other}'"),
            }),
        };

        match result {
            Ok(mut val) => {
                if let (Some(obj), Some(parsed)) = (
                    val.as_object_mut(),
                    serde_json::from_str::<Value>(&payload_str).ok(),
                ) {
                    obj.insert("event".to_string(), parsed);
                }
                regular_out.push(val);
            }
            Err(err) => {
                let safe_msg = redact_credential_secrets(&err.to_string(), credentials);
                match node.effective_on_error() {
                    OnErrorMode::StopWorkflow => {
                        return Err(EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: safe_msg,
                        });
                    }
                    OnErrorMode::ContinueRegularOutput => {
                        captured_errors.push((Some(idx), safe_msg.clone()));
                        let mut m = Map::new();
                        m.insert("valid".to_string(), Value::Bool(false));
                        m.insert("error".to_string(), Value::String(safe_msg));
                        regular_out.push(Value::Object(m));
                    }
                    OnErrorMode::ContinueErrorOutput => {
                        captured_errors.push((Some(idx), safe_msg.clone()));
                        let mut m = Map::new();
                        m.insert("valid".to_string(), Value::Bool(false));
                        m.insert("error".to_string(), Value::String(safe_msg));
                        error_out.push(Value::Object(m));
                    }
                }
            }
        }
    }

    let outputs = if node.effective_on_error() == OnErrorMode::ContinueErrorOutput {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };

    Ok(NodeExecOutcome {
        outputs,
        errors: captured_errors,
        http_requests: Vec::new(),
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    })
}
