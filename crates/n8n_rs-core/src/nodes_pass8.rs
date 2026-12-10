//! Pass 8 high-demand nodes and primitives:
//! - PBKDF2-HMAC-SHA256 / SHA512 & AES-256-GCM node crypto helpers
//! - `n8n-nodes-base.template` (Handlebars / Mustache rendering with HTML escaping & DoS guards)
//! - `n8n-nodes-base.merge` SQL-mode (`combineBySql`) & `n8n-nodes-base.filter` SQL-mode
//! - `n8n-nodes-base.dedupe` (persistent cross-execution deduplication window in SQLite WAL)
//! - `n8n-nodes-base.amqp` / `queuePublish` / `queueConsume` (durable SQLite transactional queue
//!   with visibility timeout, receipt-handle ack/nack, and automatic DLQ routing after `maxDeliveries`)

use crate::ed25519_pure::decode_crypto_bytes;
use crate::engine::ExecutionOptions;
use crate::error::EngineError;
use crate::expr::{
    evaluate_string, evaluate_value, get_dot_path, is_truthy, number_to_value, set_dot_path,
    value_to_f64, value_to_string, ExprContext, ExprRuntimeMeta,
};
use crate::nodes::NodeExecOutcome;
use crate::nodes_pass3::SqlConnectionPool;
use crate::storage::DEFAULT_TENANT_ID;
use crate::versioning::canonicalize_json;
use crate::workflow::WorkflowNode;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

/// Hard cap on Handlebars/Mustache recursion depth (nested blocks & partials).
pub const MAX_TEMPLATE_DEPTH: usize = 32;
/// Hard cap on rendered template output bytes (4 MiB).
pub const MAX_TEMPLATE_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on PBKDF2 iterations to defend against CPU DoS.
pub const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;

static QUEUE_MSG_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// 1. PBKDF2-HMAC-SHA256 / SHA512 & AES-256-GCM Node Crypto Helpers
// ============================================================================

/// RFC 2898 PBKDF2-HMAC-SHA256 key derivation in pure Rust.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<Vec<u8>, EngineError> {
    pbkdf2_with_prf(password, salt, iterations, dk_len, 32, |key, msg| {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
            .map_err(|e| EngineError::Crypto(format!("PBKDF2 HMAC-SHA256 init failed: {e}")))?;
        mac.update(msg);
        Ok(mac.finalize().into_bytes().to_vec())
    })
}

/// RFC 2898 PBKDF2-HMAC-SHA512 key derivation in pure Rust.
pub fn pbkdf2_hmac_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<Vec<u8>, EngineError> {
    pbkdf2_with_prf(password, salt, iterations, dk_len, 64, |key, msg| {
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key)
            .map_err(|e| EngineError::Crypto(format!("PBKDF2 HMAC-SHA512 init failed: {e}")))?;
        mac.update(msg);
        Ok(mac.finalize().into_bytes().to_vec())
    })
}

fn pbkdf2_with_prf<F>(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
    h_len: usize,
    prf: F,
) -> Result<Vec<u8>, EngineError>
where
    F: Fn(&[u8], &[u8]) -> Result<Vec<u8>, EngineError>,
{
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(EngineError::Crypto(format!(
            "PBKDF2 iterations must be in 1..={MAX_PBKDF2_ITERATIONS}, got {iterations}"
        )));
    }
    if dk_len == 0 || dk_len > 1024 {
        return Err(EngineError::Crypto(format!(
            "PBKDF2 keyLength must be in 1..=1024 bytes, got {dk_len}"
        )));
    }
    let blocks = dk_len.div_ceil(h_len);
    let mut out = Vec::with_capacity(blocks * h_len);

    for block_idx in 1..=(blocks as u32) {
        let mut salt_block = Vec::with_capacity(salt.len() + 4);
        salt_block.extend_from_slice(salt);
        salt_block.extend_from_slice(&block_idx.to_be_bytes());

        let mut u = prf(password, &salt_block)?;
        let mut t = u.clone();

        for _ in 1..iterations {
            u = prf(password, &u)?;
            for (tb, ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= *ub;
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(dk_len);
    Ok(out)
}

/// Derives a 32-byte AES-256 key from either a raw 32-byte hex/base64 key (when `raw_key == true`)
/// or SHA-256 of an arbitrary secret passphrase.
pub fn derive_aes256_key(secret: &str, raw_key: bool) -> Result<[u8; 32], EngineError> {
    if secret.is_empty() {
        return Err(EngineError::Crypto(
            "AES-256-GCM key/secret must not be empty".into(),
        ));
    }
    if raw_key {
        let raw = decode_crypto_bytes(secret, Some(32))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Encrypts `plaintext` using AES-256-GCM with optional 12-byte deterministic nonce and AAD.
/// Returns `(nonce_12_bytes, ciphertext_with_16_byte_tag)`.
pub fn aes_256_gcm_encrypt(
    key_bytes: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
    nonce_override: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>), EngineError> {
    let mut nonce_arr = [0u8; 12];
    if let Some(ov) = nonce_override {
        if ov.len() != 12 {
            return Err(EngineError::Crypto(format!(
                "AES-256-GCM nonce must be 12 bytes, got {}",
                ov.len()
            )));
        }
        nonce_arr.copy_from_slice(ov);
    } else {
        rand::rngs::OsRng.fill_bytes(&mut nonce_arr);
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
    let nonce = Nonce::from_slice(&nonce_arr);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| EngineError::Crypto("AES-256-GCM encryption failed".into()))?;
    Ok((nonce_arr.to_vec(), ct))
}

/// Decrypts AES-256-GCM ciphertext with 12-byte nonce and optional AAD.
pub fn aes_256_gcm_decrypt(
    key_bytes: &[u8; 32],
    nonce_bytes: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, EngineError> {
    if nonce_bytes.len() != 12 {
        return Err(EngineError::Crypto(format!(
            "AES-256-GCM nonce must be 12 bytes, got {}",
            nonce_bytes.len()
        )));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            EngineError::Crypto(
                "AES-256-GCM authentication/decryption failed (wrong key, AAD, or tampered ciphertext)"
                    .into(),
            )
        })
}

// ============================================================================
// 2. Handlebars / Mustache Template Engine (`n8n-nodes-base.template`)
// ============================================================================

/// Strictly HTML-escapes `&`, `<`, `>`, `"`, `'`, and `` ` `` for safe email/report rendering.
pub fn escape_html_strict(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '`' => out.push_str("&#x60;"),
            other => out.push(other),
        }
    }
    out
}

#[derive(Debug, Clone)]
enum TplToken {
    Text(String),
    EscapedVar(String),
    RawVar(String),
    OpenBlock { kind: String, expr: String },
    InvertedBlock { expr: String },
    Else,
    CloseBlock(String),
    Partial(String),
}

#[derive(Debug, Clone)]
enum TplNode {
    Text(String),
    EscapedVar(String),
    RawVar(String),
    Partial(String),
    Block {
        kind: String,
        expr: String,
        body: Vec<TplNode>,
        else_body: Vec<TplNode>,
    },
}

#[derive(Debug, Clone)]
struct LoopMeta {
    index: usize,
    first: bool,
    last: bool,
    key: Option<String>,
}

/// Renders a Handlebars/Mustache template against a JSON data context with HTML escaping enabled
/// by default (`{{var}}`), unescaped triple-stache (`{{{raw}}}`), block helpers (`#if`, `#unless`,
/// `#each`, `#with`, `{{else}}`), Mustache sections (`#sec`/`^sec`), inline helpers, and partials.
pub fn render_handlebars_template(
    template: &str,
    data: &Value,
    partials: &BTreeMap<String, String>,
    escape_html: bool,
) -> Result<String, EngineError> {
    let tokens = tokenize_template(template)?;
    let (nodes, pos) = parse_template_nodes(&tokens, 0, None, 0)?;
    if pos < tokens.len() {
        return Err(EngineError::Expression(
            "unexpected closing tag in template".into(),
        ));
    }
    let mut out = String::new();
    let scope_stack = vec![data.clone()];
    eval_template_nodes(
        &nodes,
        &scope_stack,
        None,
        partials,
        escape_html,
        0,
        &mut out,
    )?;
    Ok(out)
}

fn tokenize_template(src: &str) -> Result<Vec<TplToken>, EngineError> {
    let mut tokens = Vec::new();
    let mut rest = src;

    while !rest.is_empty() {
        let Some(open_pos) = rest.find("{{") else {
            tokens.push(TplToken::Text(rest.to_string()));
            break;
        };
        if open_pos > 0 {
            if let Some(prefix) = rest.get(..open_pos) {
                tokens.push(TplToken::Text(prefix.to_string()));
            }
        }
        let after_open = rest.get(open_pos + 2..).unwrap_or("");

        // Block comment {{!-- ... --}}
        if let Some(comment_rest) = after_open.strip_prefix("!--") {
            let Some(end_c) = comment_rest.find("--}}") else {
                return Err(EngineError::Expression(
                    "unterminated template block comment '{{!--'".into(),
                ));
            };
            rest = comment_rest.get(end_c + 4..).unwrap_or("");
            continue;
        }

        // Triple-stache raw {{{ ... }}}
        if let Some(raw_rest) = after_open.strip_prefix('{') {
            let Some(end_raw) = raw_rest.find("}}}") else {
                return Err(EngineError::Expression(
                    "unterminated triple-stache '{{{' in template".into(),
                ));
            };
            let expr = raw_rest.get(..end_raw).unwrap_or("").trim().to_string();
            tokens.push(TplToken::RawVar(expr));
            rest = raw_rest.get(end_raw + 3..).unwrap_or("");
            continue;
        }

        let Some(close_pos) = after_open.find("}}") else {
            return Err(EngineError::Expression(
                "unterminated '{{' tag in template".into(),
            ));
        };
        let raw_inner = after_open.get(..close_pos).unwrap_or("");
        let trimmed = raw_inner.trim();
        rest = after_open.get(close_pos + 2..).unwrap_or("");

        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }
        if let Some(raw_expr) = trimmed.strip_prefix('&') {
            tokens.push(TplToken::RawVar(raw_expr.trim().to_string()));
        } else if let Some(part_name) = trimmed.strip_prefix('>') {
            tokens.push(TplToken::Partial(part_name.trim().to_string()));
        } else if trimmed == "else" {
            tokens.push(TplToken::Else);
        } else if let Some(close_name) = trimmed.strip_prefix('/') {
            tokens.push(TplToken::CloseBlock(close_name.trim().to_string()));
        } else if let Some(inv_expr) = trimmed.strip_prefix('^') {
            tokens.push(TplToken::InvertedBlock {
                expr: inv_expr.trim().to_string(),
            });
        } else if let Some(block_body) = trimmed.strip_prefix('#') {
            let b = block_body.trim();
            let (kind, expr) = match b.split_once(char::is_whitespace) {
                Some((k, e)) => (k.trim().to_string(), e.trim().to_string()),
                None => (b.to_string(), String::new()),
            };
            tokens.push(TplToken::OpenBlock { kind, expr });
        } else {
            tokens.push(TplToken::EscapedVar(trimmed.to_string()));
        }
    }

    Ok(tokens)
}

fn parse_template_nodes(
    tokens: &[TplToken],
    mut pos: usize,
    expected_close: Option<&str>,
    depth: usize,
) -> Result<(Vec<TplNode>, usize), EngineError> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Err(EngineError::Expression(format!(
            "template block nesting exceeded maximum depth ({MAX_TEMPLATE_DEPTH})"
        )));
    }
    let mut nodes = Vec::new();

    while pos < tokens.len() {
        let Some(tok) = tokens.get(pos) else {
            break;
        };
        match tok {
            TplToken::Text(t) => {
                nodes.push(TplNode::Text(t.clone()));
                pos += 1;
            }
            TplToken::EscapedVar(e) => {
                nodes.push(TplNode::EscapedVar(e.clone()));
                pos += 1;
            }
            TplToken::RawVar(e) => {
                nodes.push(TplNode::RawVar(e.clone()));
                pos += 1;
            }
            TplToken::Partial(p) => {
                nodes.push(TplNode::Partial(p.clone()));
                pos += 1;
            }
            TplToken::Else => {
                if expected_close.is_some() {
                    return Ok((nodes, pos));
                }
                return Err(EngineError::Expression(
                    "unexpected '{{else}}' outside block".into(),
                ));
            }
            TplToken::CloseBlock(name) => {
                if let Some(exp) = expected_close {
                    if name == exp || exp == "*" {
                        return Ok((nodes, pos));
                    }
                    return Err(EngineError::Expression(format!(
                        "mismatched template closing tag '{{{{/{name}}}}}', expected '{{{{/{exp}}}}}'"
                    )));
                }
                return Err(EngineError::Expression(format!(
                    "unexpected template closing tag '{{{{/{name}}}}}'"
                )));
            }
            TplToken::OpenBlock { kind, expr } => {
                pos += 1;
                let (body, next_pos) = parse_template_nodes(tokens, pos, Some(kind), depth + 1)?;
                pos = next_pos;
                let else_body = if matches!(tokens.get(pos), Some(TplToken::Else)) {
                    pos += 1;
                    let (eb, np) = parse_template_nodes(tokens, pos, Some(kind), depth + 1)?;
                    pos = np;
                    eb
                } else {
                    Vec::new()
                };
                match tokens.get(pos) {
                    Some(TplToken::CloseBlock(cn)) if cn == kind => {
                        pos += 1;
                    }
                    _ => {
                        return Err(EngineError::Expression(format!(
                            "unclosed template block '{{{{#{kind}}}}}'"
                        )));
                    }
                }
                nodes.push(TplNode::Block {
                    kind: kind.clone(),
                    expr: expr.clone(),
                    body,
                    else_body,
                });
            }
            TplToken::InvertedBlock { expr } => {
                pos += 1;
                let (body, next_pos) = parse_template_nodes(tokens, pos, Some(expr), depth + 1)?;
                pos = next_pos;
                match tokens.get(pos) {
                    Some(TplToken::CloseBlock(cn)) if cn == expr => {
                        pos += 1;
                    }
                    _ => {
                        return Err(EngineError::Expression(format!(
                            "unclosed inverted template block '{{{{^{expr}}}}}'"
                        )));
                    }
                }
                nodes.push(TplNode::Block {
                    kind: "unless".to_string(),
                    expr: expr.clone(),
                    body,
                    else_body: Vec::new(),
                });
            }
        }
    }

    if let Some(exp) = expected_close {
        return Err(EngineError::Expression(format!(
            "unclosed template block '{{{{#{exp}}}}}'"
        )));
    }
    Ok((nodes, pos))
}

fn push_tpl_output(out: &mut String, piece: &str) -> Result<(), EngineError> {
    if out.len().saturating_add(piece.len()) > MAX_TEMPLATE_OUTPUT_BYTES {
        return Err(EngineError::Expression(format!(
            "template output exceeded maximum allowed size ({MAX_TEMPLATE_OUTPUT_BYTES} bytes)"
        )));
    }
    out.push_str(piece);
    Ok(())
}

fn eval_template_nodes(
    nodes: &[TplNode],
    scopes: &[Value],
    loop_meta: Option<&LoopMeta>,
    partials: &BTreeMap<String, String>,
    escape_html: bool,
    depth: usize,
    out: &mut String,
) -> Result<(), EngineError> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Err(EngineError::Expression(format!(
            "template evaluation recursion exceeded maximum depth ({MAX_TEMPLATE_DEPTH})"
        )));
    }
    for node in nodes {
        match node {
            TplNode::Text(t) => push_tpl_output(out, t)?,
            TplNode::EscapedVar(expr) => {
                let val = eval_tpl_expr(expr, scopes, loop_meta);
                let s = tpl_value_to_string(&val);
                let rendered = if escape_html {
                    escape_html_strict(&s)
                } else {
                    s
                };
                push_tpl_output(out, &rendered)?;
            }
            TplNode::RawVar(expr) => {
                let val = eval_tpl_expr(expr, scopes, loop_meta);
                let s = tpl_value_to_string(&val);
                push_tpl_output(out, &s)?;
            }
            TplNode::Partial(name) => {
                let Some(part_src) = partials.get(name) else {
                    return Err(EngineError::Expression(format!(
                        "template partial '{name}' not found"
                    )));
                };
                let ptokens = tokenize_template(part_src)?;
                let (pnodes, _) = parse_template_nodes(&ptokens, 0, None, depth + 1)?;
                eval_template_nodes(
                    &pnodes,
                    scopes,
                    loop_meta,
                    partials,
                    escape_html,
                    depth + 1,
                    out,
                )?;
            }
            TplNode::Block {
                kind,
                expr,
                body,
                else_body,
            } => match kind.as_str() {
                "if" => {
                    let val = eval_tpl_expr(expr, scopes, loop_meta);
                    let branch = if is_tpl_truthy(&val) { body } else { else_body };
                    eval_template_nodes(
                        branch,
                        scopes,
                        loop_meta,
                        partials,
                        escape_html,
                        depth + 1,
                        out,
                    )?;
                }
                "unless" => {
                    let val = eval_tpl_expr(expr, scopes, loop_meta);
                    let branch = if !is_tpl_truthy(&val) {
                        body
                    } else {
                        else_body
                    };
                    eval_template_nodes(
                        branch,
                        scopes,
                        loop_meta,
                        partials,
                        escape_html,
                        depth + 1,
                        out,
                    )?;
                }
                "with" => {
                    let val = eval_tpl_expr(expr, scopes, loop_meta);
                    if is_tpl_truthy(&val) {
                        let mut next_scopes = scopes.to_vec();
                        next_scopes.push(val);
                        eval_template_nodes(
                            body,
                            &next_scopes,
                            loop_meta,
                            partials,
                            escape_html,
                            depth + 1,
                            out,
                        )?;
                    } else {
                        eval_template_nodes(
                            else_body,
                            scopes,
                            loop_meta,
                            partials,
                            escape_html,
                            depth + 1,
                            out,
                        )?;
                    }
                }
                "each" => {
                    let val = eval_tpl_expr(expr, scopes, loop_meta);
                    match val {
                        Value::Array(arr) if !arr.is_empty() => {
                            let len = arr.len();
                            for (idx, item) in arr.into_iter().enumerate() {
                                let mut next_scopes = scopes.to_vec();
                                next_scopes.push(item);
                                let meta = LoopMeta {
                                    index: idx,
                                    first: idx == 0,
                                    last: idx + 1 == len,
                                    key: None,
                                };
                                eval_template_nodes(
                                    body,
                                    &next_scopes,
                                    Some(&meta),
                                    partials,
                                    escape_html,
                                    depth + 1,
                                    out,
                                )?;
                            }
                        }
                        Value::Object(map) if !map.is_empty() => {
                            let len = map.len();
                            for (idx, (k, v)) in map.into_iter().enumerate() {
                                let mut next_scopes = scopes.to_vec();
                                next_scopes.push(v);
                                let meta = LoopMeta {
                                    index: idx,
                                    first: idx == 0,
                                    last: idx + 1 == len,
                                    key: Some(k),
                                };
                                eval_template_nodes(
                                    body,
                                    &next_scopes,
                                    Some(&meta),
                                    partials,
                                    escape_html,
                                    depth + 1,
                                    out,
                                )?;
                            }
                        }
                        _ => {
                            eval_template_nodes(
                                else_body,
                                scopes,
                                loop_meta,
                                partials,
                                escape_html,
                                depth + 1,
                                out,
                            )?;
                        }
                    }
                }
                _ => {
                    // Mustache section shorthand `{{#section}}...{{/section}}`
                    let section_expr = if expr.is_empty() {
                        kind.as_str()
                    } else {
                        expr.as_str()
                    };
                    let val = eval_tpl_expr(section_expr, scopes, loop_meta);
                    match val {
                        Value::Array(arr) if !arr.is_empty() => {
                            let len = arr.len();
                            for (idx, item) in arr.into_iter().enumerate() {
                                let mut next_scopes = scopes.to_vec();
                                next_scopes.push(item);
                                let meta = LoopMeta {
                                    index: idx,
                                    first: idx == 0,
                                    last: idx + 1 == len,
                                    key: None,
                                };
                                eval_template_nodes(
                                    body,
                                    &next_scopes,
                                    Some(&meta),
                                    partials,
                                    escape_html,
                                    depth + 1,
                                    out,
                                )?;
                            }
                        }
                        Value::Object(ref map) if !map.is_empty() => {
                            let mut next_scopes = scopes.to_vec();
                            next_scopes.push(val);
                            eval_template_nodes(
                                body,
                                &next_scopes,
                                loop_meta,
                                partials,
                                escape_html,
                                depth + 1,
                                out,
                            )?;
                        }
                        other if is_tpl_truthy(&other) => {
                            eval_template_nodes(
                                body,
                                scopes,
                                loop_meta,
                                partials,
                                escape_html,
                                depth + 1,
                                out,
                            )?;
                        }
                        _ => {
                            eval_template_nodes(
                                else_body,
                                scopes,
                                loop_meta,
                                partials,
                                escape_html,
                                depth + 1,
                                out,
                            )?;
                        }
                    }
                }
            },
        }
    }
    Ok(())
}

fn is_tpl_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn tpl_value_to_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn split_helper_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if let Some(q) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == q {
                cur.push(ch);
                in_quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
            cur.push(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                args.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

fn resolve_tpl_atom(atom: &str, scopes: &[Value], loop_meta: Option<&LoopMeta>) -> Value {
    let trimmed = atom.trim();
    if trimmed.is_empty() {
        return Value::Null;
    }
    // Quoted string literal
    if ((trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
        && trimmed.len() >= 2
    {
        return Value::String(trimmed.get(1..trimmed.len() - 1).unwrap_or("").to_string());
    }
    if trimmed == "true" {
        return Value::Bool(true);
    }
    if trimmed == "false" {
        return Value::Bool(false);
    }
    if trimmed == "null" {
        return Value::Null;
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        return Value::from(i);
    }
    if let Ok(f) = trimmed.parse::<f64>() {
        return number_to_value(f);
    }

    // Loop metadata
    if let Some(lm) = loop_meta {
        match trimmed {
            "@index" => return Value::from(lm.index as u64),
            "@first" => return Value::Bool(lm.first),
            "@last" => return Value::Bool(lm.last),
            "@key" => {
                return lm.key.clone().map(Value::String).unwrap_or(Value::Null);
            }
            _ => {}
        }
    }

    if trimmed == "this" || trimmed == "." {
        return scopes.last().cloned().unwrap_or(Value::Null);
    }

    // Parent scope traversal `../field` or `../../field`
    let mut up_levels = 0usize;
    let mut path = trimmed;
    while let Some(rem) = path.strip_prefix("../") {
        up_levels += 1;
        path = rem;
    }
    if up_levels > 0 {
        let target_idx = scopes.len().saturating_sub(1 + up_levels);
        let Some(scope) = scopes.get(target_idx) else {
            return Value::Null;
        };
        if path.is_empty() || path == "." || path == "this" {
            return scope.clone();
        }
        return get_dot_path(scope, path).cloned().unwrap_or(Value::Null);
    }

    // Strip leading `this.` if present
    let clean_path = path.strip_prefix("this.").unwrap_or(path);
    for scope in scopes.iter().rev() {
        if let Some(found) = get_dot_path(scope, clean_path) {
            return found.clone();
        }
    }
    Value::Null
}

fn eval_tpl_expr(expr: &str, scopes: &[Value], loop_meta: Option<&LoopMeta>) -> Value {
    let args = split_helper_args(expr);
    if args.len() <= 1 {
        return resolve_tpl_atom(expr, scopes, loop_meta);
    }
    let helper = args.first().map(String::as_str).unwrap_or("");
    let resolved: Vec<Value> = args
        .iter()
        .skip(1)
        .map(|a| resolve_tpl_atom(a, scopes, loop_meta))
        .collect();

    match helper {
        "upper" => Value::String(
            resolved
                .first()
                .map(tpl_value_to_string)
                .unwrap_or_default()
                .to_uppercase(),
        ),
        "lower" => Value::String(
            resolved
                .first()
                .map(tpl_value_to_string)
                .unwrap_or_default()
                .to_lowercase(),
        ),
        "trim" => Value::String(
            resolved
                .first()
                .map(tpl_value_to_string)
                .unwrap_or_default()
                .trim()
                .to_string(),
        ),
        "currency" => {
            let num = resolved.first().map(value_to_f64).unwrap_or(0.0);
            let sym = resolved
                .get(1)
                .map(tpl_value_to_string)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "$".to_string());
            Value::String(format!("{sym}{num:.2}"))
        }
        "default" => {
            let primary = resolved.first().cloned().unwrap_or(Value::Null);
            if is_tpl_truthy(&primary) {
                primary
            } else {
                resolved.get(1).cloned().unwrap_or(Value::Null)
            }
        }
        "eq" => {
            let a = resolved.first().unwrap_or(&Value::Null);
            let b = resolved.get(1).unwrap_or(&Value::Null);
            Value::Bool(a == b)
        }
        "ne" => {
            let a = resolved.first().unwrap_or(&Value::Null);
            let b = resolved.get(1).unwrap_or(&Value::Null);
            Value::Bool(a != b)
        }
        "gt" => {
            let a = resolved.first().map(value_to_f64).unwrap_or(0.0);
            let b = resolved.get(1).map(value_to_f64).unwrap_or(0.0);
            Value::Bool(a > b)
        }
        "lt" => {
            let a = resolved.first().map(value_to_f64).unwrap_or(0.0);
            let b = resolved.get(1).map(value_to_f64).unwrap_or(0.0);
            Value::Bool(a < b)
        }
        "join" => {
            let sep = resolved
                .get(1)
                .map(tpl_value_to_string)
                .unwrap_or_else(|| ", ".to_string());
            if let Some(Value::Array(arr)) = resolved.first() {
                let parts: Vec<String> = arr.iter().map(tpl_value_to_string).collect();
                Value::String(parts.join(&sep))
            } else {
                Value::String(
                    resolved
                        .first()
                        .map(tpl_value_to_string)
                        .unwrap_or_default(),
                )
            }
        }
        "json" => Value::String(
            resolved
                .first()
                .map(|v| serde_json::to_string(&canonicalize_json(v)).unwrap_or_default())
                .unwrap_or_else(|| "null".to_string()),
        ),
        _ => resolve_tpl_atom(expr, scopes, loop_meta),
    }
}

/// Executes `n8n-nodes-base.template` (Handlebars/Mustache rendering with HTML escaping).
pub fn exec_template(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let escape_html = params
        .get("escapeHtml")
        .or_else(|| params.get("options").and_then(|o| o.get("escapeHtml")))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let dest_key = params
        .get("destinationKey")
        .or_else(|| params.get("outputField"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("rendered");

    let mut partials: BTreeMap<String, String> = BTreeMap::new();
    if let Some(pmap) = params.get("partials").and_then(Value::as_object) {
        for (k, v) in pmap {
            if let Some(s) = v.as_str() {
                partials.insert(k.clone(), s.to_string());
            }
        }
    }

    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let tpl_src = match params.get("template") {
            Some(Value::String(s)) if s.starts_with('=') => {
                value_to_string(&evaluate_string(s, &ctx)?)
            }
            Some(Value::String(s)) => s.clone(),
            Some(other) => value_to_string(&evaluate_value(other, &ctx)?),
            None => item
                .get("template")
                .map(value_to_string)
                .unwrap_or_default(),
        };

        let rendered =
            render_handlebars_template(&tpl_src, item, &partials, escape_html).map_err(|e| {
                EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: e.to_string(),
                }
            })?;
        let mut obj = item.as_object().cloned().unwrap_or_default();
        set_dot_path(&mut obj, dest_key, Value::String(rendered), true);
        out.push(Value::Object(obj));
    }

    Ok(NodeExecOutcome::single(out))
}

// ============================================================================
// 3. Merge SQL-Mode (`combineBySql`) & Filter SQL-Mode
// ============================================================================

/// Executes `n8n-nodes-base.merge` in `combineBySql` / `sql` mode over ephemeral in-memory
/// SQLite tables `input1`, `input2`, ... enforcing strictly read-only `SELECT` queries.
pub fn exec_merge_sql(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let query = node
        .parameters
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if query.is_empty() {
        return Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: "merge SQL mode requires a non-empty 'query' parameter".into(),
        });
    }

    let conn = Connection::open_in_memory().map_err(|e| EngineError::NodeExecutionFailed {
        node: node.name.clone(),
        message: format!("failed opening ephemeral SQLite for merge SQL: {e}"),
    })?;

    // Always materialize at least `input1` and `input2`, plus any additional connected inputs
    let max_idx = inputs.keys().copied().max().unwrap_or(1).max(1);
    for idx in 0..=max_idx {
        let table_name = format!("input{}", idx + 1);
        let rows = inputs.get(&idx).map(Vec::as_slice).unwrap_or(&[]);
        materialize_json_table(&conn, &table_name, rows, &node.name)?;
    }

    let result_rows = run_readonly_sql_select(&conn, query, max_items, &node.name)?;
    Ok(NodeExecOutcome::single(result_rows))
}

/// Executes `n8n-nodes-base.filter` in SQL mode (`mode: "sql"` with `query` or `whereClause`).
/// Supports optional dual output (`includeRejectedOutput: true` -> branch 0 = kept, branch 1 = rejected).
pub fn exec_filter_sql(
    node: &WorkflowNode,
    items: &[Value],
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let include_rejected = params
        .get("includeRejectedOutput")
        .or_else(|| params.get("dualOutput"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let conn = Connection::open_in_memory().map_err(|e| EngineError::NodeExecutionFailed {
        node: node.name.clone(),
        message: format!("failed opening ephemeral SQLite for filter SQL: {e}"),
    })?;

    materialize_json_table(&conn, "input", items, &node.name)?;

    if let Some(where_clause) = params
        .get("whereClause")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let sql = format!("SELECT __row_idx FROM input WHERE {where_clause}");
        let matched = run_readonly_sql_select(&conn, &sql, items.len().max(1), &node.name)?;
        let mut kept_indices: BTreeSet<usize> = BTreeSet::new();
        for row in matched {
            if let Some(i) = row.get("__row_idx").and_then(Value::as_u64) {
                kept_indices.insert(i as usize);
            }
        }
        let mut kept = Vec::new();
        let mut rejected = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            if kept_indices.contains(&idx) {
                kept.push(item.clone());
            } else {
                rejected.push(item.clone());
            }
        }
        if include_rejected {
            return Ok(NodeExecOutcome::branches(vec![kept, rejected]));
        }
        return Ok(NodeExecOutcome::single(kept));
    }

    let query = params
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if query.is_empty() {
        return Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: "filter SQL mode requires 'whereClause' or 'query'".into(),
        });
    }
    let rows = run_readonly_sql_select(&conn, query, max_items, &node.name)?;
    if include_rejected {
        Ok(NodeExecOutcome::branches(vec![rows, Vec::new()]))
    } else {
        Ok(NodeExecOutcome::single(rows))
    }
}

fn materialize_json_table(
    conn: &Connection,
    table_name: &str,
    items: &[Value],
    node_name: &str,
) -> Result<(), EngineError> {
    let mut cols: BTreeSet<String> = BTreeSet::new();
    for item in items {
        if let Some(obj) = item.as_object() {
            for k in obj.keys() {
                if !k.is_empty() && k != "__row_idx" && !k.contains('"') && !k.contains('\0') {
                    cols.insert(k.clone());
                }
            }
        }
    }
    let col_list: Vec<String> = cols.into_iter().collect();
    let mut create_cols = vec!["\"__row_idx\" INTEGER NOT NULL".to_string()];
    for c in &col_list {
        create_cols.push(format!("\"{c}\""));
    }
    let ddl = format!("CREATE TABLE \"{table_name}\" ({})", create_cols.join(", "));
    conn.execute(&ddl, [])
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("failed creating ephemeral table '{table_name}': {e}"),
        })?;

    if items.is_empty() {
        return Ok(());
    }

    let mut insert_cols = vec!["\"__row_idx\"".to_string()];
    for c in &col_list {
        insert_cols.push(format!("\"{c}\""));
    }
    let placeholders: Vec<String> = (1..=insert_cols.len()).map(|i| format!("?{i}")).collect();
    let insert_sql = format!(
        "INSERT INTO \"{table_name}\" ({}) VALUES ({})",
        insert_cols.join(", "),
        placeholders.join(", ")
    );
    let mut stmt = conn
        .prepare(&insert_sql)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("failed preparing insert into '{table_name}': {e}"),
        })?;

    for (row_idx, item) in items.iter().enumerate() {
        let mut bound: Vec<SqlValue> = Vec::with_capacity(insert_cols.len());
        bound.push(SqlValue::Integer(row_idx as i64));
        for c in &col_list {
            let v = item.as_object().and_then(|o| o.get(c));
            bound.push(match v {
                None | Some(Value::Null) => SqlValue::Null,
                Some(Value::Bool(b)) => SqlValue::Integer(i64::from(*b)),
                Some(Value::Number(n)) => {
                    if let Some(i) = n.as_i64() {
                        SqlValue::Integer(i)
                    } else {
                        SqlValue::Real(n.as_f64().unwrap_or(0.0))
                    }
                }
                Some(Value::String(s)) => SqlValue::Text(s.clone()),
                Some(other) => SqlValue::Text(serde_json::to_string(other).unwrap_or_default()),
            });
        }
        stmt.execute(rusqlite::params_from_iter(bound.iter()))
            .map_err(|e| EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!("failed inserting row {row_idx} into '{table_name}': {e}"),
            })?;
    }
    Ok(())
}

fn run_readonly_sql_select(
    conn: &Connection,
    sql: &str,
    max_items: usize,
    node_name: &str,
) -> Result<Vec<Value>, EngineError> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    // Reject multi-statement smuggling and non-SELECT statements
    if trimmed.contains(';') {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: "SQL mode allows only a single read-only SELECT statement".into(),
        });
    }
    let upper = trimmed.to_ascii_uppercase();
    if !(upper.starts_with("SELECT") || upper.starts_with("WITH")) {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: "SQL mode allows only read-only SELECT/WITH queries".into(),
        });
    }

    let mut stmt = conn
        .prepare(trimmed)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("SQL prepare error: {e}"),
        })?;
    if !stmt.readonly() {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: "SQL statement must be read-only".into(),
        });
    }

    let col_names: Vec<String> = stmt.column_names().into_iter().map(String::from).collect();
    let mut rows = stmt
        .query([])
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("SQL query execution error: {e}"),
        })?;

    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|e| EngineError::NodeExecutionFailed {
        node: node_name.to_string(),
        message: format!("SQL row fetch error: {e}"),
    })? {
        if out.len() >= max_items {
            return Err(EngineError::MaxItemsExceeded {
                max_items,
                actual_items: out.len().saturating_add(1),
                node: node_name.to_string(),
            });
        }
        let mut obj = Map::new();
        for (i, col_name) in col_names.iter().enumerate() {
            if col_name == "__row_idx" && !trimmed.contains("__row_idx") {
                continue;
            }
            let val_ref = row.get_ref(i).unwrap_or(ValueRef::Null);
            obj.insert(col_name.clone(), sql_ref_to_json_smart(val_ref));
        }
        out.push(Value::Object(obj));
    }
    Ok(out)
}

fn sql_ref_to_json_smart(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => number_to_value(f),
        ValueRef::Text(bytes) => {
            let s = String::from_utf8_lossy(bytes).to_string();
            Value::String(s)
        }
        ValueRef::Blob(bytes) => {
            Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
        }
    }
}

// ============================================================================
// 4. Persistent Cross-Execution Deduplication Node (`n8n-nodes-base.dedupe`)
// ============================================================================

fn init_dedupe_schema(conn: &Connection) -> Result<(), EngineError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS dedupe_window (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            scope TEXT NOT NULL,
            dedupe_key TEXT NOT NULL,
            seen_at_unix INTEGER NOT NULL,
            expires_at_unix INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, scope, dedupe_key)
        );
        CREATE INDEX IF NOT EXISTS idx_dedupe_window_expires
            ON dedupe_window (expires_at_unix);
        ",
    )
    .map_err(|e| EngineError::Storage(format!("dedupe schema init failed: {e}")))
}

/// Executes `n8n-nodes-base.dedupe` (persistent cross-execution deduplication window in SQLite WAL).
pub fn exec_dedupe(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    sql_pool: &SqlConnectionPool,
    options: &ExecutionOptions,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let db_key = params
        .get("dbPath")
        .or_else(|| params.get("options").and_then(|o| o.get("dbPath")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or(options.sql_db_path.as_deref())
        .unwrap_or(":memory:");

    let tenant_id = params
        .get("tenantId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TENANT_ID);

    let default_scope = format!(
        "{}:{}",
        meta.map(|m| m.workflow_id.as_str()).unwrap_or("default"),
        node.name
    );
    let scope = params
        .get("scope")
        .or_else(|| params.get("namespace"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_scope);

    let window_secs = params
        .get("windowSeconds")
        .or_else(|| params.get("ttlSeconds"))
        .or_else(|| {
            params
                .get("options")
                .and_then(|o| o.get("windowSeconds").or_else(|| o.get("ttlSeconds")))
        })
        .and_then(Value::as_i64)
        .unwrap_or(86_400)
        .max(0);

    let now_unix = options
        .now_override
        .or_else(|| meta.and_then(|m| m.now_override))
        .map(|dt| dt.timestamp())
        .unwrap_or_else(|| Utc::now().timestamp());

    let dual_output = params
        .get("outputDuplicates")
        .or_else(|| params.get("dualOutput"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // Pre-compute deterministic keys for every input item
    let mut keyed_items: Vec<(String, Value)> = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let key_str = if let Some(val_spec) = params.get("dedupeValue") {
            value_to_string(&evaluate_value(val_spec, &ctx)?)
        } else if let Some(field) = params
            .get("keyField")
            .or_else(|| params.get("field"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            get_dot_path(item, field)
                .map(value_to_string)
                .unwrap_or_default()
        } else if let Some(fields_arr) = params.get("keyFields").and_then(Value::as_array) {
            let parts: Vec<String> = fields_arr
                .iter()
                .filter_map(Value::as_str)
                .map(|f| {
                    let v = get_dot_path(item, f)
                        .map(|fv| serde_json::to_string(&canonicalize_json(fv)).unwrap_or_default())
                        .unwrap_or_else(|| "null".to_string());
                    format!("{f}={v}")
                })
                .collect();
            parts.join("|")
        } else {
            let canon = serde_json::to_vec(&canonicalize_json(item)).unwrap_or_default();
            let mut h = Sha256::new();
            h.update(&canon);
            hex::encode(h.finalize())
        };
        keyed_items.push((key_str, item.clone()));
    }

    let (unique, duplicates) = sql_pool.with_connection(db_key, |conn| {
        init_dedupe_schema(conn)?;
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| EngineError::Storage(format!("dedupe BEGIN failed: {e}")))?;

        let tx_res = (|| -> Result<(Vec<Value>, Vec<Value>), EngineError> {
            // Purge expired keys in this scope
            conn.execute(
                "DELETE FROM dedupe_window
                 WHERE tenant_id = ?1 AND scope = ?2 AND expires_at_unix > 0 AND expires_at_unix <= ?3",
                params![tenant_id, scope, now_unix],
            )
            .map_err(|e| EngineError::Storage(format!("dedupe purge failed: {e}")))?;

            let expires_at = if window_secs == 0 {
                0i64
            } else {
                now_unix.saturating_add(window_secs)
            };

            let mut unique_items = Vec::new();
            let mut dup_items = Vec::new();

            for (key_str, item) in keyed_items {
                let inserted = conn
                    .execute(
                        "INSERT OR IGNORE INTO dedupe_window (tenant_id, scope, dedupe_key, seen_at_unix, expires_at_unix)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![tenant_id, scope, key_str, now_unix, expires_at],
                    )
                    .map_err(|e| EngineError::Storage(format!("dedupe insert failed: {e}")))?;
                if inserted > 0 {
                    unique_items.push(item);
                } else {
                    dup_items.push(item);
                }
            }
            Ok((unique_items, dup_items))
        })();

        match tx_res {
            Ok(pair) => {
                conn.execute_batch("COMMIT;")
                    .map_err(|e| EngineError::Storage(format!("dedupe COMMIT failed: {e}")))?;
                Ok(pair)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })?;

    if dual_output {
        Ok(NodeExecOutcome::branches(vec![unique, duplicates]))
    } else {
        Ok(NodeExecOutcome::single(unique))
    }
}

// ============================================================================
// 5. Durable SQLite Transactional Message Queue (`amqp`, `queuePublish`, `queueConsume`)
// ============================================================================

/// Persisted message in the durable SQLite transactional message queue.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DurableQueueMessage {
    pub message_id: String,
    pub tenant_id: String,
    pub queue: String,
    pub routing_key: String,
    pub payload: Value,
    pub headers: BTreeMap<String, Value>,
    pub priority: i64,
    pub status: String,
    pub delivery_count: u32,
    pub max_deliveries: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_handle: Option<String>,
    pub visible_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_unix: Option<i64>,
    pub created_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Queue depth statistics across all lifecycle states.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DurableQueueStats {
    pub tenant_id: String,
    pub queue: String,
    pub ready: u64,
    pub in_flight: u64,
    pub acked: u64,
    pub dead_lettered: u64,
}

fn init_durable_queue_schema(conn: &Connection) -> Result<(), EngineError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS durable_queue_messages (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL DEFAULT 'default',
            queue_name TEXT NOT NULL,
            routing_key TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL,
            headers_json TEXT NOT NULL DEFAULT '{}',
            dedup_id TEXT,
            priority INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'ready',
            delivery_count INTEGER NOT NULL DEFAULT 0,
            max_deliveries INTEGER NOT NULL DEFAULT 3,
            receipt_handle TEXT,
            visible_at_unix INTEGER NOT NULL,
            lease_expires_at_unix INTEGER,
            created_at_unix INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL,
            last_error TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_dq_fetch
            ON durable_queue_messages (tenant_id, queue_name, status, visible_at_unix, priority DESC, created_at_unix ASC);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_dq_dedup
            ON durable_queue_messages (tenant_id, queue_name, dedup_id)
            WHERE dedup_id IS NOT NULL;
        ",
    )
    .map_err(|e| EngineError::Storage(format!("durable queue schema init failed: {e}")))
}

fn generate_queue_msg_id() -> String {
    let seq = QUEUE_MSG_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = Utc::now().timestamp_micros();
    format!("qmsg-{ts}-{seq:04}")
}

/// Publishes a message into the durable SQLite queue inside an atomic `BEGIN IMMEDIATE` transaction.
#[allow(clippy::too_many_arguments)]
pub fn durable_queue_publish(
    conn: &Connection,
    tenant_id: &str,
    queue_name: &str,
    routing_key: &str,
    payload: &Value,
    headers: &BTreeMap<String, Value>,
    priority: i64,
    delay_secs: i64,
    max_deliveries: u32,
    dedup_id: Option<&str>,
    now_unix: i64,
) -> Result<(String, bool), EngineError> {
    init_durable_queue_schema(conn)?;
    let tid = if tenant_id.trim().is_empty() {
        DEFAULT_TENANT_ID
    } else {
        tenant_id.trim()
    };
    let max_del = max_deliveries.max(1);
    let visible_at = now_unix.saturating_add(delay_secs.max(0));
    let payload_json = serde_json::to_string(payload).unwrap_or_else(|_| "null".into());
    let headers_json = serde_json::to_string(headers).unwrap_or_else(|_| "{}".into());

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| EngineError::Storage(format!("queue publish BEGIN failed: {e}")))?;

    let tx_res = (|| -> Result<(String, bool), EngineError> {
        if let Some(did) = dedup_id.filter(|s| !s.trim().is_empty()) {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT id FROM durable_queue_messages
                     WHERE tenant_id = ?1 AND queue_name = ?2 AND dedup_id = ?3
                     LIMIT 1",
                    params![tid, queue_name, did],
                    |row| row.get(0),
                )
                .ok();
            if let Some(existing_id) = existing {
                return Ok((existing_id, true));
            }
        }
        let msg_id = generate_queue_msg_id();
        conn.execute(
            "INSERT INTO durable_queue_messages (
                id, tenant_id, queue_name, routing_key, payload_json, headers_json,
                dedup_id, priority, status, delivery_count, max_deliveries,
                receipt_handle, visible_at_unix, lease_expires_at_unix,
                created_at_unix, updated_at_unix, last_error
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'ready', 0, ?9, NULL, ?10, NULL, ?11, ?11, NULL)",
            params![
                msg_id,
                tid,
                queue_name,
                routing_key,
                payload_json,
                headers_json,
                dedup_id.filter(|s| !s.trim().is_empty()),
                priority,
                i64::from(max_del),
                visible_at,
                now_unix
            ],
        )
        .map_err(|e| EngineError::Storage(format!("queue publish insert failed: {e}")))?;
        Ok((msg_id, false))
    })();

    match tx_res {
        Ok(res) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| EngineError::Storage(format!("queue publish COMMIT failed: {e}")))?;
            Ok(res)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Reclaims expired visibility leases (requeueing if `delivery_count < max_deliveries`, or routing
/// automatically to `dead_lettered` once `delivery_count >= max_deliveries`), then atomically
/// leases up to `max_messages` ready messages with a fresh `receipt_handle`.
pub fn durable_queue_consume(
    conn: &Connection,
    tenant_id: &str,
    queue_name: &str,
    max_messages: usize,
    visibility_timeout_secs: i64,
    now_unix: i64,
) -> Result<(Vec<DurableQueueMessage>, usize), EngineError> {
    init_durable_queue_schema(conn)?;
    let tid = if tenant_id.trim().is_empty() {
        DEFAULT_TENANT_ID
    } else {
        tenant_id.trim()
    };
    let lim = max_messages.clamp(1, 500) as i64;
    let vis_timeout = visibility_timeout_secs.max(1);

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| EngineError::Storage(format!("queue consume BEGIN failed: {e}")))?;

    let tx_res = (|| -> Result<(Vec<DurableQueueMessage>, usize), EngineError> {
        // 1. Auto-DLQ expired in-flight messages that have exhausted max_deliveries
        let dlq_moved = conn
            .execute(
                "UPDATE durable_queue_messages
                 SET status = 'dead_lettered',
                     receipt_handle = NULL,
                     lease_expires_at_unix = NULL,
                     updated_at_unix = ?1,
                     last_error = COALESCE(last_error, 'visibility timeout expired after maxDeliveries')
                 WHERE tenant_id = ?2
                   AND queue_name = ?3
                   AND status = 'in_flight'
                   AND lease_expires_at_unix <= ?1
                   AND delivery_count >= max_deliveries",
                params![now_unix, tid, queue_name],
            )
            .map_err(|e| EngineError::Storage(format!("queue consume auto-DLQ failed: {e}")))?;

        // 2. Requeue expired in-flight messages that still have remaining deliveries
        conn.execute(
            "UPDATE durable_queue_messages
             SET status = 'ready',
                 receipt_handle = NULL,
                 lease_expires_at_unix = NULL,
                 visible_at_unix = ?1,
                 updated_at_unix = ?1
             WHERE tenant_id = ?2
               AND queue_name = ?3
               AND status = 'in_flight'
               AND lease_expires_at_unix <= ?1
               AND delivery_count < max_deliveries",
            params![now_unix, tid, queue_name],
        )
        .map_err(|e| EngineError::Storage(format!("queue consume lease recovery failed: {e}")))?;

        // 3. Select ready messages ordered by priority DESC, created_at ASC, id ASC
        let candidates: Vec<DurableQueueMessage> = {
            let mut stmt = conn
                .prepare(
                    "SELECT id, tenant_id, queue_name, routing_key, payload_json, headers_json,
                            priority, status, delivery_count, max_deliveries, receipt_handle,
                            visible_at_unix, lease_expires_at_unix, created_at_unix, last_error
                     FROM durable_queue_messages
                     WHERE tenant_id = ?1
                       AND queue_name = ?2
                       AND status = 'ready'
                       AND visible_at_unix <= ?3
                     ORDER BY priority DESC, created_at_unix ASC, id ASC
                     LIMIT ?4",
                )
                .map_err(|e| EngineError::Storage(format!("queue consume prepare failed: {e}")))?;
            let rows = stmt
                .query_map(
                    params![tid, queue_name, now_unix, lim],
                    decode_queue_msg_row,
                )
                .map_err(|e| EngineError::Storage(format!("queue consume query failed: {e}")))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| EngineError::Storage(format!("queue row decode: {e}")))?);
            }
            out
        };

        let lease_until = now_unix.saturating_add(vis_timeout);
        let mut leased = Vec::with_capacity(candidates.len());
        for mut msg in candidates {
            let next_del = msg.delivery_count.saturating_add(1);
            let receipt = format!("rcpt-{}-{next_del}", msg.message_id);
            conn.execute(
                "UPDATE durable_queue_messages
                 SET status = 'in_flight',
                     delivery_count = ?1,
                     receipt_handle = ?2,
                     lease_expires_at_unix = ?3,
                     updated_at_unix = ?4
                 WHERE id = ?5",
                params![
                    i64::from(next_del),
                    receipt,
                    lease_until,
                    now_unix,
                    msg.message_id
                ],
            )
            .map_err(|e| EngineError::Storage(format!("queue consume lease update failed: {e}")))?;
            msg.status = "in_flight".to_string();
            msg.delivery_count = next_del;
            msg.receipt_handle = Some(receipt);
            msg.lease_expires_at_unix = Some(lease_until);
            leased.push(msg);
        }

        Ok((leased, dlq_moved))
    })();

    match tx_res {
        Ok(res) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| EngineError::Storage(format!("queue consume COMMIT failed: {e}")))?;
            Ok(res)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Acknowledges an in-flight message strictly matching `(tenant_id, message_id, receipt_handle)`.
pub fn durable_queue_ack(
    conn: &Connection,
    tenant_id: &str,
    message_id: &str,
    receipt_handle: &str,
    now_unix: i64,
) -> Result<bool, EngineError> {
    init_durable_queue_schema(conn)?;
    let tid = if tenant_id.trim().is_empty() {
        DEFAULT_TENANT_ID
    } else {
        tenant_id.trim()
    };
    let changed = conn
        .execute(
            "UPDATE durable_queue_messages
             SET status = 'acked',
                 receipt_handle = NULL,
                 lease_expires_at_unix = NULL,
                 updated_at_unix = ?1
             WHERE tenant_id = ?2
               AND id = ?3
               AND status = 'in_flight'
               AND receipt_handle = ?4",
            params![now_unix, tid, message_id, receipt_handle],
        )
        .map_err(|e| EngineError::Storage(format!("queue ack failed: {e}")))?;
    Ok(changed > 0)
}

/// Negatively acknowledges an in-flight message. Routes automatically to `dead_lettered` if
/// `delivery_count >= max_deliveries` or `requeue == false`; otherwise requeues with optional delay.
/// Returns `Ok((updated, routed_to_dlq))`.
#[allow(clippy::too_many_arguments)]
pub fn durable_queue_nack(
    conn: &Connection,
    tenant_id: &str,
    message_id: &str,
    receipt_handle: &str,
    requeue: bool,
    requeue_delay_secs: i64,
    error_reason: Option<&str>,
    now_unix: i64,
) -> Result<(bool, bool), EngineError> {
    init_durable_queue_schema(conn)?;
    let tid = if tenant_id.trim().is_empty() {
        DEFAULT_TENANT_ID
    } else {
        tenant_id.trim()
    };
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| EngineError::Storage(format!("queue nack BEGIN failed: {e}")))?;

    let tx_res = (|| -> Result<(bool, bool), EngineError> {
        let info: Option<(i64, i64)> = conn
            .query_row(
                "SELECT delivery_count, max_deliveries
                 FROM durable_queue_messages
                 WHERE tenant_id = ?1 AND id = ?2 AND status = 'in_flight' AND receipt_handle = ?3",
                params![tid, message_id, receipt_handle],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();
        let Some((delivery_count, max_deliveries)) = info else {
            return Ok((false, false));
        };
        let to_dlq = !requeue || delivery_count >= max_deliveries;
        if to_dlq {
            let err_msg = error_reason.unwrap_or("nacked after reaching maxDeliveries");
            conn.execute(
                "UPDATE durable_queue_messages
                 SET status = 'dead_lettered',
                     receipt_handle = NULL,
                     lease_expires_at_unix = NULL,
                     updated_at_unix = ?1,
                     last_error = ?2
                 WHERE tenant_id = ?3 AND id = ?4",
                params![now_unix, err_msg, tid, message_id],
            )
            .map_err(|e| EngineError::Storage(format!("queue nack DLQ update failed: {e}")))?;
        } else {
            let next_visible = now_unix.saturating_add(requeue_delay_secs.max(0));
            conn.execute(
                "UPDATE durable_queue_messages
                 SET status = 'ready',
                     receipt_handle = NULL,
                     lease_expires_at_unix = NULL,
                     visible_at_unix = ?1,
                     updated_at_unix = ?2,
                     last_error = ?3
                 WHERE tenant_id = ?4 AND id = ?5",
                params![next_visible, now_unix, error_reason, tid, message_id],
            )
            .map_err(|e| EngineError::Storage(format!("queue nack requeue failed: {e}")))?;
        }
        Ok((true, to_dlq))
    })();

    match tx_res {
        Ok(res) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| EngineError::Storage(format!("queue nack COMMIT failed: {e}")))?;
            Ok(res)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Lists dead-lettered messages for `(tenant_id, queue_name)` ordered deterministically.
pub fn durable_queue_list_dlq(
    conn: &Connection,
    tenant_id: &str,
    queue_name: &str,
    limit: usize,
) -> Result<Vec<DurableQueueMessage>, EngineError> {
    init_durable_queue_schema(conn)?;
    let tid = if tenant_id.trim().is_empty() {
        DEFAULT_TENANT_ID
    } else {
        tenant_id.trim()
    };
    let lim = limit.clamp(1, 500) as i64;
    let mut stmt = conn
        .prepare(
            "SELECT id, tenant_id, queue_name, routing_key, payload_json, headers_json,
                    priority, status, delivery_count, max_deliveries, receipt_handle,
                    visible_at_unix, lease_expires_at_unix, created_at_unix, last_error
             FROM durable_queue_messages
             WHERE tenant_id = ?1 AND queue_name = ?2 AND status = 'dead_lettered'
             ORDER BY created_at_unix ASC, id ASC
             LIMIT ?3",
        )
        .map_err(|e| EngineError::Storage(format!("queue dlq list prepare failed: {e}")))?;
    let rows = stmt
        .query_map(params![tid, queue_name, lim], decode_queue_msg_row)
        .map_err(|e| EngineError::Storage(format!("queue dlq list query failed: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| EngineError::Storage(format!("queue dlq row decode: {e}")))?);
    }
    Ok(out)
}

/// Requeues a dead-lettered message back to `ready` with reset delivery counter.
pub fn durable_queue_requeue_dlq(
    conn: &Connection,
    tenant_id: &str,
    message_id: &str,
    now_unix: i64,
) -> Result<bool, EngineError> {
    init_durable_queue_schema(conn)?;
    let tid = if tenant_id.trim().is_empty() {
        DEFAULT_TENANT_ID
    } else {
        tenant_id.trim()
    };
    let changed = conn
        .execute(
            "UPDATE durable_queue_messages
             SET status = 'ready',
                 delivery_count = 0,
                 receipt_handle = NULL,
                 lease_expires_at_unix = NULL,
                 visible_at_unix = ?1,
                 updated_at_unix = ?1
             WHERE tenant_id = ?2 AND id = ?3 AND status = 'dead_lettered'",
            params![now_unix, tid, message_id],
        )
        .map_err(|e| EngineError::Storage(format!("queue dlq requeue failed: {e}")))?;
    Ok(changed > 0)
}

/// Returns queue lifecycle counts for `(tenant_id, queue_name)`.
pub fn durable_queue_stats(
    conn: &Connection,
    tenant_id: &str,
    queue_name: &str,
) -> Result<DurableQueueStats, EngineError> {
    init_durable_queue_schema(conn)?;
    let tid = if tenant_id.trim().is_empty() {
        DEFAULT_TENANT_ID
    } else {
        tenant_id.trim()
    };
    let mut stats = DurableQueueStats {
        tenant_id: tid.to_string(),
        queue: queue_name.to_string(),
        ready: 0,
        in_flight: 0,
        acked: 0,
        dead_lettered: 0,
    };
    let mut stmt = conn
        .prepare(
            "SELECT status, COUNT(*) FROM durable_queue_messages
             WHERE tenant_id = ?1 AND queue_name = ?2
             GROUP BY status",
        )
        .map_err(|e| EngineError::Storage(format!("queue stats prepare failed: {e}")))?;
    let rows = stmt
        .query_map(params![tid, queue_name], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|e| EngineError::Storage(format!("queue stats query failed: {e}")))?;
    for r in rows {
        let (st, cnt) = r.map_err(|e| EngineError::Storage(format!("queue stats row: {e}")))?;
        let c = cnt.max(0) as u64;
        match st.as_str() {
            "ready" => stats.ready = c,
            "in_flight" => stats.in_flight = c,
            "acked" => stats.acked = c,
            "dead_lettered" => stats.dead_lettered = c,
            _ => {}
        }
    }
    Ok(stats)
}

fn decode_queue_msg_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DurableQueueMessage> {
    let payload_str: String = row.get(4)?;
    let headers_str: String = row.get(5)?;
    Ok(DurableQueueMessage {
        message_id: row.get(0)?,
        tenant_id: row.get(1)?,
        queue: row.get(2)?,
        routing_key: row.get(3)?,
        payload: serde_json::from_str(&payload_str).unwrap_or(Value::Null),
        headers: serde_json::from_str(&headers_str).unwrap_or_default(),
        priority: row.get(6)?,
        status: row.get(7)?,
        delivery_count: row.get::<_, i64>(8)?.max(0) as u32,
        max_deliveries: row.get::<_, i64>(9)?.max(1) as u32,
        receipt_handle: row.get(10)?,
        visible_at_unix: row.get(11)?,
        lease_expires_at_unix: row.get(12)?,
        created_at_unix: row.get(13)?,
        last_error: row.get(14)?,
    })
}

/// Executes `n8n-nodes-base.amqp`, `n8n-nodes-base.queuePublish`, `n8n-nodes-base.queueConsume`,
/// `n8n-nodes-base.queueAck`, and `n8n-nodes-base.queueNack`.
pub fn exec_durable_queue_node(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    sql_pool: &SqlConnectionPool,
    options: &ExecutionOptions,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let default_op = match node.node_type.as_str() {
        "n8n-nodes-base.queuePublish" => "publish",
        "n8n-nodes-base.queueConsume" => "consume",
        "n8n-nodes-base.queueAck" => "ack",
        "n8n-nodes-base.queueNack" => "nack",
        _ => "publish",
    };
    let operation = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or(default_op);

    let db_key = params
        .get("dbPath")
        .or_else(|| params.get("options").and_then(|o| o.get("dbPath")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or(options.sql_db_path.as_deref())
        .unwrap_or(":memory:");

    let tenant_id = params
        .get("tenantId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TENANT_ID);

    let queue_name = params
        .get("queue")
        .or_else(|| params.get("queueName"))
        .or_else(|| params.get("sink"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");

    let base_now_unix = params
        .get("nowOverrideUnix")
        .and_then(Value::as_i64)
        .or_else(|| options.now_override.map(|dt| dt.timestamp()))
        .or_else(|| meta.and_then(|m| m.now_override).map(|dt| dt.timestamp()))
        .unwrap_or_else(|| Utc::now().timestamp());

    let effective_items = if items.is_empty() {
        vec![json!({})]
    } else {
        items.to_vec()
    };

    match operation {
        "publish" | "send" => {
            let mut out = Vec::with_capacity(effective_items.len());
            for (idx, item) in effective_items.iter().enumerate() {
                let ctx = ExprContext::new(item, &effective_items, idx, node_outputs, meta);
                let payload = match params.get("payload").or_else(|| params.get("message")) {
                    Some(p) => evaluate_value(p, &ctx)?,
                    None => item.clone(),
                };
                let routing_key = params
                    .get("routingKey")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .unwrap_or_default();
                let priority = params
                    .get("priority")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                let delay_secs = params
                    .get("delaySeconds")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let max_deliveries = params
                    .get("maxDeliveries")
                    .and_then(Value::as_u64)
                    .unwrap_or(3)
                    .clamp(1, 100) as u32;
                let dedup_id = params
                    .get("dedupId")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .filter(|s| !s.is_empty());
                let mut headers = BTreeMap::new();
                if let Some(hval) = params.get("headers") {
                    let evaluated = evaluate_value(hval, &ctx)?;
                    if let Some(map) = evaluated.as_object() {
                        for (k, v) in map {
                            headers.insert(k.clone(), v.clone());
                        }
                    }
                }
                let (msg_id, deduplicated) = sql_pool.with_connection(db_key, |conn| {
                    durable_queue_publish(
                        conn,
                        tenant_id,
                        queue_name,
                        &routing_key,
                        &payload,
                        &headers,
                        priority,
                        delay_secs,
                        max_deliveries,
                        dedup_id.as_deref(),
                        base_now_unix,
                    )
                })?;
                out.push(json!({
                    "messageId": msg_id,
                    "tenantId": tenant_id,
                    "queue": queue_name,
                    "routingKey": routing_key,
                    "status": "ready",
                    "maxDeliveries": max_deliveries,
                    "deduplicated": deduplicated,
                    "payload": payload,
                }));
            }
            Ok(NodeExecOutcome::single(out))
        }
        "consume" | "receive" => {
            let max_messages = params
                .get("maxMessages")
                .or_else(|| params.get("batchSize"))
                .and_then(Value::as_u64)
                .unwrap_or(10)
                .clamp(1, 500) as usize;
            let vis_timeout = params
                .get("visibilityTimeoutSeconds")
                .and_then(Value::as_i64)
                .unwrap_or(30)
                .max(1);
            let time_advance = params
                .get("advanceClockSeconds")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let now_unix = base_now_unix.saturating_add(time_advance);

            let (msgs, _dlq_moved) = sql_pool.with_connection(db_key, |conn| {
                durable_queue_consume(
                    conn,
                    tenant_id,
                    queue_name,
                    max_messages,
                    vis_timeout,
                    now_unix,
                )
            })?;
            let out: Vec<Value> = msgs
                .into_iter()
                .map(|m| {
                    json!({
                        "messageId": m.message_id,
                        "tenantId": m.tenant_id,
                        "queue": m.queue,
                        "routingKey": m.routing_key,
                        "payload": m.payload,
                        "headers": m.headers,
                        "priority": m.priority,
                        "deliveryCount": m.delivery_count,
                        "maxDeliveries": m.max_deliveries,
                        "receiptHandle": m.receipt_handle,
                        "leaseExpiresAtUnix": m.lease_expires_at_unix,
                    })
                })
                .collect();
            Ok(NodeExecOutcome::single(out))
        }
        "ack" => {
            let mut out = Vec::with_capacity(effective_items.len());
            for (idx, item) in effective_items.iter().enumerate() {
                let ctx = ExprContext::new(item, &effective_items, idx, node_outputs, meta);
                let msg_id = params
                    .get("messageId")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .or_else(|| item.get("messageId").map(value_to_string))
                    .unwrap_or_default();
                let receipt = params
                    .get("receiptHandle")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .or_else(|| item.get("receiptHandle").map(value_to_string))
                    .unwrap_or_default();
                let acked = sql_pool.with_connection(db_key, |conn| {
                    durable_queue_ack(conn, tenant_id, &msg_id, &receipt, base_now_unix)
                })?;
                if !acked
                    && params
                        .get("strictReceipt")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!(
                            "ack rejected for message '{msg_id}': stale or invalid receiptHandle"
                        ),
                    });
                }
                let mut obj = item.as_object().cloned().unwrap_or_default();
                obj.insert("acked".into(), Value::Bool(acked));
                obj.insert(
                    "status".into(),
                    Value::String(if acked { "acked" } else { "rejected" }.to_string()),
                );
                out.push(Value::Object(obj));
            }
            Ok(NodeExecOutcome::single(out))
        }
        "nack" => {
            let requeue = params
                .get("requeue")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let requeue_delay = params
                .get("requeueDelaySeconds")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let mut out = Vec::with_capacity(effective_items.len());
            for (idx, item) in effective_items.iter().enumerate() {
                let ctx = ExprContext::new(item, &effective_items, idx, node_outputs, meta);
                let msg_id = params
                    .get("messageId")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .or_else(|| item.get("messageId").map(value_to_string))
                    .unwrap_or_default();
                let receipt = params
                    .get("receiptHandle")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .or_else(|| item.get("receiptHandle").map(value_to_string))
                    .unwrap_or_default();
                let err_reason = params
                    .get("error")
                    .or_else(|| params.get("reason"))
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .filter(|s| !s.is_empty());
                let (updated, dead_lettered) = sql_pool.with_connection(db_key, |conn| {
                    durable_queue_nack(
                        conn,
                        tenant_id,
                        &msg_id,
                        &receipt,
                        requeue,
                        requeue_delay,
                        err_reason.as_deref(),
                        base_now_unix,
                    )
                })?;
                let mut obj = item.as_object().cloned().unwrap_or_default();
                obj.insert("nacked".into(), Value::Bool(updated));
                obj.insert("deadLettered".into(), Value::Bool(dead_lettered));
                obj.insert(
                    "status".into(),
                    Value::String(
                        if !updated {
                            "rejected"
                        } else if dead_lettered {
                            "dead_lettered"
                        } else {
                            "ready"
                        }
                        .to_string(),
                    ),
                );
                out.push(Value::Object(obj));
            }
            Ok(NodeExecOutcome::single(out))
        }
        "dlqList" => {
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
            let msgs = sql_pool.with_connection(db_key, |conn| {
                durable_queue_list_dlq(conn, tenant_id, queue_name, limit)
            })?;
            let out: Vec<Value> = msgs
                .into_iter()
                .map(|m| {
                    json!({
                        "messageId": m.message_id,
                        "queue": m.queue,
                        "payload": m.payload,
                        "deliveryCount": m.delivery_count,
                        "maxDeliveries": m.max_deliveries,
                        "status": m.status,
                        "lastError": m.last_error,
                    })
                })
                .collect();
            Ok(NodeExecOutcome::single(out))
        }
        "dlqRequeue" => {
            let mut out = Vec::with_capacity(effective_items.len());
            for (idx, item) in effective_items.iter().enumerate() {
                let ctx = ExprContext::new(item, &effective_items, idx, node_outputs, meta);
                let msg_id = params
                    .get("messageId")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .or_else(|| item.get("messageId").map(value_to_string))
                    .unwrap_or_default();
                let requeued = sql_pool.with_connection(db_key, |conn| {
                    durable_queue_requeue_dlq(conn, tenant_id, &msg_id, base_now_unix)
                })?;
                out.push(json!({
                    "messageId": msg_id,
                    "requeued": requeued,
                }));
            }
            Ok(NodeExecOutcome::single(out))
        }
        "reclaimExpired" => {
            let (msgs, dlq_moved) = sql_pool.with_connection(db_key, |conn| {
                let (m, d) =
                    durable_queue_consume(conn, tenant_id, queue_name, 1, 30, base_now_unix)?;
                let st = durable_queue_stats(conn, tenant_id, queue_name)?;
                Ok(((m.len(), st), d))
            })?;
            Ok(NodeExecOutcome::single(vec![json!({
                "queue": queue_name,
                "consumedCount": msgs.0,
                "movedToDlq": dlq_moved,
                "stats": msgs.1,
            })]))
        }
        "stats" => {
            let stats = sql_pool.with_connection(db_key, |conn| {
                durable_queue_stats(conn, tenant_id, queue_name)
            })?;
            Ok(NodeExecOutcome::single(vec![
                serde_json::to_value(stats).unwrap_or_else(|_| json!({}))
            ]))
        }
        other => Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: format!("unsupported durable queue operation '{other}'"),
        }),
    }
}

#[allow(dead_code)]
fn _ensure_is_truthy_imported(v: &Value) -> bool {
    is_truthy(v)
}
