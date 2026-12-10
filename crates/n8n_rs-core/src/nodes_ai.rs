use crate::code_node::execute_code_node;
use crate::engine::{execute_workflow_with_options, ExecutionOptions};
use crate::error::EngineError;
use crate::expr::{
    eval_raw_expression, evaluate_value, value_to_f64, value_to_string, ExprContext,
    ExprRuntimeMeta,
};
use crate::http_client::{
    execute_http_request_with_policy, HttpRequestSpec, HttpSecurityPolicy, RecordedHttpRequest,
};
use crate::nodes::NodeExecOutcome;
use crate::storage::{redact_credential_secrets, redact_secrets_in_value, CredentialRecord};
use crate::workflow::{OnErrorMode, WorkflowNode};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Default embedding dimensionality for deterministic local test-embedding mode.
pub const DEFAULT_LOCAL_EMBEDDING_DIMS: usize = 32;
/// Hard safety cap on AI agent tool-calling iterations.
pub const MAX_AGENT_ITERATIONS_CAP: usize = 50;
/// Default AI agent max iterations matching upstream n8n.
pub const DEFAULT_AGENT_MAX_ITERATIONS: usize = 10;
/// Default hard byte cap for assembled OpenAI-compatible SSE streams (4 MiB).
pub const DEFAULT_MAX_SSE_BYTES: usize = 4 * 1024 * 1024;
/// Default hard chunk/token event cap for OpenAI-compatible SSE streams.
pub const DEFAULT_MAX_SSE_CHUNKS: usize = 100_000;

/// Assembled assistant message reconstructed from an OpenAI-compatible SSE stream
/// (`text/event-stream` with `data: {"choices":[{"delta":{...}}]}` and `data: [DONE]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SseAssembledMessage {
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish_reason: Option<String>,
    pub chunk_count: usize,
    pub done_received: bool,
    pub assembled_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Value>,
}

#[derive(Debug, Default)]
struct SseToolCallBuilder {
    id: String,
    call_type: String,
    name: String,
    arguments: String,
}

/// Parses an OpenAI-compatible Server-Sent Events (`text/event-stream`) payload into a single
/// assembled assistant message, enforcing hard `max_bytes` and `max_chunks` limits.
/// Supports incremental `delta.content`, incremental `delta.tool_calls`, `usage`, SSE comments,
/// multi-line `data:` frames, CRLF/LF line endings, and `data: [DONE]` termination.
pub fn parse_openai_sse_stream(
    raw: &str,
    max_bytes: usize,
    max_chunks: usize,
) -> Result<SseAssembledMessage, EngineError> {
    let byte_cap = max_bytes.max(1);
    let chunk_cap = max_chunks.max(1);
    if raw.len() > byte_cap {
        return Err(EngineError::HttpResponseLimitExceeded {
            max_bytes: byte_cap,
        });
    }

    let mut role = "assistant".to_string();
    let mut content = String::new();
    let mut tool_builders: BTreeMap<usize, SseToolCallBuilder> = BTreeMap::new();
    let mut finish_reason: Option<String> = None;
    let mut model: Option<String> = None;
    let mut usage: Option<Value> = None;
    let mut chunk_count = 0usize;
    let mut assembled_bytes = 0usize;
    let mut done_received = false;

    let mut data_lines: Vec<&str> = Vec::new();

    let flush_event = |lines: &mut Vec<&str>,
                       role: &mut String,
                       content: &mut String,
                       tool_builders: &mut BTreeMap<usize, SseToolCallBuilder>,
                       finish_reason: &mut Option<String>,
                       model: &mut Option<String>,
                       usage: &mut Option<Value>,
                       chunk_count: &mut usize,
                       assembled_bytes: &mut usize,
                       done_received: &mut bool|
     -> Result<bool, EngineError> {
        if lines.is_empty() {
            return Ok(false);
        }
        let payload = lines.join("\n");
        lines.clear();
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        if trimmed == "[DONE]" {
            *done_received = true;
            return Ok(true);
        }

        let val: Value =
            serde_json::from_str(trimmed).map_err(|e| EngineError::NodeExecutionFailed {
                node: "ai_agent_sse".to_string(),
                message: format!("invalid JSON in SSE data frame: {e}"),
            })?;

        if let Some(err_obj) = val.get("error") {
            let err_msg = err_obj
                .get("message")
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_else(|| err_obj.to_string());
            return Err(EngineError::NodeExecutionFailed {
                node: "ai_agent_sse".to_string(),
                message: format!("SSE stream error: {err_msg}"),
            });
        }

        if let Some(m) = val.get("model").and_then(Value::as_str) {
            if !m.is_empty() {
                *model = Some(m.to_string());
            }
        }
        if let Some(u) = val.get("usage") {
            if !u.is_null() {
                *usage = Some(u.clone());
            }
        }

        let Some(first_choice) = val
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
        else {
            return Ok(false);
        };

        if let Some(fr) = first_choice.get("finish_reason").and_then(Value::as_str) {
            if !fr.is_empty() {
                *finish_reason = Some(fr.to_string());
            }
        }

        let delta = first_choice
            .get("delta")
            .or_else(|| first_choice.get("message"));
        let Some(delta_obj) = delta.and_then(Value::as_object) else {
            return Ok(false);
        };

        let mut counted_this_frame = false;

        if let Some(r) = delta_obj.get("role").and_then(Value::as_str) {
            if !r.is_empty() {
                *role = r.to_string();
            }
        }

        if let Some(piece) = delta_obj.get("content").and_then(Value::as_str) {
            if !piece.is_empty() {
                *chunk_count = chunk_count.saturating_add(1);
                counted_this_frame = true;
                if *chunk_count > chunk_cap {
                    return Err(EngineError::NodeExecutionFailed {
                        node: "ai_agent_sse".to_string(),
                        message: format!(
                            "SSE stream exceeded maximum chunk/token limit ({chunk_cap})"
                        ),
                    });
                }
                *assembled_bytes = assembled_bytes.saturating_add(piece.len());
                if *assembled_bytes > byte_cap {
                    return Err(EngineError::HttpResponseLimitExceeded {
                        max_bytes: byte_cap,
                    });
                }
                content.push_str(piece);
            }
        }

        if let Some(tc_arr) = delta_obj.get("tool_calls").and_then(Value::as_array) {
            if !tc_arr.is_empty() && !counted_this_frame {
                *chunk_count = chunk_count.saturating_add(1);
                if *chunk_count > chunk_cap {
                    return Err(EngineError::NodeExecutionFailed {
                        node: "ai_agent_sse".to_string(),
                        message: format!(
                            "SSE stream exceeded maximum chunk/token limit ({chunk_cap})"
                        ),
                    });
                }
            }
            for (fallback_idx, tc) in tc_arr.iter().enumerate() {
                let idx = tc
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(fallback_idx);
                let builder = tool_builders.entry(idx).or_default();
                if let Some(id) = tc.get("id").and_then(Value::as_str) {
                    if !id.is_empty() {
                        builder.id = id.to_string();
                    }
                }
                if let Some(t) = tc.get("type").and_then(Value::as_str) {
                    if !t.is_empty() {
                        builder.call_type = t.to_string();
                    }
                }
                if let Some(func) = tc.get("function") {
                    if let Some(name) = func.get("name").and_then(Value::as_str) {
                        *assembled_bytes = assembled_bytes.saturating_add(name.len());
                        if *assembled_bytes > byte_cap {
                            return Err(EngineError::HttpResponseLimitExceeded {
                                max_bytes: byte_cap,
                            });
                        }
                        builder.name.push_str(name);
                    }
                    if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                        *assembled_bytes = assembled_bytes.saturating_add(args.len());
                        if *assembled_bytes > byte_cap {
                            return Err(EngineError::HttpResponseLimitExceeded {
                                max_bytes: byte_cap,
                            });
                        }
                        builder.arguments.push_str(args);
                    }
                }
            }
        }

        Ok(false)
    };

    for raw_line in raw.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            let stop = flush_event(
                &mut data_lines,
                &mut role,
                &mut content,
                &mut tool_builders,
                &mut finish_reason,
                &mut model,
                &mut usage,
                &mut chunk_count,
                &mut assembled_bytes,
                &mut done_received,
            )?;
            if stop {
                break;
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(value);
        }
    }

    if !done_received && !data_lines.is_empty() {
        let _ = flush_event(
            &mut data_lines,
            &mut role,
            &mut content,
            &mut tool_builders,
            &mut finish_reason,
            &mut model,
            &mut usage,
            &mut chunk_count,
            &mut assembled_bytes,
            &mut done_received,
        )?;
    }

    let tool_calls: Vec<Value> = tool_builders
        .into_iter()
        .map(|(idx, b)| {
            let id = if b.id.is_empty() {
                format!("call_sse_{idx}")
            } else {
                b.id
            };
            let call_type = if b.call_type.is_empty() {
                "function".to_string()
            } else {
                b.call_type
            };
            json!({
                "id": id,
                "type": call_type,
                "function": {
                    "name": b.name,
                    "arguments": b.arguments
                }
            })
        })
        .collect();

    Ok(SseAssembledMessage {
        role,
        content,
        tool_calls,
        finish_reason,
        chunk_count,
        done_received,
        assembled_bytes,
        model,
        usage,
    })
}

// ============================================================================
// 1. Recursive Character Text Splitter
//    (`@n8n/n8n-nodes-langchain.textSplitterRecursiveCharacterTextSplitter`)
// ============================================================================

/// A single deterministic text chunk produced by [`split_text_recursive`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextChunk {
    pub content: String,
    pub chunk_index: usize,
    pub total_chunks: usize,
    pub char_count: usize,
}

/// Deterministically splits `text` using recursive separators (`\n\n`, `\n`, ` `, `""`)
/// while honoring `chunk_size` (in Unicode scalar values) and `chunk_overlap`.
/// Never panics on empty, multi-byte Unicode, or extreme overlap/size inputs.
pub fn split_text_recursive(
    text: &str,
    chunk_size: usize,
    chunk_overlap: usize,
    separators: &[String],
    keep_separator: bool,
) -> Vec<TextChunk> {
    if text.is_empty() {
        return Vec::new();
    }
    let eff_size = chunk_size.max(1);
    let eff_overlap = chunk_overlap.min(eff_size.saturating_sub(1));

    let default_seps = [
        "\n\n".to_string(),
        "\n".to_string(),
        " ".to_string(),
        String::new(),
    ];
    let active_seps: Vec<&str> = if separators.is_empty() {
        default_seps.iter().map(String::as_str).collect()
    } else {
        let mut s: Vec<&str> = separators.iter().map(String::as_str).collect();
        if !s.contains(&"") {
            s.push("");
        }
        s
    };

    let raw_chunks =
        split_recursive_inner(text, eff_size, eff_overlap, &active_seps, keep_separator);
    let mut final_chunks: Vec<String> = Vec::with_capacity(raw_chunks.len());
    for chunk in raw_chunks {
        if chunk.is_empty() {
            continue;
        }
        if chunk.chars().count() <= eff_size {
            final_chunks.push(chunk);
        } else {
            final_chunks.extend(split_by_chars(&chunk, eff_size, eff_overlap));
        }
    }

    let total = final_chunks.len();
    final_chunks
        .into_iter()
        .enumerate()
        .map(|(idx, content)| {
            let char_count = content.chars().count();
            TextChunk {
                content,
                chunk_index: idx,
                total_chunks: total,
                char_count,
            }
        })
        .collect()
}

fn split_by_chars(text: &str, chunk_size: usize, chunk_overlap: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    let eff_size = chunk_size.max(1);
    let step = eff_size
        .saturating_sub(chunk_overlap.min(eff_size.saturating_sub(1)))
        .max(1);
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < chars.len() {
        let end = start.saturating_add(eff_size).min(chars.len());
        if let Some(slice) = chars.get(start..end) {
            let s: String = slice.iter().collect();
            if !s.is_empty() {
                out.push(s);
            }
        }
        if end >= chars.len() {
            break;
        }
        start = start.saturating_add(step);
    }
    out
}

fn split_recursive_inner(
    text: &str,
    chunk_size: usize,
    chunk_overlap: usize,
    separators: &[&str],
    keep_separator: bool,
) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    if text.chars().count() <= chunk_size {
        return vec![text.to_string()];
    }

    let mut chosen_sep = "";
    let mut next_seps: &[&str] = &[];
    for (i, &sep) in separators.iter().enumerate() {
        if sep.is_empty() {
            chosen_sep = "";
            next_seps = &[];
            break;
        }
        if text.contains(sep) {
            chosen_sep = sep;
            next_seps = separators.get(i + 1..).unwrap_or(&[]);
            break;
        }
    }

    if chosen_sep.is_empty() {
        return split_by_chars(text, chunk_size, chunk_overlap);
    }

    let pieces: Vec<String> = if keep_separator {
        let raw_parts: Vec<&str> = text.split(chosen_sep).collect();
        let mut kept = Vec::with_capacity(raw_parts.len());
        for (i, part) in raw_parts.iter().enumerate() {
            if i == 0 {
                if !part.is_empty() {
                    kept.push((*part).to_string());
                }
            } else {
                kept.push(format!("{chosen_sep}{part}"));
            }
        }
        kept
    } else {
        text.split(chosen_sep)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    };

    let join_sep = if keep_separator { "" } else { chosen_sep };
    let mut final_chunks: Vec<String> = Vec::new();
    let mut good_splits: Vec<String> = Vec::new();

    for piece in pieces {
        if piece.chars().count() <= chunk_size {
            good_splits.push(piece);
        } else {
            if !good_splits.is_empty() {
                final_chunks.extend(merge_splits(
                    &good_splits,
                    join_sep,
                    chunk_size,
                    chunk_overlap,
                ));
                good_splits.clear();
            }
            if next_seps.is_empty() {
                final_chunks.extend(split_by_chars(&piece, chunk_size, chunk_overlap));
            } else {
                final_chunks.extend(split_recursive_inner(
                    &piece,
                    chunk_size,
                    chunk_overlap,
                    next_seps,
                    keep_separator,
                ));
            }
        }
    }

    if !good_splits.is_empty() {
        final_chunks.extend(merge_splits(
            &good_splits,
            join_sep,
            chunk_size,
            chunk_overlap,
        ));
    }

    final_chunks
}

fn merge_splits(
    splits: &[String],
    join_sep: &str,
    chunk_size: usize,
    chunk_overlap: usize,
) -> Vec<String> {
    let sep_len = join_sep.chars().count();
    let mut docs: Vec<String> = Vec::new();
    let mut current: VecDeque<String> = VecDeque::new();
    let mut current_len = 0usize;

    for piece in splits {
        let piece_len = piece.chars().count();
        let added_len = if current.is_empty() {
            piece_len
        } else {
            piece_len.saturating_add(sep_len)
        };

        if !current.is_empty() && current_len.saturating_add(added_len) > chunk_size {
            let joined = join_deque(&current, join_sep);
            if !joined.is_empty() {
                docs.push(joined);
            }
            while !current.is_empty()
                && (current_len > chunk_overlap
                    || current_len
                        .saturating_add(sep_len)
                        .saturating_add(piece_len)
                        > chunk_size)
            {
                if let Some(removed) = current.pop_front() {
                    let rem_len = removed.chars().count();
                    let sub = if current.is_empty() {
                        rem_len
                    } else {
                        rem_len.saturating_add(sep_len)
                    };
                    current_len = current_len.saturating_sub(sub);
                }
            }
        }

        let inc = if current.is_empty() {
            piece_len
        } else {
            piece_len.saturating_add(sep_len)
        };
        current.push_back(piece.clone());
        current_len = current_len.saturating_add(inc);
    }

    if !current.is_empty() {
        let joined = join_deque(&current, join_sep);
        if !joined.is_empty() {
            docs.push(joined);
        }
    }

    docs
}

fn join_deque(parts: &VecDeque<String>, sep: &str) -> String {
    let mut out = String::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        out.push_str(p);
    }
    out
}

/// Executes `@n8n/n8n-nodes-langchain.textSplitterRecursiveCharacterTextSplitter`.
pub fn exec_text_splitter(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let chunk_size = params
        .get("chunkSize")
        .and_then(Value::as_u64)
        .map(|v| (v as usize).max(1))
        .unwrap_or(1000);
    let chunk_overlap = params
        .get("chunkOverlap")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(200);
    let keep_separator = params
        .get("keepSeparator")
        .or_else(|| params.get("options").and_then(|o| o.get("keepSeparator")))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let separators: Vec<String> = params
        .get("separators")
        .or_else(|| params.get("options").and_then(|o| o.get("separators")))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let text_field = params
        .get("textField")
        .or_else(|| params.get("inputField"))
        .and_then(Value::as_str);

    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let text = if let Some(expr_val) = params.get("text") {
            value_to_string(&evaluate_value(expr_val, &ctx)?)
        } else if let Some(field) = text_field {
            item.get(field).map(value_to_string).unwrap_or_default()
        } else {
            item.get("pageContent")
                .or_else(|| item.get("text"))
                .or_else(|| item.get("content"))
                .or_else(|| item.get("body"))
                .map(value_to_string)
                .unwrap_or_default()
        };

        let base_meta = extract_metadata_map(item);
        let base_id = item
            .get("id")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| format!("doc-{idx}"));

        let chunks = split_text_recursive(
            &text,
            chunk_size,
            chunk_overlap,
            &separators,
            keep_separator,
        );
        for chunk in chunks {
            if out.len() >= max_items {
                return Err(EngineError::MaxItemsExceeded {
                    max_items,
                    actual_items: out.len().saturating_add(1),
                    node: node.name.clone(),
                });
            }
            let mut meta_obj = base_meta.clone();
            meta_obj.insert("chunkIndex".to_string(), Value::from(chunk.chunk_index));
            meta_obj.insert("totalChunks".to_string(), Value::from(chunk.total_chunks));
            meta_obj.insert("sourceDocId".to_string(), Value::String(base_id.clone()));

            let mut m = Map::new();
            m.insert(
                "id".to_string(),
                Value::String(format!("{base_id}#chunk-{}", chunk.chunk_index)),
            );
            m.insert(
                "pageContent".to_string(),
                Value::String(chunk.content.clone()),
            );
            m.insert("text".to_string(), Value::String(chunk.content));
            m.insert("chunkIndex".to_string(), Value::from(chunk.chunk_index));
            m.insert("totalChunks".to_string(), Value::from(chunk.total_chunks));
            m.insert("charCount".to_string(), Value::from(chunk.char_count));
            m.insert("metadata".to_string(), Value::Object(meta_obj));
            out.push(Value::Object(m));
        }
    }

    Ok(NodeExecOutcome::single(out))
}

fn extract_metadata_map(item: &Value) -> Map<String, Value> {
    if let Some(meta_obj) = item.get("metadata").and_then(Value::as_object) {
        let mut sorted = BTreeMap::new();
        for (k, v) in meta_obj {
            sorted.insert(k.clone(), v.clone());
        }
        let mut out = Map::new();
        for (k, v) in sorted {
            out.insert(k, v);
        }
        return out;
    }
    let mut sorted = BTreeMap::new();
    if let Some(obj) = item.as_object() {
        for (k, v) in obj {
            if !matches!(
                k.as_str(),
                "pageContent" | "text" | "content" | "embedding" | "binary"
            ) {
                sorted.insert(k.clone(), v.clone());
            }
        }
    }
    let mut out = Map::new();
    for (k, v) in sorted {
        out.insert(k, v);
    }
    out
}

// ============================================================================
// 2. Cosine Similarity & Deterministic Local Embeddings
//    (`@n8n/n8n-nodes-langchain.embeddingsOpenAi`)
// ============================================================================

/// Computes exact scale-normalized cosine similarity in `[-1.0, 1.0]` without overflow/underflow
/// or NaN/Inf propagation. Returns `0.0` for empty, zero-norm, mismatched-length, or non-finite inputs.
pub fn cosine_similarity(a: &[f64], b: &[f64]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut max_a = 0.0_f64;
    let mut max_b = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        if !x.is_finite() || !y.is_finite() {
            return 0.0;
        }
        let ax = x.abs();
        let ay = y.abs();
        if ax > max_a {
            max_a = ax;
        }
        if ay > max_b {
            max_b = ay;
        }
    }
    if max_a == 0.0 || max_b == 0.0 {
        return 0.0;
    }

    let mut dot = 0.0_f64;
    let mut norm_a_sq = 0.0_f64;
    let mut norm_b_sq = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let sx = x / max_a;
        let sy = y / max_b;
        dot += sx * sy;
        norm_a_sq += sx * sx;
        norm_b_sq += sy * sy;
    }
    let denom = norm_a_sq.sqrt() * norm_b_sq.sqrt();
    if !denom.is_finite() || denom == 0.0 || !dot.is_finite() {
        return 0.0;
    }
    let sim = (dot / denom).clamp(-1.0, 1.0);
    if sim == 0.0 {
        0.0
    } else {
        sim
    }
}

fn round6(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    let r = (v * 1_000_000.0).round() / 1_000_000.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

/// Generates a deterministic, unit-normalized local feature-hashed embedding vector for `text`.
/// Semantically overlapping tokens project into the same signed SHA-256 buckets, producing
/// high cosine similarity for matching domain terms and near-zero similarity for unrelated texts.
pub fn deterministic_local_embedding(text: &str, dimensions: usize) -> Vec<f64> {
    let dims = dimensions.clamp(4, 1536);
    let mut vec = vec![0.0_f64; dims];

    let lower = text.to_ascii_lowercase();
    let tokens: Vec<String> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();

    if tokens.is_empty() {
        if let Some(first) = vec.first_mut() {
            *first = 1.0;
        }
        return vec;
    }

    // Project word tokens (weight 1.0) and word bigrams (weight 0.5) into 4 signed SHA-256 buckets
    for tok in &tokens {
        project_feature(&mut vec, tok, 1.0);
    }
    for pair in tokens.windows(2) {
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1)) {
            let bigram = format!("{a}_{b}");
            project_feature(&mut vec, &bigram, 0.5);
        }
    }

    let norm_sq: f64 = vec.iter().map(|v| v * v).sum();
    let norm = norm_sq.sqrt();
    if norm > 0.0 && norm.is_finite() {
        for v in &mut vec {
            *v = round6(*v / norm);
        }
    } else if let Some(first) = vec.first_mut() {
        *first = 1.0;
    }

    vec
}

fn project_feature(vec: &mut [f64], feature: &str, weight: f64) {
    let dims = vec.len();
    if dims == 0 {
        return;
    }
    let digest = Sha256::digest(feature.as_bytes());
    for k in 0..4usize {
        let base = k * 4;
        let b0 = digest.get(base).copied().unwrap_or(0);
        let b1 = digest.get(base + 1).copied().unwrap_or(0);
        let b2 = digest.get(base + 2).copied().unwrap_or(0);
        let idx = (u16::from_be_bytes([b0, b1]) as usize) % dims;
        let sign = if (b2 & 1) == 0 { 1.0 } else { -1.0 };
        if let Some(slot) = vec.get_mut(idx) {
            *slot += sign * weight;
        }
    }
}

fn resolve_openai_endpoint(base_url: &str, suffix: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.ends_with(suffix) {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}{suffix}")
    } else {
        format!("{trimmed}/v1{suffix}")
    }
}

fn resolve_ai_credential_headers(
    node: &WorkflowNode,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(cred_obj) = node.credentials.as_ref().and_then(Value::as_object) else {
        return out;
    };
    for (cred_type_key, ref_val) in cred_obj {
        let lookup_id = ref_val.get("id").and_then(Value::as_str);
        let lookup_name = ref_val.get("name").and_then(Value::as_str);
        let record = lookup_id
            .and_then(|id| credentials.get(id))
            .or_else(|| lookup_name.and_then(|name| credentials.get(name)));
        let Some(cred) = record else {
            continue;
        };
        let effective_type = if cred.cred_type.is_empty() {
            cred_type_key.as_str()
        } else {
            cred.cred_type.as_str()
        };
        match effective_type {
            "openAiApi" | "openAi" | "httpBearerAuth" => {
                if let Some(tok) = cred
                    .data
                    .get("apiKey")
                    .or_else(|| cred.data.get("token"))
                    .and_then(Value::as_str)
                {
                    out.push(("Authorization".to_string(), format!("Bearer {tok}")));
                }
            }
            "httpHeaderAuth" => {
                let header_name = cred
                    .data
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Authorization");
                let header_val = cred.data.get("value").and_then(Value::as_str).unwrap_or("");
                if !header_name.is_empty() {
                    out.push((header_name.to_string(), header_val.to_string()));
                }
            }
            "httpBasicAuth" => {
                let user = cred
                    .data
                    .get("user")
                    .or_else(|| cred.data.get("username"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let pass = cred
                    .data
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let encoded =
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
                out.push(("Authorization".to_string(), format!("Basic {encoded}")));
            }
            _ => {
                if let Some(tok) = cred
                    .data
                    .get("apiKey")
                    .or_else(|| cred.data.get("token"))
                    .and_then(Value::as_str)
                {
                    out.push(("Authorization".to_string(), format!("Bearer {tok}")));
                }
            }
        }
    }
    out
}

/// Executes `@n8n/n8n-nodes-langchain.embeddingsOpenAi`:
/// calls an OpenAI-compatible `/v1/embeddings` HTTP endpoint or deterministic local embedding mode.
#[allow(clippy::too_many_arguments)]
pub fn exec_embeddings_openai(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
    security_policy: &HttpSecurityPolicy,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let on_error = node.effective_on_error();
    let model = params
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("text-embedding-3-small");
    let output_field = params
        .get("outputField")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("embedding");
    let input_field = params
        .get("inputField")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let dimensions = params
        .get("dimensions")
        .or_else(|| params.get("options").and_then(|o| o.get("dimensions")))
        .and_then(Value::as_u64)
        .map(|d| d as usize);
    let force_local = params
        .get("mode")
        .and_then(Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("local"))
        || params
            .get("deterministicLocal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let timeout_ms = params
        .get("options")
        .and_then(|o| o.get("timeout"))
        .and_then(Value::as_u64)
        .unwrap_or(15_000);

    let injected_auth = resolve_ai_credential_headers(node, credentials);

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut errors = Vec::new();
    let mut recorded = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let text = if let Some(expr_val) = params.get("text").or_else(|| params.get("input")) {
            value_to_string(&evaluate_value(expr_val, &ctx)?)
        } else if let Some(field) = input_field {
            item.get(field).map(value_to_string).unwrap_or_default()
        } else {
            item.get("pageContent")
                .or_else(|| item.get("text"))
                .or_else(|| item.get("content"))
                .or_else(|| item.get("query"))
                .map(value_to_string)
                .unwrap_or_default()
        };

        let base_url_opt = params
            .get("baseUrl")
            .or_else(|| params.get("endpoint"))
            .or_else(|| params.get("options").and_then(|o| o.get("baseURL")))
            .or_else(|| params.get("options").and_then(|o| o.get("baseUrl")))
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .filter(|s| !s.trim().is_empty());

        let embedding_res: Result<Vec<f64>, EngineError> = if force_local || base_url_opt.is_none()
        {
            let dims = dimensions.unwrap_or(DEFAULT_LOCAL_EMBEDDING_DIMS);
            Ok(deterministic_local_embedding(&text, dims))
        } else if let Some(ref base_url) = base_url_opt {
            let url = resolve_openai_endpoint(base_url, "/embeddings");
            let mut payload = Map::new();
            payload.insert("model".to_string(), Value::String(model.to_string()));
            payload.insert("input".to_string(), Value::String(text.clone()));
            if let Some(dim) = dimensions {
                payload.insert("dimensions".to_string(), Value::from(dim));
            }
            let body_val = Value::Object(payload);
            let body_str = serde_json::to_string(&body_val).unwrap_or_default();

            let mut wire_headers = BTreeMap::new();
            wire_headers.insert("Content-Type".to_string(), "application/json".to_string());
            let mut logged_headers = wire_headers.clone();
            for (hk, hv) in &injected_auth {
                wire_headers.insert(hk.clone(), hv.clone());
                logged_headers.insert(hk.clone(), "[REDACTED]".to_string());
            }
            let logged_url = redact_credential_secrets(&url, credentials);
            let spec = HttpRequestSpec {
                method: "POST".to_string(),
                url: url.clone(),
                headers: wire_headers,
                query: BTreeMap::new(),
                body: Some(body_str),
                body_json: Some(body_val.clone()),
                timeout_ms,
            };

            match execute_http_request_with_policy(&spec, security_policy) {
                Ok(resp) if resp.status < 400 => {
                    let safe_resp = redact_secrets_in_value(&resp.body_json, credentials);
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "POST".to_string(),
                        url: logged_url,
                        headers: logged_headers,
                        query: BTreeMap::new(),
                        body: Some(body_val),
                        status: Some(resp.status),
                        response_body: Some(safe_resp),
                        error: None,
                    });
                    extract_embedding_from_openai_response(&resp.body_json, &node.name)
                }
                Ok(resp) => {
                    let msg = redact_credential_secrets(
                        &format!("OpenAI embeddings API failed with status {}", resp.status),
                        credentials,
                    );
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "POST".to_string(),
                        url: logged_url,
                        headers: logged_headers,
                        query: BTreeMap::new(),
                        body: Some(body_val),
                        status: Some(resp.status),
                        response_body: Some(redact_secrets_in_value(&resp.body_json, credentials)),
                        error: Some(msg.clone()),
                    });
                    Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: msg,
                    })
                }
                Err(e) => {
                    let msg = redact_credential_secrets(&e.to_string(), credentials);
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "POST".to_string(),
                        url: logged_url,
                        headers: logged_headers,
                        query: BTreeMap::new(),
                        body: Some(body_val),
                        status: None,
                        response_body: None,
                        error: Some(msg),
                    });
                    Err(e)
                }
            }
        } else {
            Ok(deterministic_local_embedding(
                &text,
                dimensions.unwrap_or(DEFAULT_LOCAL_EMBEDDING_DIMS),
            ))
        };

        match embedding_res {
            Ok(vec_f64) => {
                let mut out_obj = item.as_object().cloned().unwrap_or_default();
                let arr: Vec<Value> = vec_f64.iter().map(|&f| Value::from(round6(f))).collect();
                out_obj.insert(
                    "embeddingModel".to_string(),
                    Value::String(model.to_string()),
                );
                out_obj.insert("embeddingDimensions".to_string(), Value::from(arr.len()));
                out_obj.insert(output_field.to_string(), Value::Array(arr));
                regular_out.push(Value::Object(out_obj));
            }
            Err(e) => {
                let is_policy = matches!(
                    e,
                    EngineError::SsrfBlocked { .. } | EngineError::HttpResponseLimitExceeded { .. }
                );
                if is_policy && matches!(on_error, OnErrorMode::StopWorkflow) {
                    return Err(e);
                }
                let safe_msg = redact_credential_secrets(&e.to_string(), credentials);
                handle_ai_item_error(
                    node,
                    on_error,
                    idx,
                    safe_msg,
                    &mut regular_out,
                    &mut error_out,
                    &mut errors,
                )?;
            }
        }
    }

    let outputs = if matches!(on_error, OnErrorMode::ContinueErrorOutput) {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };

    Ok(NodeExecOutcome {
        outputs,
        errors,
        http_requests: recorded,
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    })
}

fn extract_embedding_from_openai_response(
    body: &Value,
    node_name: &str,
) -> Result<Vec<f64>, EngineError> {
    let arr = body
        .get("data")
        .and_then(Value::as_array)
        .and_then(|d| d.first())
        .and_then(|first| first.get("embedding"))
        .and_then(Value::as_array)
        .ok_or_else(|| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: "OpenAI embeddings response missing 'data[0].embedding' float array".into(),
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let Some(f) = v.as_f64() else {
            return Err(EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: "OpenAI embeddings response contains non-numeric vector entry".into(),
            });
        };
        out.push(f);
    }
    Ok(out)
}

// ============================================================================
// 3. In-Memory Vector Store with Deterministic Cosine Top-K & Metadata Filter
//    (`@n8n/n8n-nodes-langchain.vectorStoreInMemory`)
// ============================================================================

/// A document stored inside [`InMemoryVectorStore`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VectorDocument {
    pub id: String,
    pub page_content: String,
    pub metadata: BTreeMap<String, Value>,
    pub embedding: Vec<f64>,
}

/// Ranked similarity search hit returned by [`InMemoryVectorStore::search`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VectorSearchHit {
    pub id: String,
    pub page_content: String,
    pub metadata: BTreeMap<String, Value>,
    pub score: f64,
    pub rank: usize,
}

/// Execution-scoped in-memory vector store shared across nodes in a workflow execution.
#[derive(Default, Clone)]
pub struct InMemoryVectorStore {
    namespaces: Arc<Mutex<BTreeMap<String, Vec<VectorDocument>>>>,
}

impl std::fmt::Debug for InMemoryVectorStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ns_count = self.namespaces.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("InMemoryVectorStore")
            .field("namespaces", &ns_count)
            .finish()
    }
}

impl InMemoryVectorStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Upserts a document into `memory_key` (replacing any existing document with the same `id`).
    /// Returns the total document count in that namespace after upsert.
    pub fn upsert(&self, memory_key: &str, doc: VectorDocument) -> Result<usize, EngineError> {
        let mut guard = self
            .namespaces
            .lock()
            .map_err(|_| EngineError::Storage("vector store lock poisoned".into()))?;
        let docs = guard.entry(memory_key.to_string()).or_default();
        if let Some(existing) = docs.iter_mut().find(|d| d.id == doc.id) {
            *existing = doc;
        } else {
            docs.push(doc);
        }
        Ok(docs.len())
    }

    /// Clears all documents in `memory_key`.
    pub fn clear(&self, memory_key: &str) -> Result<usize, EngineError> {
        let mut guard = self
            .namespaces
            .lock()
            .map_err(|_| EngineError::Storage("vector store lock poisoned".into()))?;
        let removed = guard.remove(memory_key).map(|v| v.len()).unwrap_or(0);
        Ok(removed)
    }

    /// Retrieves top-K documents ranked by cosine similarity with deterministic tie-breaking
    /// (`score DESC`, then `id ASC`), optionally filtered by metadata predicates and `min_score`.
    pub fn search(
        &self,
        memory_key: &str,
        query_embedding: &[f64],
        top_k: usize,
        metadata_filter: Option<&Value>,
        min_score: Option<f64>,
    ) -> Result<Vec<VectorSearchHit>, EngineError> {
        let guard = self
            .namespaces
            .lock()
            .map_err(|_| EngineError::Storage("vector store lock poisoned".into()))?;
        let Some(docs) = guard.get(memory_key) else {
            return Ok(Vec::new());
        };

        let mut scored: Vec<(f64, &VectorDocument)> = Vec::new();
        for doc in docs {
            if let Some(filter) = metadata_filter {
                if !metadata_matches_filter(&doc.metadata, filter) {
                    continue;
                }
            }
            let score = round6(cosine_similarity(query_embedding, &doc.embedding));
            if let Some(min_s) = min_score {
                if score < min_s {
                    continue;
                }
            }
            scored.push((score, doc));
        }

        scored.sort_by(|(sa, da), (sb, db)| sb.total_cmp(sa).then_with(|| da.id.cmp(&db.id)));

        let limit = top_k.max(1);
        let hits = scored
            .into_iter()
            .take(limit)
            .enumerate()
            .map(|(i, (score, doc))| VectorSearchHit {
                id: doc.id.clone(),
                page_content: doc.page_content.clone(),
                metadata: doc.metadata.clone(),
                score,
                rank: i + 1,
            })
            .collect();

        Ok(hits)
    }
}

fn metadata_matches_filter(meta: &BTreeMap<String, Value>, filter: &Value) -> bool {
    let Some(filter_obj) = filter.as_object() else {
        return true;
    };
    for (k, expected) in filter_obj {
        let actual = meta.get(k);
        if let Some(op_obj) = expected.as_object() {
            if let Some(in_arr) = op_obj.get("$in").and_then(Value::as_array) {
                if !actual.is_some_and(|a| in_arr.contains(a)) {
                    return false;
                }
                continue;
            }
            if let Some(ne_val) = op_obj.get("$ne") {
                if actual == Some(ne_val) {
                    return false;
                }
                continue;
            }
            if let Some(gte_val) = op_obj.get("$gte") {
                let ok = actual.is_some_and(|a| {
                    let av = value_to_f64(a);
                    let bv = value_to_f64(gte_val);
                    av.is_finite() && bv.is_finite() && av >= bv
                });
                if !ok {
                    return false;
                }
                continue;
            }
            if let Some(lte_val) = op_obj.get("$lte") {
                let ok = actual.is_some_and(|a| {
                    let av = value_to_f64(a);
                    let bv = value_to_f64(lte_val);
                    av.is_finite() && bv.is_finite() && av <= bv
                });
                if !ok {
                    return false;
                }
                continue;
            }
        }
        if actual != Some(expected) {
            return false;
        }
    }
    true
}

fn parse_embedding_array(val: &Value) -> Option<Vec<f64>> {
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        out.push(elem.as_f64()?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Executes `@n8n/n8n-nodes-langchain.vectorStoreInMemory`.
#[allow(clippy::too_many_arguments)]
pub fn exec_vector_store_in_memory(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    vector_store: &InMemoryVectorStore,
    credentials: &BTreeMap<String, CredentialRecord>,
    security_policy: &HttpSecurityPolicy,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .or_else(|| params.get("operation"))
        .and_then(Value::as_str)
        .unwrap_or("insert");
    let memory_key = params
        .get("memoryKey")
        .or_else(|| params.get("namespace"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let dims = params
        .get("dimensions")
        .and_then(Value::as_u64)
        .map(|d| d as usize)
        .unwrap_or(DEFAULT_LOCAL_EMBEDDING_DIMS);

    let mut recorded_http = Vec::new();
    let run_items: Vec<Value> = if items.is_empty() {
        vec![Value::Object(Map::new())]
    } else {
        items.to_vec()
    };

    match mode {
        "insert" | "upsert" => {
            let clear_first = params
                .get("clearStore")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if clear_first {
                let _ = vector_store.clear(memory_key)?;
            }
            let mut out = Vec::with_capacity(run_items.len());
            for (idx, item) in run_items.iter().enumerate() {
                let ctx = ExprContext::new(item, &run_items, idx, node_outputs, meta);
                let id = params
                    .get("idField")
                    .and_then(Value::as_str)
                    .and_then(|f| item.get(f))
                    .or_else(|| item.get("id"))
                    .map(value_to_string)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("vec-{idx}"));
                let page_content = if let Some(expr_v) = params.get("text") {
                    value_to_string(&evaluate_value(expr_v, &ctx)?)
                } else {
                    item.get("pageContent")
                        .or_else(|| item.get("text"))
                        .or_else(|| item.get("content"))
                        .map(value_to_string)
                        .unwrap_or_default()
                };
                let embedding = item
                    .get("embedding")
                    .and_then(parse_embedding_array)
                    .unwrap_or_else(|| deterministic_local_embedding(&page_content, dims));
                let meta_map = extract_metadata_map(item);
                let mut meta_btree = BTreeMap::new();
                for (k, v) in meta_map {
                    meta_btree.insert(k, v);
                }
                let vec_dim = embedding.len();
                let doc = VectorDocument {
                    id: id.clone(),
                    page_content: page_content.clone(),
                    metadata: meta_btree.clone(),
                    embedding,
                };
                let total_docs = vector_store.upsert(memory_key, doc)?;
                let mut meta_json = Map::new();
                for (k, v) in meta_btree {
                    meta_json.insert(k, v);
                }
                out.push(json!({
                    "id": id,
                    "memoryKey": memory_key,
                    "stored": true,
                    "vectorDimension": vec_dim,
                    "totalDocuments": total_docs,
                    "pageContent": page_content,
                    "metadata": Value::Object(meta_json),
                }));
            }
            Ok(NodeExecOutcome::single(out))
        }
        "load" | "retrieve" | "query" | "search" => {
            let top_k = params
                .get("topK")
                .or_else(|| params.get("options").and_then(|o| o.get("topK")))
                .and_then(Value::as_u64)
                .map(|k| (k as usize).max(1))
                .unwrap_or(4);
            let min_score = params
                .get("minScore")
                .or_else(|| params.get("options").and_then(|o| o.get("minScore")))
                .and_then(Value::as_f64);
            let combine_context = params
                .get("combineContext")
                .or_else(|| params.get("aggregateResults"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let execute_once = params
                .get("options")
                .and_then(|o| o.get("executeOnce"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let iter_count = if execute_once { 1 } else { run_items.len() };

            let mut out = Vec::new();
            for idx in 0..iter_count {
                let item = run_items.get(idx).unwrap_or(&Value::Null);
                let ctx = ExprContext::new(item, &run_items, idx, node_outputs, meta);

                let query_text =
                    if let Some(q_expr) = params.get("prompt").or_else(|| params.get("query")) {
                        value_to_string(&evaluate_value(q_expr, &ctx)?)
                    } else {
                        item.get("query")
                            .or_else(|| item.get("question"))
                            .or_else(|| item.get("prompt"))
                            .or_else(|| item.get("text"))
                            .map(value_to_string)
                            .unwrap_or_default()
                    };

                let filter_val = params
                    .get("metadataFilter")
                    .or_else(|| params.get("filter"))
                    .or_else(|| params.get("options").and_then(|o| o.get("metadataFilter")))
                    .map(|f| evaluate_value(f, &ctx))
                    .transpose()?;

                let query_vec = if let Some(qv) = params
                    .get("queryEmbedding")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .and_then(|v| parse_embedding_array(&v))
                {
                    qv
                } else if let Some(qv) = item.get("queryEmbedding").and_then(parse_embedding_array)
                {
                    qv
                } else if let Some(emb_base) = params
                    .get("embeddingsBaseUrl")
                    .or_else(|| {
                        params
                            .get("options")
                            .and_then(|o| o.get("embeddingsBaseUrl"))
                    })
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .map(|v| value_to_string(&v))
                    .filter(|s| !s.trim().is_empty())
                {
                    let (vec_f64, rec) = fetch_remote_embedding(
                        node,
                        idx,
                        &emb_base,
                        params
                            .get("embeddingModel")
                            .and_then(Value::as_str)
                            .unwrap_or("text-embedding-3-small"),
                        &query_text,
                        credentials,
                        security_policy,
                    )?;
                    recorded_http.push(rec);
                    vec_f64
                } else if let Some(qv) = item.get("embedding").and_then(parse_embedding_array) {
                    if params.get("prompt").is_none() && params.get("query").is_none() {
                        qv
                    } else {
                        deterministic_local_embedding(&query_text, dims)
                    }
                } else {
                    deterministic_local_embedding(&query_text, dims)
                };

                let hits = vector_store.search(
                    memory_key,
                    &query_vec,
                    top_k,
                    filter_val.as_ref(),
                    min_score,
                )?;

                if combine_context {
                    let context = hits
                        .iter()
                        .map(|h| h.page_content.as_str())
                        .collect::<Vec<_>>()
                        .join("\n---\n");
                    let matches_json: Vec<Value> = hits.iter().map(hit_to_json).collect();
                    let mut out_obj = item.as_object().cloned().unwrap_or_default();
                    out_obj.insert("query".to_string(), Value::String(query_text));
                    out_obj.insert("context".to_string(), Value::String(context));
                    out_obj.insert("matchCount".to_string(), Value::from(matches_json.len()));
                    out_obj.insert("matches".to_string(), Value::Array(matches_json));
                    out.push(Value::Object(out_obj));
                } else {
                    for hit in hits {
                        if out.len() >= max_items {
                            return Err(EngineError::MaxItemsExceeded {
                                max_items,
                                actual_items: out.len().saturating_add(1),
                                node: node.name.clone(),
                            });
                        }
                        out.push(hit_to_json(&hit));
                    }
                }
            }

            Ok(NodeExecOutcome {
                outputs: vec![out],
                errors: Vec::new(),
                http_requests: recorded_http,
                sent_emails: Vec::new(),
                webhook_response: None,
                pending_resume: None,
            })
        }
        "clear" => {
            let removed = vector_store.clear(memory_key)?;
            Ok(NodeExecOutcome::single(vec![json!({
                "memoryKey": memory_key,
                "cleared": true,
                "removedCount": removed,
            })]))
        }
        other => Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: format!("unsupported vectorStoreInMemory mode '{other}'"),
        }),
    }
}

fn hit_to_json(hit: &VectorSearchHit) -> Value {
    let mut meta_obj = Map::new();
    for (k, v) in &hit.metadata {
        meta_obj.insert(k.clone(), v.clone());
    }
    json!({
        "id": hit.id,
        "pageContent": hit.page_content,
        "metadata": Value::Object(meta_obj),
        "score": hit.score,
        "rank": hit.rank,
    })
}

fn fetch_remote_embedding(
    node: &WorkflowNode,
    item_idx: usize,
    base_url: &str,
    model: &str,
    text: &str,
    credentials: &BTreeMap<String, CredentialRecord>,
    security_policy: &HttpSecurityPolicy,
) -> Result<(Vec<f64>, RecordedHttpRequest), EngineError> {
    let url = resolve_openai_endpoint(base_url, "/embeddings");
    let body_val = json!({
        "model": model,
        "input": text,
    });
    let body_str = serde_json::to_string(&body_val).unwrap_or_default();
    let injected_auth = resolve_ai_credential_headers(node, credentials);
    let mut wire_headers = BTreeMap::new();
    wire_headers.insert("Content-Type".to_string(), "application/json".to_string());
    let mut logged_headers = wire_headers.clone();
    for (hk, hv) in &injected_auth {
        wire_headers.insert(hk.clone(), hv.clone());
        logged_headers.insert(hk.clone(), "[REDACTED]".to_string());
    }
    let spec = HttpRequestSpec {
        method: "POST".to_string(),
        url: url.clone(),
        headers: wire_headers,
        query: BTreeMap::new(),
        body: Some(body_str),
        body_json: Some(body_val.clone()),
        timeout_ms: 15_000,
    };
    let resp = execute_http_request_with_policy(&spec, security_policy)?;
    let safe_resp = redact_secrets_in_value(&resp.body_json, credentials);
    let rec = RecordedHttpRequest {
        node_name: node.name.clone(),
        item_index: item_idx,
        method: "POST".to_string(),
        url: redact_credential_secrets(&url, credentials),
        headers: logged_headers,
        query: BTreeMap::new(),
        body: Some(body_val),
        status: Some(resp.status),
        response_body: Some(safe_resp),
        error: if resp.status >= 400 {
            Some(format!(
                "embeddings request failed with status {}",
                resp.status
            ))
        } else {
            None
        },
    };
    if resp.status >= 400 {
        return Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: format!("embeddings request failed with status {}", resp.status),
        });
    }
    let vec_f64 = extract_embedding_from_openai_response(&resp.body_json, &node.name)?;
    Ok((vec_f64, rec))
}

// ============================================================================
// 4. AI Agent Multi-Turn Tool-Calling Node (OpenAI-Compatible Wire Protocol)
//    (`@n8n/n8n-nodes-langchain.agent`)
// ============================================================================

/// Executes `@n8n/n8n-nodes-langchain.agent` (and `@n8n/n8n-nodes-langchain.chainLlm`)
/// against any OpenAI-compatible `/v1/chat/completions` endpoint with multi-turn `tools` /
/// `tool_calls`, `maxIterations` safety cap, structured JSON output parsing, and prompt templates.
#[allow(clippy::too_many_arguments)]
pub fn exec_ai_agent(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    options: &ExecutionOptions,
    vector_store: &InMemoryVectorStore,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let on_error = node.effective_on_error();
    let credentials = &options.credentials;
    let security_policy = &options.http_security_policy;
    let injected_auth = resolve_ai_credential_headers(node, credentials);

    let model = params
        .get("model")
        .or_else(|| params.get("options").and_then(|o| o.get("model")))
        .and_then(Value::as_str)
        .unwrap_or("gpt-4o-mini");

    let max_iterations = params
        .get("maxIterations")
        .or_else(|| params.get("options").and_then(|o| o.get("maxIterations")))
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1, MAX_AGENT_ITERATIONS_CAP))
        .unwrap_or(DEFAULT_AGENT_MAX_ITERATIONS);

    let structured_output = params
        .get("hasOutputParser")
        .or_else(|| params.get("structuredOutput"))
        .or_else(|| params.get("parseJsonOutput"))
        .or_else(|| {
            params
                .get("options")
                .and_then(|o| o.get("structuredOutput"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || params
            .get("responseFormat")
            .and_then(|rf| rf.get("type"))
            .and_then(Value::as_str)
            == Some("json_object");

    let timeout_ms = params
        .get("options")
        .and_then(|o| o.get("timeout"))
        .and_then(Value::as_u64)
        .unwrap_or(30_000);

    let stream_enabled = params
        .get("stream")
        .or_else(|| params.get("options").and_then(|o| o.get("stream")))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let max_stream_bytes = params
        .get("maxStreamBytes")
        .or_else(|| params.get("options").and_then(|o| o.get("maxStreamBytes")))
        .and_then(Value::as_u64)
        .map(|v| (v as usize).max(1))
        .unwrap_or(DEFAULT_MAX_SSE_BYTES);

    let max_stream_chunks = params
        .get("maxStreamTokens")
        .or_else(|| params.get("maxStreamChunks"))
        .or_else(|| params.get("options").and_then(|o| o.get("maxStreamTokens")))
        .or_else(|| params.get("options").and_then(|o| o.get("maxStreamChunks")))
        .and_then(Value::as_u64)
        .map(|v| (v as usize).max(1))
        .unwrap_or(DEFAULT_MAX_SSE_CHUNKS);

    let tool_specs = params
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let openai_tools: Vec<Value> = tool_specs
        .iter()
        .filter_map(build_openai_tool_schema)
        .collect();

    let run_items: Vec<Value> = if items.is_empty() {
        vec![Value::Object(Map::new())]
    } else {
        items.to_vec()
    };

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut errors = Vec::new();
    let mut recorded = Vec::new();

    for (idx, item) in run_items.iter().enumerate() {
        let ctx = ExprContext::new(item, &run_items, idx, node_outputs, meta);

        let base_url = params
            .get("baseUrl")
            .or_else(|| params.get("endpoint"))
            .or_else(|| params.get("options").and_then(|o| o.get("baseURL")))
            .or_else(|| params.get("options").and_then(|o| o.get("baseUrl")))
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .unwrap_or_default();

        if base_url.trim().is_empty() {
            let msg = "AI Agent requires 'baseUrl' (OpenAI-compatible endpoint URL)".to_string();
            handle_ai_item_error(
                node,
                on_error,
                idx,
                msg,
                &mut regular_out,
                &mut error_out,
                &mut errors,
            )?;
            continue;
        }
        let chat_url = resolve_openai_endpoint(&base_url, "/chat/completions");

        let user_prompt =
            if let Some(prompt_v) = params.get("text").or_else(|| params.get("prompt")) {
                value_to_string(&evaluate_value(prompt_v, &ctx)?)
            } else {
                item.get("chatInput")
                    .or_else(|| item.get("prompt"))
                    .or_else(|| item.get("question"))
                    .or_else(|| item.get("text"))
                    .map(value_to_string)
                    .unwrap_or_default()
            };

        let system_prompt = params
            .get("systemMessage")
            .or_else(|| params.get("options").and_then(|o| o.get("systemMessage")))
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .filter(|s| !s.trim().is_empty());

        let mut messages: Vec<Value> = Vec::new();
        if let Some(sys) = system_prompt {
            messages.push(json!({ "role": "system", "content": sys }));
        }
        messages.push(json!({ "role": "user", "content": user_prompt }));

        let mut intermediate_steps: Vec<Value> = Vec::new();
        let mut final_item: Option<Value> = None;
        let mut loop_error: Option<EngineError> = None;

        for iter_num in 1..=max_iterations {
            let mut req_payload = Map::new();
            req_payload.insert("model".to_string(), Value::String(model.to_string()));
            req_payload.insert("messages".to_string(), Value::Array(messages.clone()));
            if !openai_tools.is_empty() {
                req_payload.insert("tools".to_string(), Value::Array(openai_tools.clone()));
            }
            if let Some(temp) = params
                .get("temperature")
                .or_else(|| params.get("options").and_then(|o| o.get("temperature")))
                .and_then(Value::as_f64)
            {
                req_payload.insert("temperature".to_string(), Value::from(temp));
            }
            if let Some(max_toks) = params
                .get("maxTokens")
                .or_else(|| params.get("options").and_then(|o| o.get("maxTokens")))
                .and_then(Value::as_u64)
            {
                req_payload.insert("max_tokens".to_string(), Value::from(max_toks));
            }
            if stream_enabled {
                req_payload.insert("stream".to_string(), Value::Bool(true));
            }
            if let Some(rf) = params.get("responseFormat") {
                req_payload.insert("response_format".to_string(), rf.clone());
            } else if structured_output {
                req_payload.insert(
                    "response_format".to_string(),
                    json!({ "type": "json_object" }),
                );
            }

            let body_val = Value::Object(req_payload);
            let body_str = serde_json::to_string(&body_val).unwrap_or_default();

            let mut wire_headers = BTreeMap::new();
            wire_headers.insert("Content-Type".to_string(), "application/json".to_string());
            if stream_enabled {
                wire_headers.insert("Accept".to_string(), "text/event-stream".to_string());
            }
            let mut logged_headers = wire_headers.clone();
            for (hk, hv) in &injected_auth {
                wire_headers.insert(hk.clone(), hv.clone());
                logged_headers.insert(hk.clone(), "[REDACTED]".to_string());
            }
            let logged_url = redact_credential_secrets(&chat_url, credentials);
            let spec = HttpRequestSpec {
                method: "POST".to_string(),
                url: chat_url.clone(),
                headers: wire_headers,
                query: BTreeMap::new(),
                body: Some(body_str),
                body_json: Some(body_val.clone()),
                timeout_ms,
            };

            let effective_policy = if stream_enabled {
                let mut p = security_policy.clone();
                p.max_response_bytes = p.max_response_bytes.min(max_stream_bytes);
                p
            } else {
                security_policy.clone()
            };

            let resp = match execute_http_request_with_policy(&spec, &effective_policy) {
                Ok(r) if r.status < 400 => {
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "POST".to_string(),
                        url: logged_url,
                        headers: logged_headers,
                        query: BTreeMap::new(),
                        body: Some(body_val),
                        status: Some(r.status),
                        response_body: Some(redact_secrets_in_value(&r.body_json, credentials)),
                        error: None,
                    });
                    r
                }
                Ok(r) => {
                    let msg = redact_credential_secrets(
                        &format!("OpenAI chat/completions failed with status {}", r.status),
                        credentials,
                    );
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "POST".to_string(),
                        url: logged_url,
                        headers: logged_headers,
                        query: BTreeMap::new(),
                        body: Some(body_val),
                        status: Some(r.status),
                        response_body: Some(redact_secrets_in_value(&r.body_json, credentials)),
                        error: Some(msg.clone()),
                    });
                    loop_error = Some(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: msg,
                    });
                    break;
                }
                Err(e) => {
                    let msg = redact_credential_secrets(&e.to_string(), credentials);
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "POST".to_string(),
                        url: logged_url,
                        headers: logged_headers,
                        query: BTreeMap::new(),
                        body: Some(body_val),
                        status: None,
                        response_body: None,
                        error: Some(msg),
                    });
                    loop_error = Some(e);
                    break;
                }
            };

            let resp_is_sse = stream_enabled
                && (resp
                    .headers
                    .get("content-type")
                    .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
                    || resp.body_text.trim_start().starts_with("data:")
                    || resp.body_text.trim_start().starts_with("event:")
                    || resp.body_text.trim_start().starts_with(':'));

            let (message_owned, usage_opt, sse_meta) = if resp_is_sse {
                match parse_openai_sse_stream(&resp.body_text, max_stream_bytes, max_stream_chunks)
                {
                    Ok(assembled) => {
                        let mut msg_map = Map::new();
                        msg_map.insert("role".to_string(), Value::String(assembled.role.clone()));
                        msg_map.insert(
                            "content".to_string(),
                            Value::String(assembled.content.clone()),
                        );
                        if !assembled.tool_calls.is_empty() {
                            msg_map.insert(
                                "tool_calls".to_string(),
                                Value::Array(assembled.tool_calls.clone()),
                            );
                        }
                        (
                            Value::Object(msg_map),
                            assembled.usage.clone(),
                            Some((
                                assembled.chunk_count,
                                assembled.done_received,
                                assembled.finish_reason.clone(),
                            )),
                        )
                    }
                    Err(err) => {
                        loop_error = Some(err);
                        break;
                    }
                }
            } else {
                let Some(message) = resp
                    .body_json
                    .get("choices")
                    .and_then(Value::as_array)
                    .and_then(|c| c.first())
                    .and_then(|first| first.get("message"))
                else {
                    loop_error = Some(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: "OpenAI response missing 'choices[0].message'".into(),
                    });
                    break;
                };
                (message.clone(), resp.body_json.get("usage").cloned(), None)
            };
            let message = &message_owned;

            let tool_calls = message
                .get("tool_calls")
                .and_then(Value::as_array)
                .filter(|tc| !tc.is_empty());

            if let Some(calls) = tool_calls {
                // Record assistant turn requesting tool calls
                messages.push(message.clone());

                for (call_idx, tc) in calls.iter().enumerate() {
                    let call_id = tc
                        .get("id")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .unwrap_or_else(|| format!("call_{iter_num}_{call_idx}"));
                    let fn_obj = tc.get("function").unwrap_or(&Value::Null);
                    let tool_name = fn_obj
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let raw_args = fn_obj.get("arguments").unwrap_or(&Value::Null);
                    let parsed_args = match raw_args {
                        Value::String(s) if !s.trim().is_empty() => {
                            serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({ "raw": s }))
                        }
                        Value::Object(_) | Value::Array(_) => raw_args.clone(),
                        _ => Value::Object(Map::new()),
                    };

                    let tool_out = execute_agent_tool(
                        node,
                        idx,
                        &tool_name,
                        &parsed_args,
                        &tool_specs,
                        options,
                        vector_store,
                        &mut recorded,
                    )?;

                    let tool_content = match &tool_out {
                        Value::String(s) => s.clone(),
                        other => serde_json::to_string(other).unwrap_or_default(),
                    };

                    intermediate_steps.push(json!({
                        "iteration": iter_num,
                        "tool": tool_name,
                        "toolCallId": call_id,
                        "input": parsed_args,
                        "output": tool_out,
                    }));

                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": call_id,
                        "name": tool_name,
                        "content": tool_content,
                    }));
                }

                // If this was the final allowed iteration, we hit the maxIterations safety cap!
                if iter_num == max_iterations {
                    loop_error = Some(EngineError::AgentMaxIterationsExceeded {
                        node: node.name.clone(),
                        max_iterations,
                    });
                    break;
                }
            } else {
                // Final assistant answer (no more tool calls)
                let content_str = message
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();

                let output_val = if structured_output {
                    match parse_structured_json_output(&content_str) {
                        Ok(parsed) => parsed,
                        Err(err_msg) => {
                            loop_error = Some(EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: err_msg,
                            });
                            break;
                        }
                    }
                } else {
                    Value::String(content_str)
                };

                let mut out_obj = Map::new();
                out_obj.insert("output".to_string(), output_val);
                out_obj.insert("iterations".to_string(), Value::from(iter_num));
                out_obj.insert(
                    "intermediateSteps".to_string(),
                    Value::Array(intermediate_steps.clone()),
                );
                out_obj.insert("model".to_string(), Value::String(model.to_string()));
                if let Some(usage) = usage_opt {
                    out_obj.insert("usage".to_string(), usage);
                }
                if let Some((chunks, done, finish_reason)) = sse_meta {
                    out_obj.insert("streamed".to_string(), Value::Bool(true));
                    out_obj.insert("streamChunks".to_string(), Value::from(chunks));
                    out_obj.insert("streamDone".to_string(), Value::Bool(done));
                    if let Some(fr) = finish_reason {
                        out_obj.insert("finishReason".to_string(), Value::String(fr));
                    }
                }
                final_item = Some(Value::Object(out_obj));
                break;
            }
        }

        if let Some(done) = final_item {
            regular_out.push(done);
        } else if let Some(err) = loop_error {
            let is_typed_stop = matches!(
                err,
                EngineError::SsrfBlocked { .. }
                    | EngineError::HttpResponseLimitExceeded { .. }
                    | EngineError::AgentMaxIterationsExceeded { .. }
            );
            if is_typed_stop && matches!(on_error, OnErrorMode::StopWorkflow) {
                return Err(err);
            }
            let safe_msg = redact_credential_secrets(&err.to_string(), credentials);
            handle_ai_item_error(
                node,
                on_error,
                idx,
                safe_msg,
                &mut regular_out,
                &mut error_out,
                &mut errors,
            )?;
        }
    }

    let outputs = if matches!(on_error, OnErrorMode::ContinueErrorOutput) {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };

    Ok(NodeExecOutcome {
        outputs,
        errors,
        http_requests: recorded,
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    })
}

fn build_openai_tool_schema(spec: &Value) -> Option<Value> {
    let name = spec.get("name").and_then(Value::as_str)?;
    let description = spec
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let parameters = spec.get("parameters").cloned().unwrap_or_else(|| {
        json!({
            "type": "object",
            "properties": {}
        })
    });
    Some(json!({
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": parameters
        }
    }))
}

fn parse_structured_json_output(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    let stripped = if let Some(after_open) = trimmed.strip_prefix("```") {
        let after_lang = match after_open.find('\n') {
            Some(nl) => after_open.get(nl + 1..).unwrap_or(after_open),
            None => after_open,
        };
        after_lang
            .trim()
            .strip_suffix("```")
            .unwrap_or(after_lang)
            .trim()
    } else {
        trimmed
    };
    serde_json::from_str::<Value>(stripped)
        .map_err(|e| format!("failed parsing structured JSON output from AI agent: {e}"))
}

fn substitute_tool_template(template: &str, args: &Value) -> String {
    let mut out = template.to_string();
    if let Some(obj) = args.as_object() {
        for (k, v) in obj {
            let placeholder = format!("{{{{{k}}}}}");
            if out.contains(&placeholder) {
                out = out.replace(&placeholder, &value_to_string(v));
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn execute_agent_tool(
    node: &WorkflowNode,
    item_idx: usize,
    tool_name: &str,
    args: &Value,
    tool_specs: &[Value],
    options: &ExecutionOptions,
    vector_store: &InMemoryVectorStore,
    recorded_http: &mut Vec<RecordedHttpRequest>,
) -> Result<Value, EngineError> {
    let Some(spec) = tool_specs
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(tool_name))
    else {
        return Ok(json!({ "error": format!("unknown tool '{tool_name}'") }));
    };

    let tool_type = spec.get("type").and_then(Value::as_str).unwrap_or_else(|| {
        if spec.get("url").is_some() {
            "http"
        } else if spec.get("workflowId").is_some() {
            "workflow"
        } else if spec.get("memoryKey").is_some() {
            "vectorStore"
        } else if spec.get("jsCode").is_some() {
            "code"
        } else {
            "static"
        }
    });

    match tool_type {
        "http" => {
            let method = spec
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let raw_url = spec.get("url").and_then(Value::as_str).unwrap_or("");
            let url = substitute_tool_template(raw_url, args);
            let mut headers = BTreeMap::new();
            if let Some(hobj) = spec.get("headers").and_then(Value::as_object) {
                for (k, v) in hobj {
                    headers.insert(
                        k.clone(),
                        substitute_tool_template(&value_to_string(v), args),
                    );
                }
            }
            let (body_str, body_json) = if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                if !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-type"))
                {
                    headers.insert("Content-Type".to_string(), "application/json".to_string());
                }
                (
                    Some(serde_json::to_string(args).unwrap_or_default()),
                    Some(args.clone()),
                )
            } else {
                (None, None)
            };

            let req = HttpRequestSpec {
                method: method.clone(),
                url: url.clone(),
                headers: headers.clone(),
                query: BTreeMap::new(),
                body: body_str,
                body_json: body_json.clone(),
                timeout_ms: 10_000,
            };
            let resp = execute_http_request_with_policy(&req, &options.http_security_policy)?;
            let safe_body = redact_secrets_in_value(&resp.body_json, &options.credentials);
            recorded_http.push(RecordedHttpRequest {
                node_name: format!("{}:tool:{tool_name}", node.name),
                item_index: item_idx,
                method,
                url: redact_credential_secrets(&url, &options.credentials),
                headers,
                query: BTreeMap::new(),
                body: body_json,
                status: Some(resp.status),
                response_body: Some(safe_body),
                error: None,
            });
            Ok(resp.body_json)
        }
        "workflow" => {
            let wf_id = spec.get("workflowId").and_then(Value::as_str).unwrap_or("");
            let Some(sub_wf) = options.sub_workflows.get(wf_id) else {
                return Ok(json!({ "error": format!("sub-workflow '{wf_id}' not registered") }));
            };
            let next_depth = options.current_subworkflow_depth.saturating_add(1);
            if next_depth > options.max_subworkflow_depth {
                return Err(EngineError::SubworkflowDepthExceeded {
                    node: node.name.clone(),
                    max_depth: options.max_subworkflow_depth,
                });
            }
            let mut child_opts = options.clone();
            child_opts.current_subworkflow_depth = next_depth;
            child_opts.subworkflow_call_stack.push(wf_id.to_string());
            let sub_res = execute_workflow_with_options(sub_wf, vec![args.clone()], &child_opts)?;
            recorded_http.extend(sub_res.http_requests);
            let terminal = sub_res
                .trace
                .last()
                .and_then(|t| sub_res.node_outputs.get(&t.node_name))
                .and_then(|b| b.first())
                .and_then(|items| {
                    if items.len() == 1 {
                        items.first().cloned()
                    } else {
                        Some(Value::Array(items.clone()))
                    }
                })
                .unwrap_or_else(|| json!({}));
            Ok(terminal)
        }
        "vectorStore" => {
            let memory_key = spec
                .get("memoryKey")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let top_k = spec
                .get("topK")
                .and_then(Value::as_u64)
                .map(|k| (k as usize).max(1))
                .unwrap_or(3);
            let dims = spec
                .get("dimensions")
                .and_then(Value::as_u64)
                .map(|d| d as usize)
                .unwrap_or(DEFAULT_LOCAL_EMBEDDING_DIMS);
            let query_text = args
                .get("query")
                .or_else(|| args.get("q"))
                .or_else(|| args.get("input"))
                .map(value_to_string)
                .unwrap_or_else(|| value_to_string(args));
            let filter = args.get("filter").or_else(|| spec.get("metadataFilter"));
            let q_vec = deterministic_local_embedding(&query_text, dims);
            let hits = vector_store.search(memory_key, &q_vec, top_k, filter, None)?;
            Ok(Value::Array(hits.iter().map(hit_to_json).collect()))
        }
        "code" => {
            let js_code = spec
                .get("jsCode")
                .and_then(Value::as_str)
                .unwrap_or("return $input.item;");
            let synth_node = WorkflowNode {
                id: format!("tool-{tool_name}"),
                name: format!("{}:tool:{tool_name}", node.name),
                node_type: "n8n-nodes-base.code".to_string(),
                type_version: Some(2.0),
                position: None,
                parameters: json!({
                    "mode": "runOnceForEachItem",
                    "jsCode": js_code
                }),
                disabled: false,
                continue_on_fail: false,
                on_error: None,
                retry_on_fail: false,
                max_tries: None,
                wait_between_tries: None,
                notes: None,
                credentials: None,
            };
            let empty_outputs = BTreeMap::new();
            let res_items = execute_code_node(
                &synth_node,
                std::slice::from_ref(args),
                &empty_outputs,
                options.max_items,
                options.max_code_instructions,
            )?;
            Ok(res_items.into_iter().next().unwrap_or_else(|| json!({})))
        }
        "calculator" => {
            let expr_str = args
                .get("expression")
                .or_else(|| args.get("expr"))
                .and_then(Value::as_str)
                .unwrap_or("0");
            let empty_outputs = BTreeMap::new();
            let ctx = ExprContext::new(args, std::slice::from_ref(args), 0, &empty_outputs, None);
            let val = eval_raw_expression(expr_str, &ctx)?;
            Ok(json!({ "expression": expr_str, "result": val }))
        }
        _ => {
            if let Some(resp_val) = spec.get("response") {
                match resp_val {
                    Value::String(s) => Ok(Value::String(substitute_tool_template(s, args))),
                    other => Ok(other.clone()),
                }
            } else {
                Ok(json!({ "tool": tool_name, "echo": args }))
            }
        }
    }
}

fn handle_ai_item_error(
    node: &WorkflowNode,
    mode: OnErrorMode,
    item_idx: usize,
    message: String,
    regular_out: &mut Vec<Value>,
    error_out: &mut Vec<Value>,
    errors: &mut Vec<(Option<usize>, String)>,
) -> Result<(), EngineError> {
    match mode {
        OnErrorMode::StopWorkflow => Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message,
        }),
        OnErrorMode::ContinueRegularOutput => {
            let mut m = Map::new();
            m.insert("error".to_string(), Value::String(message.clone()));
            regular_out.push(Value::Object(m));
            errors.push((Some(item_idx), message));
            Ok(())
        }
        OnErrorMode::ContinueErrorOutput => {
            let mut m = Map::new();
            m.insert("error".to_string(), Value::String(message.clone()));
            error_out.push(Value::Object(m));
            errors.push((Some(item_idx), message));
            Ok(())
        }
    }
}
