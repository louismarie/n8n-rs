use crate::error::EngineError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Default deterministic multipart boundary used by `n8n-rs` HTTP Request uploads.
pub const DEFAULT_MULTIPART_BOUNDARY: &str = "----n8nRsBoundary7MA4YWxkTrZu0gW";
/// Hard cap on multipart form parts to prevent CPU/memory exhaustion from malicious requests.
pub const DEFAULT_MAX_MULTIPART_PARTS: usize = 128;

/// A binary file uploaded via `multipart/form-data`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultipartFile {
    pub field_name: String,
    pub file_name: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

/// Result of parsing a `multipart/form-data` payload.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedMultipart {
    pub fields: BTreeMap<String, Value>,
    pub files: Vec<MultipartFile>,
}

/// Outbound part for [`build_multipart_form_data`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultipartOutPart {
    Field {
        name: String,
        value: String,
    },
    File {
        name: String,
        file_name: String,
        mime_type: String,
        bytes: Vec<u8>,
    },
}

/// Extracts the `boundary` parameter from a `Content-Type: multipart/form-data; boundary=...` header.
pub fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    let mut parts = content_type.split(';');
    let media_type = parts.next()?.trim().to_ascii_lowercase();
    if media_type != "multipart/form-data" {
        return None;
    }
    for param in parts {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let raw = v.trim();
                let unquoted = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
                    raw.get(1..raw.len() - 1).unwrap_or("")
                } else {
                    raw
                };
                if !unquoted.is_empty() && unquoted.len() <= 200 {
                    return Some(unquoted.to_string());
                }
            }
        }
    }
    None
}

/// Parses a raw binary `multipart/form-data` request body without corrupting non-UTF-8 file bytes.
/// Enforces a hard part count limit (`max_parts`) and never panics on arbitrary/malformed input.
pub fn parse_multipart_form_data(
    body: &[u8],
    boundary: &str,
    max_parts: usize,
) -> Result<ParsedMultipart, EngineError> {
    if boundary.is_empty() {
        return Err(EngineError::Server(
            "multipart/form-data boundary cannot be empty".into(),
        ));
    }
    let delim = format!("--{boundary}").into_bytes();
    let cap_parts = max_parts.max(1);

    let mut fields: BTreeMap<String, Value> = BTreeMap::new();
    let mut files: Vec<MultipartFile> = Vec::new();
    let mut part_count = 0usize;

    let Some(first_pos) = find_bytes(body, &delim) else {
        return Err(EngineError::Server(
            "malformed multipart/form-data: boundary not found in body".into(),
        ));
    };

    let mut pos = first_pos.saturating_add(delim.len());

    while pos < body.len() {
        // Check closing boundary `--boundary--`
        if body.get(pos..pos.saturating_add(2)) == Some(b"--") {
            break;
        }
        // Skip CRLF or LF immediately following boundary line
        if body.get(pos..pos.saturating_add(2)) == Some(b"\r\n") {
            pos += 2;
        } else if body.get(pos..pos.saturating_add(1)) == Some(b"\n") {
            pos += 1;
        } else {
            // Skip any trailing whitespace until newline on boundary line
            if let Some(nl_rel) = body
                .get(pos..)
                .and_then(|s| s.iter().position(|&b| b == b'\n'))
            {
                pos = pos.saturating_add(nl_rel + 1);
            } else {
                break;
            }
        }

        let remaining = body.get(pos..).unwrap_or(&[]);
        let next_delim_rel = find_bytes(remaining, &delim);
        let (part_slice, next_pos) = match next_delim_rel {
            Some(rel) => (
                remaining.get(..rel).unwrap_or(&[]),
                pos.saturating_add(rel).saturating_add(delim.len()),
            ),
            None => (remaining, body.len()),
        };

        // Strip single trailing CRLF or LF that precedes the boundary marker
        let part_trimmed = if part_slice.ends_with(b"\r\n") {
            part_slice
                .get(..part_slice.len().saturating_sub(2))
                .unwrap_or(&[])
        } else if part_slice.ends_with(b"\n") {
            part_slice
                .get(..part_slice.len().saturating_sub(1))
                .unwrap_or(&[])
        } else {
            part_slice
        };

        if !part_trimmed.is_empty() {
            part_count = part_count.saturating_add(1);
            if part_count > cap_parts {
                return Err(EngineError::Server(format!(
                    "multipart/form-data exceeded maximum part limit ({cap_parts})"
                )));
            }

            let (head_bytes, content_bytes) =
                if let Some(sep_idx) = find_bytes(part_trimmed, b"\r\n\r\n") {
                    (
                        part_trimmed.get(..sep_idx).unwrap_or(&[]),
                        part_trimmed.get(sep_idx + 4..).unwrap_or(&[]),
                    )
                } else if let Some(sep_idx) = find_bytes(part_trimmed, b"\n\n") {
                    (
                        part_trimmed.get(..sep_idx).unwrap_or(&[]),
                        part_trimmed.get(sep_idx + 2..).unwrap_or(&[]),
                    )
                } else {
                    pos = next_pos;
                    continue;
                };

            let head_str = String::from_utf8_lossy(head_bytes);
            let mut disposition = String::new();
            let mut content_type: Option<String> = None;

            for line in head_str.lines() {
                let trimmed = line.trim_end_matches('\r');
                if let Some((hk, hv)) = trimmed.split_once(':') {
                    if hk.trim().eq_ignore_ascii_case("content-disposition") {
                        disposition = hv.trim().to_string();
                    } else if hk.trim().eq_ignore_ascii_case("content-type") {
                        content_type = Some(hv.trim().to_string());
                    }
                }
            }

            let field_name = extract_disposition_param(&disposition, "name")
                .unwrap_or_else(|| format!("part_{part_count}"));
            let file_name_opt = extract_disposition_param(&disposition, "filename");

            if let Some(file_name) = file_name_opt {
                let mime_type = content_type
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| guess_mime_from_filename(&file_name).to_string());
                files.push(MultipartFile {
                    field_name,
                    file_name,
                    mime_type,
                    bytes: content_bytes.to_vec(),
                });
            } else {
                let text_val = String::from_utf8_lossy(content_bytes).to_string();
                match fields.get_mut(&field_name) {
                    Some(Value::Array(arr)) => arr.push(Value::String(text_val)),
                    Some(existing) => {
                        let prev = existing.clone();
                        *existing = Value::Array(vec![prev, Value::String(text_val)]);
                    }
                    None => {
                        fields.insert(field_name, Value::String(text_val));
                    }
                }
            }
        }

        if next_delim_rel.is_none() {
            break;
        }
        pos = next_pos;
    }

    Ok(ParsedMultipart { fields, files })
}

/// Builds a `multipart/form-data` binary wire payload and corresponding `Content-Type` header value.
pub fn build_multipart_form_data(parts: &[MultipartOutPart], boundary: &str) -> (String, Vec<u8>) {
    let eff_boundary = if boundary.trim().is_empty() {
        DEFAULT_MULTIPART_BOUNDARY
    } else {
        boundary.trim()
    };
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(b"--");
        body.extend_from_slice(eff_boundary.as_bytes());
        body.extend_from_slice(b"\r\n");
        match part {
            MultipartOutPart::Field { name, value } => {
                let safe_name = sanitize_disposition_token(name);
                body.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{safe_name}\"\r\n\r\n")
                        .as_bytes(),
                );
                body.extend_from_slice(value.as_bytes());
                body.extend_from_slice(b"\r\n");
            }
            MultipartOutPart::File {
                name,
                file_name,
                mime_type,
                bytes,
            } => {
                let safe_name = sanitize_disposition_token(name);
                let safe_file = sanitize_disposition_token(file_name);
                let safe_mime = mime_type.replace(['\r', '\n'], "");
                body.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{safe_name}\"; filename=\"{safe_file}\"\r\nContent-Type: {safe_mime}\r\n\r\n"
                    )
                    .as_bytes(),
                );
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
    }
    body.extend_from_slice(b"--");
    body.extend_from_slice(eff_boundary.as_bytes());
    body.extend_from_slice(b"--\r\n");

    let content_type = format!("multipart/form-data; boundary={eff_boundary}");
    (content_type, body)
}

fn sanitize_disposition_token(input: &str) -> String {
    input
        .chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '"'))
        .collect()
}

fn extract_disposition_param(header: &str, param_name: &str) -> Option<String> {
    for part in header.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case(param_name) {
                let raw = v.trim();
                let unquoted = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
                    raw.get(1..raw.len() - 1).unwrap_or("")
                } else {
                    raw
                };
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

fn guess_mime_from_filename(file_name: &str) -> &'static str {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".csv") {
        "text/csv"
    } else if lower.ends_with(".txt") || lower.ends_with(".md") {
        "text/plain"
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html"
    } else if lower.ends_with(".xml") {
        "application/xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".zip") {
        "application/zip"
    } else if lower.ends_with(".gz") {
        "application/gzip"
    } else {
        "application/octet-stream"
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
