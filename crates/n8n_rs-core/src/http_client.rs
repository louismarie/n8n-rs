use crate::error::EngineError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    pub body: Option<String>,
    pub body_json: Option<Value>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body_text: String,
    pub body_json: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecordedHttpRequest {
    pub node_name: String,
    pub item_index: usize,
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    pub body: Option<Value>,
    pub status: Option<u16>,
    pub response_body: Option<Value>,
    pub error: Option<String>,
}

struct ParsedUrl {
    host: String,
    port: u16,
    path_and_query: String,
    host_header: String,
}

fn parse_http_url(
    url: &str,
    extra_query: &BTreeMap<String, String>,
) -> Result<ParsedUrl, EngineError> {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        return Err(EngineError::Http(
            "https:// requires TLS transport; use an http:// endpoint or local proxy".into(),
        ));
    } else {
        return Err(EngineError::Http(format!(
            "unsupported or invalid URL scheme: '{trimmed}'"
        )));
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (
            rest.get(..idx).unwrap_or(""),
            rest.get(idx..).unwrap_or("/"),
        ),
        None => match rest.find('?') {
            Some(qidx) => (
                rest.get(..qidx).unwrap_or(""),
                rest.get(qidx..).unwrap_or(""),
            ),
            None => (rest, "/"),
        },
    };

    if authority.is_empty() {
        return Err(EngineError::Http(format!(
            "missing host in URL '{trimmed}'"
        )));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(EngineError::Http(format!(
                "invalid IPv6 host in '{trimmed}'"
            )));
        };
        let host_part = after_open.get(..close_idx).unwrap_or("");
        let port_part = after_open.get(close_idx + 1..).unwrap_or("");
        let port = if let Some(p_str) = port_part.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| EngineError::Http(format!("invalid port in '{trimmed}'")))?
        } else {
            80
        };
        (host_part.to_string(), port)
    } else if let Some(colon) = authority.rfind(':') {
        let host_part = authority.get(..colon).unwrap_or("");
        let p_str = authority.get(colon + 1..).unwrap_or("");
        let port = p_str
            .parse::<u16>()
            .map_err(|_| EngineError::Http(format!("invalid port in '{trimmed}'")))?;
        (host_part.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };

    let mut path_and_query = if raw_path.starts_with('?') {
        format!("/{raw_path}")
    } else if raw_path.is_empty() {
        "/".to_string()
    } else {
        raw_path.to_string()
    };

    if !extra_query.is_empty() {
        let encoded: Vec<String> = extra_query
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
            .collect();
        let sep = if path_and_query.contains('?') {
            '&'
        } else {
            '?'
        };
        path_and_query.push(sep);
        path_and_query.push_str(&encoded.join("&"));
    }

    let host_header = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    Ok(ParsedUrl {
        host,
        port,
        path_and_query,
        host_header,
    })
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Executes an HTTP/1.1 request over `TcpStream` with deterministic headers and timeouts.
pub fn execute_http_request(spec: &HttpRequestSpec) -> Result<HttpResponse, EngineError> {
    let parsed = parse_http_url(&spec.url, &spec.query)?;
    let timeout = Duration::from_millis(spec.timeout_ms.clamp(100, 120_000));

    let addr_str = format!("{}:{}", parsed.host, parsed.port);
    let mut addrs = addr_str.to_socket_addrs().map_err(|e| {
        EngineError::Http(format!(
            "DNS/address resolution failed for '{addr_str}': {e}"
        ))
    })?;
    let sock_addr = addrs.next().ok_or_else(|| {
        EngineError::Http(format!("no socket addresses resolved for '{addr_str}'"))
    })?;

    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| EngineError::Http(format!("connection to '{addr_str}' failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let method = spec.method.trim().to_ascii_uppercase();
    let body_bytes = spec.body.as_deref().unwrap_or("").as_bytes();

    // Build deterministic header map (case-insensitive check for Host / Connection / Content-Length)
    let mut has_host = false;
    let mut has_connection = false;
    let mut has_content_length = false;
    let mut has_user_agent = false;
    for k in spec.headers.keys() {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        } else if k.eq_ignore_ascii_case("connection") {
            has_connection = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        } else if k.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        }
    }

    let mut req = format!("{method} {} HTTP/1.1\r\n", parsed.path_and_query);
    if !has_host {
        req.push_str(&format!("Host: {}\r\n", parsed.host_header));
    }
    if !has_user_agent {
        req.push_str("User-Agent: n8n-rs/0.2\r\n");
    }
    if !has_connection {
        req.push_str("Connection: close\r\n");
    }
    for (k, v) in &spec.headers {
        let safe_k = k.replace(['\r', '\n'], "");
        let safe_v = v.replace(['\r', '\n'], "");
        req.push_str(&format!("{safe_k}: {safe_v}\r\n"));
    }
    if !has_content_length
        && (!body_bytes.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH"))
    {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    let mut payload = Vec::with_capacity(req.len() + body_bytes.len());
    payload.extend_from_slice(req.as_bytes());
    payload.extend_from_slice(body_bytes);

    stream
        .write_all(&payload)
        .map_err(|e| EngineError::Http(format!("failed writing HTTP request: {e}")))?;
    let _ = stream.flush();

    let mut raw_resp = Vec::new();
    stream
        .read_to_end(&mut raw_resp)
        .map_err(|e| EngineError::Http(format!("failed reading HTTP response: {e}")))?;

    parse_http_response(&raw_resp)
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, EngineError> {
    let header_end = find_subslice(raw, b"\r\n\r\n").ok_or_else(|| {
        EngineError::Http("malformed HTTP response: missing header terminator".into())
    })?;
    let head_bytes = raw.get(..header_end).unwrap_or(&[]);
    let body_raw = raw.get(header_end + 4..).unwrap_or(&[]);

    let head_str = String::from_utf8_lossy(head_bytes);
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| EngineError::Http("empty HTTP status line".into()))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| EngineError::Http(format!("invalid HTTP status line: '{status_line}'")))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let decoded_body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        body_raw
            .get(..cl.min(body_raw.len()))
            .unwrap_or(body_raw)
            .to_vec()
    } else {
        body_raw.to_vec()
    };

    let body_text = String::from_utf8_lossy(&decoded_body).to_string();
    let body_json = serde_json::from_str::<Value>(&body_text)
        .unwrap_or_else(|_| Value::String(body_text.clone()));

    Ok(HttpResponse {
        status: status_code,
        headers,
        body_text,
        body_json,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, EngineError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let slice = raw.get(pos..).unwrap_or(&[]);
        let Some(crlf) = find_subslice(slice, b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(slice.get(..crlf).unwrap_or(&[]));
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| EngineError::Http(format!("invalid chunk size '{size_hex}'")))?;
        pos += crlf + 2;
        if size == 0 {
            break;
        }
        let end = pos.saturating_add(size).min(raw.len());
        out.extend_from_slice(raw.get(pos..end).unwrap_or(&[]));
        pos = end.saturating_add(2);
    }
    Ok(out)
}
