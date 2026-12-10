use crate::error::EngineError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Default hard cap on HTTP response payload size (10 MiB).
pub const DEFAULT_MAX_HTTP_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
/// Default maximum HTTP redirect hops followed.
pub const DEFAULT_MAX_HTTP_REDIRECTS: usize = 5;

/// Outbound HTTP security policy for `HTTP Request` and `GraphQL` nodes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpSecurityPolicy {
    /// Block loopback, RFC1918 private networks, link-local / cloud metadata (`169.254.169.254`),
    /// and redirect-to-private-IP bypasses.
    #[serde(default)]
    pub ssrf_protection: bool,
    /// Explicit host/IP allowlist (e.g. `127.0.0.1`, `localhost` for local test servers).
    /// Allowlisted hosts bypass SSRF checks for that exact host only; redirects to non-allowlisted
    /// private/metadata hosts are still blocked.
    #[serde(default)]
    pub allowed_hosts: BTreeSet<String>,
    /// Hard cap on total HTTP response bytes read from the socket.
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    /// Whether to follow HTTP 3xx redirects (re-checking SSRF policy at every hop).
    #[serde(default = "default_follow_redirects")]
    pub follow_redirects: bool,
    /// Maximum number of redirect hops before failing.
    #[serde(default = "default_max_redirects")]
    pub max_redirects: usize,
}

fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_HTTP_RESPONSE_BYTES
}

fn default_follow_redirects() -> bool {
    true
}

fn default_max_redirects() -> usize {
    DEFAULT_MAX_HTTP_REDIRECTS
}

impl Default for HttpSecurityPolicy {
    fn default() -> Self {
        Self {
            ssrf_protection: false,
            allowed_hosts: BTreeSet::new(),
            max_response_bytes: DEFAULT_MAX_HTTP_RESPONSE_BYTES,
            follow_redirects: true,
            max_redirects: DEFAULT_MAX_HTTP_REDIRECTS,
        }
    }
}

impl HttpSecurityPolicy {
    /// Strict production SSRF policy blocking all loopback, private, and cloud metadata targets.
    pub fn strict() -> Self {
        Self {
            ssrf_protection: true,
            allowed_hosts: BTreeSet::new(),
            max_response_bytes: DEFAULT_MAX_HTTP_RESPONSE_BYTES,
            follow_redirects: true,
            max_redirects: DEFAULT_MAX_HTTP_REDIRECTS,
        }
    }

    /// Strict SSRF policy that explicitly allowlists `127.0.0.1` and `localhost` for test fixtures
    /// while still blocking `169.254.169.254`, RFC1918 private networks, `::1`, and redirect bypasses.
    pub fn strict_with_localhost() -> Self {
        let mut allowed = BTreeSet::new();
        allowed.insert("127.0.0.1".to_string());
        allowed.insert("localhost".to_string());
        Self {
            ssrf_protection: true,
            allowed_hosts: allowed,
            max_response_bytes: DEFAULT_MAX_HTTP_RESPONSE_BYTES,
            follow_redirects: true,
            max_redirects: DEFAULT_MAX_HTTP_REDIRECTS,
        }
    }
}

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_bytes: Vec<u8>,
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

/// Checks whether an IP address is disallowed under SSRF protection rules.
/// Returns `Some(reason)` if blocked, or `None` if globally routable / allowed.
pub fn ssrf_block_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => ssrf_block_reason_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return ssrf_block_reason_v4(mapped_v4);
            }
            if v6.is_unspecified() {
                return Some("unspecified IPv6 address (::)");
            }
            if v6.is_loopback() {
                return Some("loopback IPv6 address (::1)");
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 {
                return Some("unique local private IPv6 network (fc00::/7)");
            }
            if (seg0 & 0xffc0) == 0xfe80 {
                return Some("link-local IPv6 network (fe80::/10)");
            }
            if v6.is_multicast() {
                return Some("multicast IPv6 address (ff00::/8)");
            }
            None
        }
    }
}

fn ssrf_block_reason_v4(v4: Ipv4Addr) -> Option<&'static str> {
    let [a, b, _, _] = v4.octets();
    if a == 0 {
        return Some("unspecified IPv4 network (0.0.0.0/8)");
    }
    if a == 127 {
        return Some("loopback IPv4 network (127.0.0.0/8)");
    }
    if a == 10 {
        return Some("RFC1918 private network (10.0.0.0/8)");
    }
    if a == 100 && (64..=127).contains(&b) {
        return Some("shared CGNAT private network (100.64.0.0/10)");
    }
    if a == 169 && b == 254 {
        return Some("link-local / cloud metadata network (169.254.0.0/16)");
    }
    if a == 172 && (16..=31).contains(&b) {
        return Some("RFC1918 private network (172.16.0.0/12)");
    }
    if a == 192 && b == 168 {
        return Some("RFC1918 private network (192.168.0.0/16)");
    }
    if a >= 224 {
        return Some("multicast or reserved IPv4 range (224.0.0.0/4+)");
    }
    None
}

/// Detects obfuscated single-integer IPv4 forms (e.g. `2130706433` or `0x7f000001`).
fn parse_obfuscated_ipv4(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    if let Some(hex_str) = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X")) {
        if let Ok(n) = u32::from_str_radix(hex_str, 16) {
            return Some(Ipv4Addr::from(n));
        }
    }
    if host.chars().all(|c| c.is_ascii_digit()) && !host.is_empty() {
        if let Ok(n) = host.parse::<u32>() {
            return Some(Ipv4Addr::from(n));
        }
    }
    None
}

fn is_host_allowlisted(host: &str, policy: &HttpSecurityPolicy) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    policy.allowed_hosts.iter().any(|allowed| {
        allowed
            .trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&lower)
    })
}

fn check_host_ssrf_pre_dns(
    host: &str,
    url: &str,
    policy: &HttpSecurityPolicy,
) -> Result<(), EngineError> {
    if !policy.ssrf_protection {
        return Ok(());
    }
    if is_host_allowlisted(host, policy) {
        return Ok(());
    }
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "localhost"
            | "metadata.google.internal"
            | "metadata.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || lower.ends_with(".localhost")
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
    {
        return Err(EngineError::SsrfBlocked {
            url: url.to_string(),
            reason: format!("blocked private/metadata hostname '{host}'"),
        });
    }
    if let Some(v4) = parse_obfuscated_ipv4(&lower) {
        if let Some(reason) = ssrf_block_reason_v4(v4) {
            return Err(EngineError::SsrfBlocked {
                url: url.to_string(),
                reason: format!("{reason} ({v4})"),
            });
        }
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        if let Some(reason) = ssrf_block_reason(ip) {
            return Err(EngineError::SsrfBlocked {
                url: url.to_string(),
                reason: format!("{reason} ({ip})"),
            });
        }
    }
    Ok(())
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

    let (authority_raw, raw_path) = match rest.find('/') {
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

    // Strip any embedded userinfo (`user:pass@host`) from authority so SSRF checks inspect true host
    let authority = match authority_raw.rsplit_once('@') {
        Some((_, host_part)) => host_part,
        None => authority_raw,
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
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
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

fn resolve_redirect_url(current: &ParsedUrl, location: &str) -> String {
    let trimmed = location.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.starts_with("//") {
        format!("http:{trimmed}")
    } else if trimmed.starts_with('/') {
        format!("http://{}{trimmed}", current.host_header)
    } else {
        format!("http://{}/{trimmed}", current.host_header)
    }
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

/// Executes an HTTP/1.1 request over `TcpStream` with default policy.
pub fn execute_http_request(spec: &HttpRequestSpec) -> Result<HttpResponse, EngineError> {
    execute_http_request_with_policy(spec, &HttpSecurityPolicy::default())
}

/// Executes an HTTP/1.1 request over `TcpStream` enforcing SSRF protection, redirect re-validation,
/// and a hard response byte cap.
pub fn execute_http_request_with_policy(
    spec: &HttpRequestSpec,
    policy: &HttpSecurityPolicy,
) -> Result<HttpResponse, EngineError> {
    if let Some(ref raw) = spec.body {
        return execute_http_request_bytes_with_policy(spec, Some(raw.as_bytes()), policy);
    }
    if let Some(ref val) = spec.body_json {
        let serialized = serde_json::to_vec(val)
            .map_err(|e| EngineError::Http(format!("failed serializing body_json: {e}")))?;
        return execute_http_request_bytes_with_policy(spec, Some(&serialized), policy);
    }
    execute_http_request_bytes_with_policy(spec, None, policy)
}

/// Executes an HTTP/1.1 request over `TcpStream` with an optional raw binary request body
/// (e.g. `multipart/form-data` binary uploads) while enforcing SSRF protection, redirect
/// re-validation, and a hard response byte cap.
pub fn execute_http_request_bytes_with_policy(
    spec: &HttpRequestSpec,
    raw_body: Option<&[u8]>,
    policy: &HttpSecurityPolicy,
) -> Result<HttpResponse, EngineError> {
    let timeout = Duration::from_millis(spec.timeout_ms.clamp(100, 120_000));
    let mut current_url = spec.url.clone();
    let mut current_query = spec.query.clone();
    let mut current_method = spec.method.trim().to_ascii_uppercase();
    let mut current_headers = spec.headers.clone();
    let mut current_body: Option<Vec<u8>> = raw_body.map(|b| b.to_vec());
    let max_hops = if policy.follow_redirects {
        policy.max_redirects
    } else {
        0
    };

    for hop in 0..=max_hops {
        let parsed = parse_http_url(&current_url, &current_query)?;
        check_host_ssrf_pre_dns(&parsed.host, &current_url, policy)?;

        let addr_str = if parsed.host.contains(':') {
            format!("[{}]:{}", parsed.host, parsed.port)
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let resolved_addrs: Vec<SocketAddr> = addr_str
            .to_socket_addrs()
            .map_err(|e| {
                EngineError::Http(format!(
                    "DNS/address resolution failed for '{addr_str}': {e}"
                ))
            })?
            .collect();

        if resolved_addrs.is_empty() {
            return Err(EngineError::Http(format!(
                "no socket addresses resolved for '{addr_str}'"
            )));
        }

        if policy.ssrf_protection && !is_host_allowlisted(&parsed.host, policy) {
            for sa in &resolved_addrs {
                if let Some(reason) = ssrf_block_reason(sa.ip()) {
                    return Err(EngineError::SsrfBlocked {
                        url: current_url.clone(),
                        reason: format!("resolved IP {} blocked: {reason}", sa.ip()),
                    });
                }
            }
        }

        let sock_addr = resolved_addrs.first().copied().ok_or_else(|| {
            EngineError::Http(format!("no socket addresses resolved for '{addr_str}'"))
        })?;

        let resp = send_single_http_request(
            &parsed,
            sock_addr,
            &current_method,
            &current_headers,
            current_body.as_deref().unwrap_or(&[]),
            timeout,
            policy.max_response_bytes,
        )?;

        let is_redirect = matches!(resp.status, 301 | 302 | 303 | 307 | 308);
        if is_redirect && policy.follow_redirects {
            if let Some(location) = resp.headers.get("location") {
                if hop >= max_hops {
                    return Err(EngineError::Http(format!(
                        "maximum HTTP redirects ({max_hops}) exceeded"
                    )));
                }
                let next_url = resolve_redirect_url(&parsed, location);
                // Strip sensitive auth headers when redirecting across origins
                if let Ok(next_parsed) = parse_http_url(&next_url, &BTreeMap::new()) {
                    if !next_parsed
                        .host_header
                        .eq_ignore_ascii_case(&parsed.host_header)
                    {
                        current_headers.retain(|k, _| {
                            !k.eq_ignore_ascii_case("authorization")
                                && !k.eq_ignore_ascii_case("cookie")
                                && !k.eq_ignore_ascii_case("x-api-key")
                        });
                    }
                }
                if matches!(resp.status, 301..=303) && current_method != "HEAD" {
                    current_method = "GET".to_string();
                    current_body = None;
                }
                current_url = next_url;
                current_query.clear();
                continue;
            }
        }

        return Ok(resp);
    }

    Err(EngineError::Http(format!(
        "maximum HTTP redirects ({max_hops}) exceeded"
    )))
}

fn send_single_http_request(
    parsed: &ParsedUrl,
    sock_addr: SocketAddr,
    method: &str,
    headers: &BTreeMap<String, String>,
    body_bytes: &[u8],
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<HttpResponse, EngineError> {
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| EngineError::Http(format!("connection to '{sock_addr}' failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut has_host = false;
    let mut has_connection = false;
    let mut has_content_length = false;
    let mut has_user_agent = false;
    for k in headers.keys() {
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
        req.push_str("User-Agent: n8n-rs/0.3\r\n");
    }
    if !has_connection {
        req.push_str("Connection: close\r\n");
    }
    for (k, v) in headers {
        let safe_k = k.replace(['\r', '\n'], "");
        let safe_v = v.replace(['\r', '\n'], "");
        req.push_str(&format!("{safe_k}: {safe_v}\r\n"));
    }
    if !has_content_length && (!body_bytes.is_empty() || matches!(method, "POST" | "PUT" | "PATCH"))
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

    // Enforce hard byte cap while streaming response to prevent memory-exhaustion DoS
    let hard_cap = max_response_bytes.max(1);
    let mut raw_resp = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw_resp.is_empty() => 0,
            Err(e) => {
                return Err(EngineError::Http(format!(
                    "failed reading HTTP response: {e}"
                )))
            }
        };
        if n == 0 {
            break;
        }
        if raw_resp.len().saturating_add(n) > hard_cap {
            return Err(EngineError::HttpResponseLimitExceeded {
                max_bytes: hard_cap,
            });
        }
        raw_resp.extend_from_slice(buf.get(..n).unwrap_or(&[]));
    }

    parse_http_response(&raw_resp, hard_cap)
}

fn parse_http_response(raw: &[u8], max_bytes: usize) -> Result<HttpResponse, EngineError> {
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
        decode_chunked_body(body_raw, max_bytes)?
    } else if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > max_bytes {
            return Err(EngineError::HttpResponseLimitExceeded { max_bytes });
        }
        body_raw
            .get(..cl.min(body_raw.len()))
            .unwrap_or(body_raw)
            .to_vec()
    } else {
        body_raw.to_vec()
    };

    if decoded_body.len() > max_bytes {
        return Err(EngineError::HttpResponseLimitExceeded { max_bytes });
    }

    let body_text = String::from_utf8_lossy(&decoded_body).to_string();
    let body_json = serde_json::from_str::<Value>(&body_text)
        .unwrap_or_else(|_| Value::String(body_text.clone()));

    Ok(HttpResponse {
        status: status_code,
        headers,
        body_text,
        body_json,
        body_bytes: decoded_body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, EngineError> {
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
        if out.len().saturating_add(size) > max_bytes {
            return Err(EngineError::HttpResponseLimitExceeded { max_bytes });
        }
        let end = pos.saturating_add(size).min(raw.len());
        out.extend_from_slice(raw.get(pos..end).unwrap_or(&[]));
        pos = end.saturating_add(2);
    }
    Ok(out)
}
