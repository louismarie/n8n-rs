use n8n_rs_core::{
    encode_resp_value, read_resp_value, sha256_hex, verify_aws_v4_authorization, RespValue,
};
use serde::Deserialize;
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn default_true() -> bool {
    true
}

fn default_one() -> usize {
    1
}

#[derive(Debug, Clone, Deserialize)]
pub struct MockS3Config {
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default = "default_true")]
    pub verify_sigv4: bool,
    #[serde(default = "default_one")]
    pub expected_requests: usize,
}

#[derive(Debug, Clone)]
struct StoredS3Object {
    bytes: Vec<u8>,
    content_type: String,
    etag: String,
}

pub struct MockS3Handle {
    pub base_url: String,
    pub verified_count: Arc<Mutex<usize>>,
    pub handle: thread::JoinHandle<()>,
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn spawn_mock_s3_server(cfg: MockS3Config) -> Result<MockS3Handle, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let base_url = format!("http://127.0.0.1:{port}");
    let verified_count = Arc::new(Mutex::new(0usize));
    let verified_bg = Arc::clone(&verified_count);

    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let deadline = std::time::Instant::now() + Duration::from_secs(25);
        let mut store: BTreeMap<String, StoredS3Object> = BTreeMap::new();
        for _ in 0..cfg.expected_requests {
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => {
                        let _ = s.set_nonblocking(false);
                        break s;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;

            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.split("\r\n") {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if raw.len() >= hend + 4 + content_length {
                        break;
                    }
                }
            }

            let hend = header_end.unwrap_or(raw.len());
            let head_str = String::from_utf8_lossy(&raw[..hend]).to_string();
            let body_start = (hend + 4).min(raw.len());
            let body_end = (body_start + content_length).min(raw.len());
            let body_bytes = &raw[body_start..body_end];

            let mut lines = head_str.split("\r\n");
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let target = parts.next().unwrap_or("/");

            let mut headers = BTreeMap::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }

            let (raw_path, raw_query) = match target.split_once('?') {
                Some((p, q)) => (p, q),
                None => (target, ""),
            };
            let decoded_path = percent_decode(raw_path);
            let mut query_params: Vec<(String, String)> = Vec::new();
            if !raw_query.is_empty() {
                for pair in raw_query.split('&') {
                    if pair.is_empty() {
                        continue;
                    }
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    query_params.push((percent_decode(k), percent_decode(v)));
                }
            }

            if cfg.verify_sigv4 {
                let ok = verify_aws_v4_authorization(
                    method,
                    &decoded_path,
                    &query_params,
                    &headers,
                    body_bytes,
                    &cfg.access_key_id,
                    &cfg.secret_access_key,
                )
                .unwrap_or(false);
                if !ok {
                    let err_xml = "<Error><Code>SignatureDoesNotMatch</Code><Message>SigV4 verification failed</Message></Error>";
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_xml}",
                        err_xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                    continue;
                }
                if let Ok(mut cnt) = verified_bg.lock() {
                    *cnt += 1;
                }
            }

            let trimmed = decoded_path.trim_start_matches('/');
            let (bucket, key) = match trimmed.split_once('/') {
                Some((b, k)) => (b, k),
                None => (trimmed, ""),
            };

            let store_key = format!("{bucket}/{key}");

            match method {
                "PUT" => {
                    let etag = sha256_hex(body_bytes)
                        .get(..16)
                        .unwrap_or("0000000000000000")
                        .to_string();
                    let ct = headers
                        .get("content-type")
                        .cloned()
                        .unwrap_or_else(|| "application/octet-stream".to_string());
                    store.insert(
                        store_key,
                        StoredS3Object {
                            bytes: body_bytes.to_vec(),
                            content_type: ct,
                            etag: etag.clone(),
                        },
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"{etag}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                "GET" if key.is_empty() => {
                    let prefix = query_params
                        .iter()
                        .find(|(k, _)| k == "prefix")
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("");
                    let max_keys = query_params
                        .iter()
                        .find(|(k, _)| k == "max-keys")
                        .and_then(|(_, v)| v.parse::<usize>().ok())
                        .unwrap_or(1000);
                    let bucket_prefix = format!("{bucket}/");
                    let mut xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{bucket}</Name>"
                    );
                    let mut count = 0usize;
                    for (full_k, obj) in &store {
                        if let Some(obj_key) = full_k.strip_prefix(&bucket_prefix) {
                            if obj_key.starts_with(prefix) && count < max_keys {
                                xml.push_str(&format!(
                                    "<Contents><Key>{obj_key}</Key><ETag>\"{}\"</ETag><Size>{}</Size></Contents>",
                                    obj.etag,
                                    obj.bytes.len()
                                ));
                                count += 1;
                            }
                        }
                    }
                    xml.push_str(&format!("<KeyCount>{count}</KeyCount></ListBucketResult>"));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                "GET" => {
                    if let Some(obj) = store.get(&store_key) {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nETag: \"{}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            obj.content_type,
                            obj.etag,
                            obj.bytes.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&obj.bytes);
                    } else {
                        let err = "<Error><Code>NoSuchKey</Code></Error>";
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                            err.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
                "HEAD" => {
                    if let Some(obj) = store.get(&store_key) {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nETag: \"{}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            obj.content_type,
                            obj.etag,
                            obj.bytes.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                    } else {
                        let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(head.as_bytes());
                    }
                }
                "DELETE" => {
                    store.remove(&store_key);
                    let head =
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(head.as_bytes());
                }
                _ => {
                    let head = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(head.as_bytes());
                }
            }
            let _ = stream.flush();
        }
    });

    Ok(MockS3Handle {
        base_url,
        verified_count,
        handle,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct MockRedisConfig {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_one")]
    pub expected_connections: usize,
}

#[derive(Default)]
struct MockRedisState {
    strings: BTreeMap<String, (String, Option<u64>)>,
    hashes: BTreeMap<String, BTreeMap<String, String>>,
    lists: BTreeMap<String, VecDeque<String>>,
    published: Vec<(String, String)>,
}

pub struct MockRedisHandle {
    pub port: u16,
    pub handle: thread::JoinHandle<()>,
}

fn resp_arg_to_string(v: &RespValue) -> String {
    match v {
        RespValue::BulkString(b) => String::from_utf8_lossy(b).to_string(),
        RespValue::SimpleString(s) => s.clone(),
        RespValue::Integer(n) => n.to_string(),
        _ => String::new(),
    }
}

pub fn spawn_mock_redis_server(
    cfg: MockRedisConfig,
) -> Result<MockRedisHandle, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();

    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let deadline = std::time::Instant::now() + Duration::from_secs(25);
        let mut state = MockRedisState::default();
        for _ in 0..cfg.expected_connections {
            let stream = loop {
                match listener.accept() {
                    Ok((s, _)) => {
                        let _ = s.set_nonblocking(false);
                        break s;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream);
            let mut resp3 = false;
            let mut authed = cfg.password.is_none();

            while let Ok(frame) = read_resp_value(&mut reader, 0) {
                let args: Vec<String> = match frame {
                    RespValue::Array(items) => items.iter().map(resp_arg_to_string).collect(),
                    _ => Vec::new(),
                };
                if args.is_empty() {
                    break;
                }
                let cmd = args[0].to_ascii_uppercase();
                let reply = if cmd == "HELLO" {
                    if args.get(1).map(String::as_str) == Some("3") {
                        resp3 = true;
                        RespValue::Map(vec![
                            (
                                RespValue::BulkString(b"server".to_vec()),
                                RespValue::BulkString(b"n8n-rs-mock-redis".to_vec()),
                            ),
                            (
                                RespValue::BulkString(b"proto".to_vec()),
                                RespValue::Integer(3),
                            ),
                        ])
                    } else {
                        RespValue::Error("NOPROTO unsupported protocol version".to_string())
                    }
                } else if cmd == "AUTH" {
                    let supplied = args.last().map(String::as_str).unwrap_or("");
                    if cfg.password.as_deref() == Some(supplied) {
                        authed = true;
                        RespValue::SimpleString("OK".to_string())
                    } else {
                        RespValue::Error("WRONGPASS invalid password".to_string())
                    }
                } else if !authed {
                    RespValue::Error("NOAUTH Authentication required".to_string())
                } else {
                    match cmd.as_str() {
                        "PING" => RespValue::SimpleString("PONG".to_string()),
                        "SELECT" => RespValue::SimpleString("OK".to_string()),
                        "GET" => {
                            let k = args.get(1).cloned().unwrap_or_default();
                            match state.strings.get(&k) {
                                Some((v, _)) => RespValue::BulkString(v.as_bytes().to_vec()),
                                None => RespValue::Null,
                            }
                        }
                        "SET" => {
                            let k = args.get(1).cloned().unwrap_or_default();
                            let v = args.get(2).cloned().unwrap_or_default();
                            let ttl = if args.get(3).is_some_and(|s| s.eq_ignore_ascii_case("EX")) {
                                args.get(4).and_then(|s| s.parse::<u64>().ok())
                            } else {
                                None
                            };
                            state.strings.insert(k, (v, ttl));
                            RespValue::SimpleString("OK".to_string())
                        }
                        "DEL" => {
                            let mut deleted = 0i64;
                            for k in args.iter().skip(1) {
                                let a = state.strings.remove(k).is_some();
                                let b = state.hashes.remove(k).is_some();
                                let c = state.lists.remove(k).is_some();
                                if a || b || c {
                                    deleted += 1;
                                }
                            }
                            RespValue::Integer(deleted)
                        }
                        "INCR" | "INCRBY" => {
                            let k = args.get(1).cloned().unwrap_or_default();
                            let delta = if cmd == "INCRBY" {
                                args.get(2).and_then(|s| s.parse::<i64>().ok()).unwrap_or(1)
                            } else {
                                1
                            };
                            let cur = state
                                .strings
                                .get(&k)
                                .and_then(|(v, _)| v.parse::<i64>().ok())
                                .unwrap_or(0);
                            let next = cur.saturating_add(delta);
                            state.strings.insert(k, (next.to_string(), None));
                            RespValue::Integer(next)
                        }
                        "HSET" => {
                            let k = args.get(1).cloned().unwrap_or_default();
                            let entry = state.hashes.entry(k).or_default();
                            let mut added = 0i64;
                            let mut i = 2usize;
                            while i + 1 < args.len() {
                                if entry.insert(args[i].clone(), args[i + 1].clone()).is_none() {
                                    added += 1;
                                }
                                i += 2;
                            }
                            RespValue::Integer(added)
                        }
                        "HGETALL" => {
                            let k = args.get(1).cloned().unwrap_or_default();
                            let map = state.hashes.get(&k);
                            if resp3 {
                                let pairs = map
                                    .map(|m| {
                                        m.iter()
                                            .map(|(fk, fv)| {
                                                (
                                                    RespValue::BulkString(fk.as_bytes().to_vec()),
                                                    RespValue::BulkString(fv.as_bytes().to_vec()),
                                                )
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                RespValue::Map(pairs)
                            } else {
                                let mut arr = Vec::new();
                                if let Some(m) = map {
                                    for (fk, fv) in m {
                                        arr.push(RespValue::BulkString(fk.as_bytes().to_vec()));
                                        arr.push(RespValue::BulkString(fv.as_bytes().to_vec()));
                                    }
                                }
                                RespValue::Array(arr)
                            }
                        }
                        "LPUSH" => {
                            let k = args.get(1).cloned().unwrap_or_default();
                            let list = state.lists.entry(k).or_default();
                            for v in args.iter().skip(2) {
                                list.push_front(v.clone());
                            }
                            RespValue::Integer(list.len() as i64)
                        }
                        "RPOP" => {
                            let k = args.get(1).cloned().unwrap_or_default();
                            match state.lists.get_mut(&k).and_then(VecDeque::pop_back) {
                                Some(v) => RespValue::BulkString(v.into_bytes()),
                                None => RespValue::Null,
                            }
                        }
                        "PUBLISH" => {
                            let ch = args.get(1).cloned().unwrap_or_default();
                            let msg = args.get(2).cloned().unwrap_or_default();
                            state.published.push((ch, msg));
                            RespValue::Integer(1)
                        }
                        "KEYS" => {
                            let pat = args.get(1).map(String::as_str).unwrap_or("*");
                            let prefix = pat.trim_end_matches('*');
                            let mut matched = Vec::new();
                            for k in state.strings.keys() {
                                if pat == "*" || k.starts_with(prefix) {
                                    matched.push(RespValue::BulkString(k.as_bytes().to_vec()));
                                }
                            }
                            RespValue::Array(matched)
                        }
                        other => RespValue::Error(format!("ERR unknown command '{other}'")),
                    }
                };

                let encoded = encode_resp_value(&reply, resp3);
                if reader.get_mut().write_all(&encoded).is_err() {
                    break;
                }
                let _ = reader.get_mut().flush();
            }
        }
    });

    Ok(MockRedisHandle { port, handle })
}
