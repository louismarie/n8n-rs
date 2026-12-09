use crate::error::EngineError;
use serde_json::{Map, Number, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Maximum RESP nesting depth to guard against malicious/corrupted TCP streams.
pub const MAX_RESP_DEPTH: usize = 32;
/// Maximum bulk string / frame bytes (16 MiB) to guard against memory exhaustion.
pub const MAX_RESP_BULK_BYTES: usize = 16 * 1024 * 1024;
/// Maximum collection (array/map/set) element count per RESP frame.
pub const MAX_RESP_COLLECTION_LEN: usize = 100_000;

/// Parsed RESP2 / RESP3 value.
#[derive(Debug, Clone, PartialEq)]
pub enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    BulkString(Vec<u8>),
    Null,
    Bool(bool),
    Double(f64),
    Array(Vec<RespValue>),
    Map(Vec<(RespValue, RespValue)>),
    Set(Vec<RespValue>),
}

impl RespValue {
    /// Converts a [`RespValue`] into a deterministic [`serde_json::Value`].
    pub fn to_json(&self) -> Value {
        match self {
            RespValue::SimpleString(s) => Value::String(s.clone()),
            RespValue::Error(e) => {
                let mut m = Map::new();
                m.insert("error".to_string(), Value::String(e.clone()));
                Value::Object(m)
            }
            RespValue::Integer(n) => Value::Number(Number::from(*n)),
            RespValue::BulkString(b) => Value::String(String::from_utf8_lossy(b).to_string()),
            RespValue::Null => Value::Null,
            RespValue::Bool(b) => Value::Bool(*b),
            RespValue::Double(d) => Number::from_f64(*d)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            RespValue::Array(items) | RespValue::Set(items) => {
                Value::Array(items.iter().map(RespValue::to_json).collect())
            }
            RespValue::Map(entries) => {
                let mut m = Map::new();
                for (k, v) in entries {
                    let key_str = match k {
                        RespValue::SimpleString(s) => s.clone(),
                        RespValue::BulkString(b) => String::from_utf8_lossy(b).to_string(),
                        RespValue::Integer(n) => n.to_string(),
                        other => serde_json::to_string(&other.to_json()).unwrap_or_default(),
                    };
                    m.insert(key_str, v.to_json());
                }
                Value::Object(m)
            }
        }
    }

    /// Converts an `HGETALL` reply (either RESP2 flat `[k, v, k, v]` array or RESP3 `%Map`)
    /// into a deterministic JSON object.
    pub fn to_hash_object(&self) -> Value {
        match self {
            RespValue::Map(_) => self.to_json(),
            RespValue::Array(items) => {
                let mut m = Map::new();
                let mut idx = 0usize;
                while idx + 1 < items.len() {
                    if let (Some(k), Some(v)) = (items.get(idx), items.get(idx + 1)) {
                        let ks = match k {
                            RespValue::BulkString(b) => String::from_utf8_lossy(b).to_string(),
                            RespValue::SimpleString(s) => s.clone(),
                            other => other.to_json().to_string(),
                        };
                        m.insert(ks, v.to_json());
                    }
                    idx += 2;
                }
                Value::Object(m)
            }
            other => other.to_json(),
        }
    }
}

/// Encodes a Redis command as a RESP multibulk array (`*<argc>\r\n$<len>\r\n<arg>\r\n...`).
pub fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Encodes a [`RespValue`] to RESP2 or RESP3 wire bytes (useful for codecs and tests).
pub fn encode_resp_value(val: &RespValue, resp3: bool) -> Vec<u8> {
    let mut out = Vec::new();
    encode_resp_value_into(val, resp3, &mut out);
    out
}

fn encode_resp_value_into(val: &RespValue, resp3: bool, out: &mut Vec<u8>) {
    match val {
        RespValue::SimpleString(s) => {
            let safe = s.replace(['\r', '\n'], "");
            out.extend_from_slice(format!("+{safe}\r\n").as_bytes());
        }
        RespValue::Error(e) => {
            let safe = e.replace(['\r', '\n'], "");
            out.extend_from_slice(format!("-{safe}\r\n").as_bytes());
        }
        RespValue::Integer(n) => {
            out.extend_from_slice(format!(":{n}\r\n").as_bytes());
        }
        RespValue::BulkString(b) => {
            out.extend_from_slice(format!("${}\r\n", b.len()).as_bytes());
            out.extend_from_slice(b);
            out.extend_from_slice(b"\r\n");
        }
        RespValue::Null => {
            if resp3 {
                out.extend_from_slice(b"_\r\n");
            } else {
                out.extend_from_slice(b"$-1\r\n");
            }
        }
        RespValue::Bool(b) => {
            if resp3 {
                out.extend_from_slice(if *b { b"#t\r\n" } else { b"#f\r\n" });
            } else {
                out.extend_from_slice(if *b { b":1\r\n" } else { b":0\r\n" });
            }
        }
        RespValue::Double(d) => {
            if resp3 {
                out.extend_from_slice(format!(",{d}\r\n").as_bytes());
            } else {
                let s = d.to_string();
                out.extend_from_slice(format!("${}\r\n{s}\r\n", s.len()).as_bytes());
            }
        }
        RespValue::Array(items) => {
            out.extend_from_slice(format!("*{}\r\n", items.len()).as_bytes());
            for item in items {
                encode_resp_value_into(item, resp3, out);
            }
        }
        RespValue::Set(items) => {
            let prefix = if resp3 { '~' } else { '*' };
            out.extend_from_slice(format!("{prefix}{}\r\n", items.len()).as_bytes());
            for item in items {
                encode_resp_value_into(item, resp3, out);
            }
        }
        RespValue::Map(entries) => {
            if resp3 {
                out.extend_from_slice(format!("%{}\r\n", entries.len()).as_bytes());
                for (k, v) in entries {
                    encode_resp_value_into(k, resp3, out);
                    encode_resp_value_into(v, resp3, out);
                }
            } else {
                out.extend_from_slice(format!("*{}\r\n", entries.len() * 2).as_bytes());
                for (k, v) in entries {
                    encode_resp_value_into(k, resp3, out);
                    encode_resp_value_into(v, resp3, out);
                }
            }
        }
    }
}

/// Decodes a single RESP2/RESP3 frame from a byte slice, returning `(RespValue, bytes_consumed)`.
pub fn decode_resp_slice(input: &[u8]) -> Result<(RespValue, usize), EngineError> {
    let mut cursor = std::io::Cursor::new(input);
    let mut reader = BufReader::new(&mut cursor);
    let val = read_resp_value(&mut reader, 0)?;
    let consumed = reader.get_ref().position() as usize - reader.buffer().len();
    Ok((val, consumed))
}

fn read_crlf_line<R: BufRead>(reader: &mut R) -> Result<String, EngineError> {
    let mut buf = Vec::new();
    let n = reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| EngineError::Http(format!("RESP read error: {e}")))?;
    if n == 0 {
        return Err(EngineError::Http(
            "unexpected EOF reading RESP frame".into(),
        ));
    }
    if buf.len() > MAX_RESP_BULK_BYTES {
        return Err(EngineError::Http("RESP line exceeded max frame cap".into()));
    }
    while buf.last() == Some(&b'\n') || buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

/// Reads a single RESP2 or RESP3 value from a buffered stream with depth and byte caps.
pub fn read_resp_value<R: BufRead>(reader: &mut R, depth: usize) -> Result<RespValue, EngineError> {
    if depth > MAX_RESP_DEPTH {
        return Err(EngineError::Http(
            "RESP nesting depth limit exceeded".into(),
        ));
    }
    let line = read_crlf_line(reader)?;
    let mut chars = line.chars();
    let Some(prefix) = chars.next() else {
        return Err(EngineError::Http("empty RESP frame".into()));
    };
    let rest = chars.as_str();

    match prefix {
        '+' => Ok(RespValue::SimpleString(rest.to_string())),
        '-' => Ok(RespValue::Error(rest.to_string())),
        ':' => {
            let n = rest
                .trim()
                .parse::<i64>()
                .map_err(|_| EngineError::Http(format!("invalid RESP integer '{rest}'")))?;
            Ok(RespValue::Integer(n))
        }
        '_' => Ok(RespValue::Null),
        '#' => match rest.trim() {
            "t" => Ok(RespValue::Bool(true)),
            "f" => Ok(RespValue::Bool(false)),
            other => Err(EngineError::Http(format!(
                "invalid RESP3 boolean '#{other}'"
            ))),
        },
        ',' => {
            let d = rest
                .trim()
                .parse::<f64>()
                .map_err(|_| EngineError::Http(format!("invalid RESP3 double '{rest}'")))?;
            Ok(RespValue::Double(d))
        }
        '(' => Ok(RespValue::SimpleString(rest.to_string())),
        '$' | '=' | '!' => {
            let len = rest
                .trim()
                .parse::<i64>()
                .map_err(|_| EngineError::Http(format!("invalid RESP bulk length '{rest}'")))?;
            if len < 0 {
                return Ok(RespValue::Null);
            }
            let ulen = len as usize;
            if ulen > MAX_RESP_BULK_BYTES {
                return Err(EngineError::Http(format!(
                    "RESP bulk string length {ulen} exceeds max cap ({MAX_RESP_BULK_BYTES})"
                )));
            }
            let mut data = vec![0u8; ulen];
            reader
                .read_exact(&mut data)
                .map_err(|e| EngineError::Http(format!("RESP bulk read error: {e}")))?;
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .map_err(|e| EngineError::Http(format!("RESP bulk CRLF read error: {e}")))?;
            if prefix == '!' {
                Ok(RespValue::Error(String::from_utf8_lossy(&data).to_string()))
            } else if prefix == '=' {
                // RESP3 verbatim string: `txt:payload`
                let stripped = if data.len() >= 4 && data.get(3) == Some(&b':') {
                    data.get(4..).unwrap_or(&[]).to_vec()
                } else {
                    data
                };
                Ok(RespValue::BulkString(stripped))
            } else {
                Ok(RespValue::BulkString(data))
            }
        }
        '*' | '~' => {
            let len = rest
                .trim()
                .parse::<i64>()
                .map_err(|_| EngineError::Http(format!("invalid RESP array length '{rest}'")))?;
            if len < 0 {
                return Ok(RespValue::Null);
            }
            let ulen = len as usize;
            if ulen > MAX_RESP_COLLECTION_LEN {
                return Err(EngineError::Http(format!(
                    "RESP collection length {ulen} exceeds cap ({MAX_RESP_COLLECTION_LEN})"
                )));
            }
            let mut items = Vec::with_capacity(ulen.min(1024));
            for _ in 0..ulen {
                items.push(read_resp_value(reader, depth + 1)?);
            }
            if prefix == '~' {
                Ok(RespValue::Set(items))
            } else {
                Ok(RespValue::Array(items))
            }
        }
        '%' => {
            let len = rest
                .trim()
                .parse::<i64>()
                .map_err(|_| EngineError::Http(format!("invalid RESP3 map length '{rest}'")))?;
            if len < 0 {
                return Ok(RespValue::Null);
            }
            let ulen = len as usize;
            if ulen > MAX_RESP_COLLECTION_LEN {
                return Err(EngineError::Http(format!(
                    "RESP3 map length {ulen} exceeds cap ({MAX_RESP_COLLECTION_LEN})"
                )));
            }
            let mut pairs = Vec::with_capacity(ulen.min(1024));
            for _ in 0..ulen {
                let k = read_resp_value(reader, depth + 1)?;
                let v = read_resp_value(reader, depth + 1)?;
                pairs.push((k, v));
            }
            Ok(RespValue::Map(pairs))
        }
        other => Err(EngineError::Http(format!(
            "unsupported RESP type prefix '{other}'"
        ))),
    }
}

/// Connection configuration for the pure-Rust RESP2/RESP3 Redis client.
#[derive(Debug, Clone)]
pub struct RedisConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub database: Option<u32>,
    pub resp3: bool,
    pub timeout_ms: u64,
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 6379,
            username: None,
            password: None,
            database: None,
            resp3: false,
            timeout_ms: 5_000,
        }
    }
}

/// Pure-Rust synchronous TCP RESP2/RESP3 client.
pub struct RedisClient {
    reader: BufReader<TcpStream>,
}

impl RedisClient {
    /// Connects to a Redis / RESP2 / RESP3 TCP server and performs optional `HELLO 3`, `AUTH`,
    /// and `SELECT` handshake.
    pub fn connect(cfg: &RedisConfig) -> Result<Self, EngineError> {
        let addr_str = if cfg.host.contains(':') {
            format!("[{}]:{}", cfg.host, cfg.port)
        } else {
            format!("{}:{}", cfg.host, cfg.port)
        };
        let timeout = Duration::from_millis(cfg.timeout_ms.clamp(100, 60_000));
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| EngineError::Http(format!("Redis DNS resolution failed: {e}")))?
            .next()
            .ok_or_else(|| EngineError::Http(format!("no socket address for '{addr_str}'")))?;

        let stream = TcpStream::connect_timeout(&sock_addr, timeout)
            .map_err(|e| EngineError::Http(format!("Redis TCP connect failed: {e}")))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let mut client = Self {
            reader: BufReader::new(stream),
        };

        if cfg.resp3 {
            let reply = client.command(&[b"HELLO", b"3"])?;
            if let RespValue::Error(msg) = reply {
                return Err(EngineError::Http(format!("Redis HELLO 3 failed: {msg}")));
            }
        }

        if let Some(ref pass) = cfg.password {
            if !pass.is_empty() {
                let auth_reply = if let Some(ref user) = cfg.username {
                    if !user.is_empty() {
                        client.command(&[b"AUTH", user.as_bytes(), pass.as_bytes()])?
                    } else {
                        client.command(&[b"AUTH", pass.as_bytes()])?
                    }
                } else {
                    client.command(&[b"AUTH", pass.as_bytes()])?
                };
                if let RespValue::Error(msg) = auth_reply {
                    return Err(EngineError::Http(format!("Redis AUTH failed: {msg}")));
                }
            }
        }

        if let Some(db) = cfg.database {
            if db > 0 {
                let db_s = db.to_string();
                let sel_reply = client.command(&[b"SELECT", db_s.as_bytes()])?;
                if let RespValue::Error(msg) = sel_reply {
                    return Err(EngineError::Http(format!("Redis SELECT failed: {msg}")));
                }
            }
        }

        Ok(client)
    }

    /// Sends a single RESP command and reads its RESP2/RESP3 response.
    pub fn command(&mut self, args: &[&[u8]]) -> Result<RespValue, EngineError> {
        let encoded = encode_resp_command(args);
        self.reader
            .get_mut()
            .write_all(&encoded)
            .map_err(|e| EngineError::Http(format!("Redis write failed: {e}")))?;
        self.reader
            .get_mut()
            .flush()
            .map_err(|e| EngineError::Http(format!("Redis flush failed: {e}")))?;
        read_resp_value(&mut self.reader, 0)
    }
}
