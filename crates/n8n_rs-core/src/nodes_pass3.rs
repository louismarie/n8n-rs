use crate::error::EngineError;
use crate::expr::{
    compare_values, evaluate_string, evaluate_value, get_dot_path, number_to_value,
    remove_dot_path, set_dot_path, value_to_f64, value_to_string, ExprContext, ExprRuntimeMeta,
};
use crate::nodes::NodeExecOutcome;
use crate::nodes_ext::stringify_csv;
use crate::storage::CredentialRecord;
use crate::workflow::WorkflowNode;
use base64::Engine as _;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, ZlibEncoder};
use flate2::{Compression, GzBuilder};
use hmac::{Hmac, Mac};
use regex::Regex;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Sha256, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, OnceLock};

/// Hard cap on decompressed bytes for gzip and ZIP payloads (16 MiB) to defend against decompression bombs.
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 1024;
const MAX_INLINE_MD_DEPTH: usize = 32;

/// Constant-time byte slice comparison to prevent timing side-channels on HMAC/JWT/Auth checks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Recorded email captured by `n8n-nodes-base.emailSend` (SMTP mock sink).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordedEmail {
    pub node_name: String,
    pub item_index: usize,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<String>,
    pub message_id: String,
}

/// Execution-scoped SQLite connection cache so multi-node SQL workflows sharing `:memory:`
/// or a file path observe each other's DDL/DML deterministically.
#[derive(Default, Clone)]
pub struct SqlConnectionPool {
    conns: Arc<Mutex<BTreeMap<String, Connection>>>,
}

impl std::fmt::Debug for SqlConnectionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.conns.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("SqlConnectionPool")
            .field("open_connections", &count)
            .finish()
    }
}

impl SqlConnectionPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_connection<F, T>(&self, db_key: &str, f: F) -> Result<T, EngineError>
    where
        F: FnOnce(&Connection) -> Result<T, EngineError>,
    {
        let mut guard = self
            .conns
            .lock()
            .map_err(|_| EngineError::Storage("SQL connection pool lock poisoned".into()))?;
        if !guard.contains_key(db_key) {
            let conn = if db_key == ":memory:" || db_key.starts_with("memory:") {
                Connection::open_in_memory()
            } else {
                Connection::open(db_key)
            }
            .map_err(|e| EngineError::Storage(format!("failed opening SQLite '{db_key}': {e}")))?;
            let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
            guard.insert(db_key.to_string(), conn);
        }
        let conn = guard
            .get(db_key)
            .ok_or_else(|| EngineError::Storage(format!("missing SQLite connection '{db_key}'")))?;
        f(conn)
    }
}

// ============================================================================
// 1. Postgres Connection String Parser & Parameterized SQL Query Node
//    (`n8n-nodes-base.postgres` & `n8n-nodes-base.sqlite`)
// ============================================================================

/// Parsed PostgreSQL connection URI (`postgres://user:pass@host:port/database?key=val`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostgresConnectionConfig {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
    pub database: String,
    pub params: BTreeMap<String, String>,
}

/// Parses a `postgres://` or `postgresql://` connection string into a [`PostgresConnectionConfig`].
pub fn parse_postgres_url(url: &str) -> Result<PostgresConnectionConfig, EngineError> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("postgres://")
        .or_else(|| trimmed.strip_prefix("postgresql://"))
        .ok_or_else(|| {
            EngineError::InvalidWorkflow(format!(
                "invalid postgres connection string (must start with postgres:// or postgresql://): '{}'",
                crate::postgres_wire::redact_postgres_url(trimmed)
            ))
        })?;

    let (before_query, query_part) = match rest.split_once('?') {
        Some((lhs, rhs)) => (lhs, Some(rhs)),
        None => (rest, None),
    };

    let (authority, db_part) = match before_query.split_once('/') {
        Some((auth, db)) => (auth, db),
        None => (before_query, ""),
    };

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((ui, hp)) => (Some(ui), hp),
        None => (None, authority),
    };

    let (user, password) = match userinfo {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (
                if u.is_empty() {
                    None
                } else {
                    Some(u.to_string())
                },
                Some(p.to_string()),
            ),
            None => (
                if ui.is_empty() {
                    None
                } else {
                    Some(ui.to_string())
                },
                None,
            ),
        },
        None => (None, None),
    };

    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(EngineError::InvalidWorkflow(format!(
                "invalid IPv6 host in postgres URL '{}'",
                crate::postgres_wire::redact_postgres_url(trimmed)
            )));
        };
        let h = after_open.get(..close_idx).unwrap_or("");
        let rem = after_open.get(close_idx + 1..).unwrap_or("");
        let p = if let Some(ps) = rem.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| {
                EngineError::InvalidWorkflow(format!(
                    "invalid port in postgres URL '{}'",
                    crate::postgres_wire::redact_postgres_url(trimmed)
                ))
            })?
        } else {
            5432
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = hostport.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| {
            EngineError::InvalidWorkflow(format!(
                "invalid port in postgres URL '{}'",
                crate::postgres_wire::redact_postgres_url(trimmed)
            ))
        })?;
        (h.to_string(), p)
    } else {
        (hostport.to_string(), 5432)
    };

    if host.is_empty() {
        return Err(EngineError::InvalidWorkflow(format!(
            "missing host in postgres URL '{}'",
            crate::postgres_wire::redact_postgres_url(trimmed)
        )));
    }

    let mut params = BTreeMap::new();
    if let Some(q) = query_part {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                params.insert(k.to_string(), v.to_string());
            } else {
                params.insert(pair.to_string(), String::new());
            }
        }
    }

    let database = if db_part.is_empty() {
        "postgres".to_string()
    } else {
        db_part.to_string()
    };

    Ok(PostgresConnectionConfig {
        host,
        port,
        user,
        password,
        database,
        params,
    })
}

/// Rewrites PostgreSQL-style `$1`, `$2`, ... positional placeholders into SQLite `?1`, `?2`, ...
/// while skipping string literals (`'...'`) and double-quoted identifiers (`"..."`).
pub fn rewrite_postgres_placeholders(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if in_single {
            if b == b'\'' {
                out.push('\'');
                if bytes.get(i + 1) == Some(&b'\'') {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
                i += 1;
                continue;
            }
            if let Some(ch) = sql.get(i..).and_then(|s| s.chars().next()) {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if in_double {
            if b == b'"' {
                out.push('"');
                if bytes.get(i + 1) == Some(&b'"') {
                    out.push('"');
                    i += 2;
                    continue;
                }
                in_double = false;
                i += 1;
                continue;
            }
            if let Some(ch) = sql.get(i..).and_then(|s| s.chars().next()) {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                out.push('\'');
                i += 1;
            }
            b'"' => {
                in_double = true;
                out.push('"');
                i += 1;
            }
            b'$' if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                out.push('?');
                i += 1;
                while let Some(&d) = bytes.get(i) {
                    if d.is_ascii_digit() {
                        out.push(d as char);
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => {
                // Preserve UTF-8 characters properly
                if let Some(ch) = sql.get(i..).and_then(|s| s.chars().next()) {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
        }
    }
    out
}

fn json_to_sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    SqlValue::Integer(i)
                } else {
                    SqlValue::Real(u as f64)
                }
            } else {
                SqlValue::Real(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => SqlValue::Text(s.clone()),
        Value::Array(_) | Value::Object(_) => {
            SqlValue::Text(serde_json::to_string(v).unwrap_or_default())
        }
    }
}

fn sql_ref_to_json(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => number_to_value(f),
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).to_string()),
        ValueRef::Blob(bytes) => {
            Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
        }
    }
}

fn validate_sql_ident(name: &str, node_name: &str) -> Result<String, EngineError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        || trimmed.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("invalid SQL identifier '{trimmed}'"),
        });
    }
    Ok(format!("\"{trimmed}\""))
}

enum SqlBindings {
    Positional(Vec<SqlValue>),
    Named(Vec<(String, SqlValue)>),
}

fn resolve_sql_bindings(params: &Value, ctx: &ExprContext<'_>) -> Result<SqlBindings, EngineError> {
    let raw = params
        .get("options")
        .and_then(|o| o.get("queryReplacement"))
        .or_else(|| params.get("queryReplacement"))
        .or_else(|| {
            params
                .get("additionalFields")
                .and_then(|a| a.get("queryParams"))
        })
        .or_else(|| params.get("params"))
        .or_else(|| params.get("queryParams"));

    let Some(spec) = raw else {
        return Ok(SqlBindings::Positional(Vec::new()));
    };

    let evaluated = evaluate_value(spec, ctx)?;
    match evaluated {
        Value::Null => Ok(SqlBindings::Positional(Vec::new())),
        Value::Array(arr) => Ok(SqlBindings::Positional(
            arr.iter().map(json_to_sql_value).collect(),
        )),
        Value::Object(map) => {
            let mut pairs = Vec::with_capacity(map.len());
            for (k, v) in map {
                let prefixed = if k.starts_with(':') || k.starts_with('@') || k.starts_with('$') {
                    k
                } else {
                    format!(":{k}")
                };
                pairs.push((prefixed, json_to_sql_value(&v)));
            }
            Ok(SqlBindings::Named(pairs))
        }
        Value::String(s) => {
            if s.trim().is_empty() {
                return Ok(SqlBindings::Positional(Vec::new()));
            }
            let vals: Vec<SqlValue> = s
                .split(',')
                .map(|part| SqlValue::Text(part.trim().to_string()))
                .collect();
            Ok(SqlBindings::Positional(vals))
        }
        other => Ok(SqlBindings::Positional(vec![json_to_sql_value(&other)])),
    }
}

fn execute_parameterized_statement(
    conn: &Connection,
    sql: &str,
    bindings: &SqlBindings,
    node_name: &str,
) -> Result<Vec<Value>, EngineError> {
    let rewritten = rewrite_postgres_placeholders(sql);
    let mut stmt = conn
        .prepare(&rewritten)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("SQL prepare failed: {e}"),
        })?;

    let col_count = stmt.column_count();
    if col_count > 0 {
        let col_names: Vec<String> = (0..col_count)
            .map(|i| stmt.column_name(i).unwrap_or("col").to_string())
            .collect();

        let mut out_rows = Vec::new();
        match bindings {
            SqlBindings::Positional(vals) => {
                let refs: Vec<&dyn rusqlite::ToSql> =
                    vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
                let mut rows =
                    stmt.query(refs.as_slice())
                        .map_err(|e| EngineError::NodeExecutionFailed {
                            node: node_name.to_string(),
                            message: format!("SQL query failed: {e}"),
                        })?;
                while let Some(row) = rows.next().map_err(|e| EngineError::NodeExecutionFailed {
                    node: node_name.to_string(),
                    message: format!("SQL row read failed: {e}"),
                })? {
                    let mut obj = Map::new();
                    for (i, col) in col_names.iter().enumerate() {
                        let vref =
                            row.get_ref(i)
                                .map_err(|e| EngineError::NodeExecutionFailed {
                                    node: node_name.to_string(),
                                    message: format!("SQL column decode failed: {e}"),
                                })?;
                        obj.insert(col.clone(), sql_ref_to_json(vref));
                    }
                    out_rows.push(Value::Object(obj));
                }
            }
            SqlBindings::Named(pairs) => {
                let refs: Vec<(&str, &dyn rusqlite::ToSql)> = pairs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v as &dyn rusqlite::ToSql))
                    .collect();
                let mut rows =
                    stmt.query(refs.as_slice())
                        .map_err(|e| EngineError::NodeExecutionFailed {
                            node: node_name.to_string(),
                            message: format!("SQL named query failed: {e}"),
                        })?;
                while let Some(row) = rows.next().map_err(|e| EngineError::NodeExecutionFailed {
                    node: node_name.to_string(),
                    message: format!("SQL row read failed: {e}"),
                })? {
                    let mut obj = Map::new();
                    for (i, col) in col_names.iter().enumerate() {
                        let vref =
                            row.get_ref(i)
                                .map_err(|e| EngineError::NodeExecutionFailed {
                                    node: node_name.to_string(),
                                    message: format!("SQL column decode failed: {e}"),
                                })?;
                        obj.insert(col.clone(), sql_ref_to_json(vref));
                    }
                    out_rows.push(Value::Object(obj));
                }
            }
        }
        Ok(out_rows)
    } else {
        let affected = match bindings {
            SqlBindings::Positional(vals) => {
                let refs: Vec<&dyn rusqlite::ToSql> =
                    vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
                stmt.execute(refs.as_slice())
            }
            SqlBindings::Named(pairs) => {
                let refs: Vec<(&str, &dyn rusqlite::ToSql)> = pairs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v as &dyn rusqlite::ToSql))
                    .collect();
                stmt.execute(refs.as_slice())
            }
        }
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("SQL execute failed: {e}"),
        })?;

        let mut res_obj = Map::new();
        res_obj.insert("rowCount".to_string(), Value::from(affected as u64));
        res_obj.insert(
            "lastInsertRowid".to_string(),
            Value::from(conn.last_insert_rowid()),
        );
        Ok(vec![Value::Object(res_obj)])
    }
}

#[allow(clippy::too_many_arguments)]
pub fn exec_sql_node(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    sql_pool: &SqlConnectionPool,
    default_db_path: Option<&str>,
    credentials: &BTreeMap<String, CredentialRecord>,
    live_postgres: bool,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;

    let node_wants_live_pg = node.node_type == "n8n-nodes-base.postgres"
        && (live_postgres
            || params.get("livePostgres").and_then(Value::as_bool) == Some(true)
            || params
                .get("options")
                .and_then(|o| o.get("livePostgres"))
                .and_then(Value::as_bool)
                == Some(true)
            || params.get("driver").and_then(Value::as_str) == Some("postgres")
            || std::env::var("N8N_RS_LIVE_POSTGRES").as_deref() == Ok("1"));

    if node_wants_live_pg {
        return crate::postgres_wire::exec_live_postgres(
            node,
            items,
            node_outputs,
            meta,
            credentials,
        );
    }

    // Validate Postgres connectionString if provided (either directly or via credential)
    let parsed_pg = crate::postgres_wire::resolve_postgres_config(node, credentials)?;

    let db_key = params
        .get("sqlitePath")
        .or_else(|| params.get("dbPath"))
        .or_else(|| params.get("database"))
        .or_else(|| params.get("options").and_then(|o| o.get("database")))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .or_else(|| default_db_path.map(String::from))
        .or_else(|| {
            parsed_pg
                .as_ref()
                .map(|pg| format!("memory:{}", pg.database))
        })
        .unwrap_or_else(|| ":memory:".to_string());

    let operation = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("executeQuery");
    let returning = crate::postgres_wire::wants_returning(params);
    let use_tx = crate::postgres_wire::wants_transaction(params);

    let run_items: Vec<Value> = if items.is_empty() {
        vec![Value::Object(Map::new())]
    } else {
        items.to_vec()
    };

    let mut all_rows: Vec<Value> = Vec::new();

    sql_pool.with_connection(&db_key, |conn| {
        // Optional setup DDL statements (run once per node invocation)
        if let Some(setup_arr) = params.get("setupQueries").and_then(Value::as_array) {
            for ddl_val in setup_arr {
                if let Some(ddl) = ddl_val.as_str() {
                    conn.execute_batch(ddl)
                        .map_err(|e| EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: format!("SQL setup query failed: {e}"),
                        })?;
                }
            }
        }

        if use_tx {
            conn.execute_batch("SAVEPOINT n8n_rs_tx;").map_err(|e| {
                EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("SQL SAVEPOINT failed: {e}"),
                }
            })?;
        }

        let exec_body = (|| -> Result<(), EngineError> {
            let execute_once = params
                .get("options")
                .and_then(|o| o.get("executeOnce"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let iter_count = if execute_once { 1 } else { run_items.len() };

            for idx in 0..iter_count {
                let item = run_items.get(idx).unwrap_or(&Value::Null);
                let ctx = ExprContext::new(item, &run_items, idx, node_outputs, meta);

                match operation {
                    "executeQuery" => {
                        let raw_query = params.get("query").unwrap_or(&Value::Null);
                        let sql_str = value_to_string(&evaluate_value(raw_query, &ctx)?);
                        if sql_str.trim().is_empty() {
                            return Err(EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: "SQL query parameter is empty".into(),
                            });
                        }
                        let bindings = resolve_sql_bindings(params, &ctx)?;
                        let rows =
                            execute_parameterized_statement(conn, &sql_str, &bindings, &node.name)?;
                        all_rows.extend(rows);
                    }
                    "insert" | "upsert" => {
                        let table_raw = params
                            .get("table")
                            .and_then(|t| t.get("value").or(Some(t)))
                            .unwrap_or(&Value::Null);
                        let table_name = value_to_string(&evaluate_value(table_raw, &ctx)?);
                        let safe_table = validate_sql_ident(&table_name, &node.name)?;

                        let mut cols: Vec<(String, SqlValue)> = Vec::new();
                        if let Some(col_map) = params
                            .get("columns")
                            .and_then(|c| c.get("value"))
                            .and_then(Value::as_object)
                        {
                            for (k, v) in col_map {
                                let ev = evaluate_value(v, &ctx)?;
                                cols.push((k.clone(), json_to_sql_value(&ev)));
                            }
                        } else if let Some(col_list) = params.get("columns").and_then(Value::as_str)
                        {
                            for k in col_list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                                let v = get_dot_path(item, k).cloned().unwrap_or(Value::Null);
                                cols.push((k.to_string(), json_to_sql_value(&v)));
                            }
                        } else if let Some(obj) = item.as_object() {
                            for (k, v) in obj {
                                cols.push((k.clone(), json_to_sql_value(v)));
                            }
                        }

                        if cols.is_empty() {
                            return Err(EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: "SQL insert/upsert requires at least one column".into(),
                            });
                        }

                        let mut col_idents = Vec::with_capacity(cols.len());
                        let mut placeholders = Vec::with_capacity(cols.len());
                        let mut values = Vec::with_capacity(cols.len());
                        for (i, (cname, cval)) in cols.iter().enumerate() {
                            col_idents.push(validate_sql_ident(cname, &node.name)?);
                            placeholders.push(format!("?{}", i + 1));
                            values.push(cval.clone());
                        }

                        let mut sql = format!(
                            "INSERT INTO {safe_table} ({}) VALUES ({})",
                            col_idents.join(", "),
                            placeholders.join(", ")
                        );

                        if operation == "upsert" {
                            let conflict_cols: Vec<String> = params
                                .get("matchingColumns")
                                .or_else(|| {
                                    params.get("columns").and_then(|c| c.get("matchingColumns"))
                                })
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .map(String::from)
                                        .collect()
                                })
                                .unwrap_or_else(|| vec!["id".to_string()]);
                            let mut conflict_idents = Vec::new();
                            for cc in &conflict_cols {
                                conflict_idents.push(validate_sql_ident(cc, &node.name)?);
                            }
                            let conflict_set: BTreeSet<&str> =
                                conflict_cols.iter().map(String::as_str).collect();
                            let updates: Vec<String> = cols
                                .iter()
                                .filter(|(c, _)| !conflict_set.contains(c.as_str()))
                                .map(|(c, _)| {
                                    let safe = validate_sql_ident(c, &node.name)?;
                                    Ok(format!("{safe} = excluded.{safe}"))
                                })
                                .collect::<Result<Vec<_>, EngineError>>()?;
                            if !updates.is_empty() {
                                sql.push_str(&format!(
                                    " ON CONFLICT({}) DO UPDATE SET {}",
                                    conflict_idents.join(", "),
                                    updates.join(", ")
                                ));
                            } else {
                                sql.push_str(&format!(
                                    " ON CONFLICT({}) DO NOTHING",
                                    conflict_idents.join(", ")
                                ));
                            }
                        }

                        if returning {
                            sql.push_str(" RETURNING *");
                        }

                        let rows = execute_parameterized_statement(
                            conn,
                            &sql,
                            &SqlBindings::Positional(values),
                            &node.name,
                        )?;
                        if returning {
                            all_rows.extend(rows);
                        } else {
                            let mut out_obj = item.as_object().cloned().unwrap_or_default();
                            if let Some(first_meta) = rows.first().and_then(Value::as_object) {
                                for (mk, mv) in first_meta {
                                    out_obj.insert(mk.clone(), mv.clone());
                                }
                            }
                            all_rows.push(Value::Object(out_obj));
                        }
                    }
                    "update" => {
                        let table_raw = params
                            .get("table")
                            .and_then(|t| t.get("value").or(Some(t)))
                            .unwrap_or(&Value::Null);
                        let table_name = value_to_string(&evaluate_value(table_raw, &ctx)?);
                        let safe_table = validate_sql_ident(&table_name, &node.name)?;
                        let match_col = params
                            .get("matchingColumn")
                            .or_else(|| params.get("updateKey"))
                            .and_then(Value::as_str)
                            .unwrap_or("id");
                        let safe_match = validate_sql_ident(match_col, &node.name)?;

                        let mut set_clauses = Vec::new();
                        let mut values = Vec::new();
                        if let Some(col_map) = params
                            .get("columns")
                            .and_then(|c| c.get("value"))
                            .and_then(Value::as_object)
                        {
                            for (k, v) in col_map {
                                if k == match_col {
                                    continue;
                                }
                                let safe_c = validate_sql_ident(k, &node.name)?;
                                let ev = evaluate_value(v, &ctx)?;
                                values.push(json_to_sql_value(&ev));
                                set_clauses.push(format!("{safe_c} = ?{}", values.len()));
                            }
                        }
                        if set_clauses.is_empty() {
                            return Err(EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: "SQL update requires at least one column to update".into(),
                            });
                        }
                        let key_val = params
                            .get("columns")
                            .and_then(|c| c.get("value"))
                            .and_then(|m| m.get(match_col))
                            .map(|v| evaluate_value(v, &ctx))
                            .transpose()?
                            .or_else(|| get_dot_path(item, match_col).cloned())
                            .unwrap_or(Value::Null);
                        values.push(json_to_sql_value(&key_val));
                        let mut sql = format!(
                            "UPDATE {safe_table} SET {} WHERE {safe_match} = ?{}",
                            set_clauses.join(", "),
                            values.len()
                        );
                        if returning {
                            sql.push_str(" RETURNING *");
                        }
                        let rows = execute_parameterized_statement(
                            conn,
                            &sql,
                            &SqlBindings::Positional(values),
                            &node.name,
                        )?;
                        all_rows.extend(rows);
                    }
                    "delete" => {
                        let table_raw = params
                            .get("table")
                            .and_then(|t| t.get("value").or(Some(t)))
                            .unwrap_or(&Value::Null);
                        let table_name = value_to_string(&evaluate_value(table_raw, &ctx)?);
                        let safe_table = validate_sql_ident(&table_name, &node.name)?;
                        let match_col = params
                            .get("matchingColumn")
                            .or_else(|| params.get("deleteKey"))
                            .and_then(Value::as_str)
                            .unwrap_or("id");
                        let safe_match = validate_sql_ident(match_col, &node.name)?;
                        let key_val = params
                            .get("value")
                            .map(|v| evaluate_value(v, &ctx))
                            .transpose()?
                            .or_else(|| get_dot_path(item, match_col).cloned())
                            .unwrap_or(Value::Null);
                        let mut sql = format!("DELETE FROM {safe_table} WHERE {safe_match} = ?1");
                        if returning {
                            sql.push_str(" RETURNING *");
                        }
                        let rows = execute_parameterized_statement(
                            conn,
                            &sql,
                            &SqlBindings::Positional(vec![json_to_sql_value(&key_val)]),
                            &node.name,
                        )?;
                        all_rows.extend(rows);
                    }
                    "select" => {
                        let table_raw = params
                            .get("table")
                            .and_then(|t| t.get("value").or(Some(t)))
                            .unwrap_or(&Value::Null);
                        let table_name = value_to_string(&evaluate_value(table_raw, &ctx)?);
                        let safe_table = validate_sql_ident(&table_name, &node.name)?;
                        let mut where_parts = Vec::new();
                        let mut values = Vec::new();
                        if let Some(conds) = params
                            .get("where")
                            .and_then(|w| w.get("values"))
                            .and_then(Value::as_array)
                        {
                            for cond in conds {
                                let col = cond.get("column").and_then(Value::as_str).unwrap_or("");
                                let safe_c = validate_sql_ident(col, &node.name)?;
                                let op = match cond
                                    .get("condition")
                                    .and_then(Value::as_str)
                                    .unwrap_or("equal")
                                {
                                    "notEqual" | "!=" => "!=",
                                    "gt" | ">" => ">",
                                    "gte" | ">=" => ">=",
                                    "lt" | "<" => "<",
                                    "lte" | "<=" => "<=",
                                    "like" | "LIKE" => "LIKE",
                                    _ => "=",
                                };
                                let val = evaluate_value(
                                    cond.get("value").unwrap_or(&Value::Null),
                                    &ctx,
                                )?;
                                values.push(json_to_sql_value(&val));
                                where_parts.push(format!("{safe_c} {op} ?{}", values.len()));
                            }
                        }
                        let mut sql = format!("SELECT * FROM {safe_table}");
                        if !where_parts.is_empty() {
                            sql.push_str(" WHERE ");
                            sql.push_str(&where_parts.join(" AND "));
                        }
                        if let Some(order_col) = params.get("orderBy").and_then(Value::as_str) {
                            let safe_o = validate_sql_ident(order_col, &node.name)?;
                            let dir = params
                                .get("orderDirection")
                                .and_then(Value::as_str)
                                .filter(|d| d.eq_ignore_ascii_case("DESC"))
                                .map(|_| "DESC")
                                .unwrap_or("ASC");
                            sql.push_str(&format!(" ORDER BY {safe_o} {dir}"));
                        }
                        if let Some(lim) = params.get("limit").and_then(Value::as_u64) {
                            sql.push_str(&format!(" LIMIT {}", lim.min(100_000)));
                        }
                        let rows = execute_parameterized_statement(
                            conn,
                            &sql,
                            &SqlBindings::Positional(values),
                            &node.name,
                        )?;
                        all_rows.extend(rows);
                    }
                    other => {
                        return Err(EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: format!("unsupported SQL operation '{other}'"),
                        });
                    }
                }
            }
            Ok(())
        })();

        if use_tx {
            match exec_body {
                Ok(()) => {
                    conn.execute_batch("RELEASE n8n_rs_tx;").map_err(|e| {
                        EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: format!("SQL RELEASE savepoint failed: {e}"),
                        }
                    })?;
                    Ok(())
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK TO n8n_rs_tx; RELEASE n8n_rs_tx;");
                    Err(e)
                }
            }
        } else {
            exec_body
        }
    })?;

    Ok(NodeExecOutcome::single(all_rows))
}

// ============================================================================
// 2. Markdown Node (`n8n-nodes-base.markdown`: Markdown <-> HTML)
// ============================================================================

pub fn exec_markdown(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("markdownToHtml");
    let dest_key = params
        .get("destinationKey")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");

    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let mut obj = item.as_object().cloned().unwrap_or_default();

        if mode == "htmlToMarkdown" {
            let src = resolve_text_param_or_field(params.get("html"), item, &ctx, "html")?;
            let md = html_to_markdown(&src);
            set_dot_path(&mut obj, dest_key, Value::String(md), true);
        } else {
            let src = resolve_text_param_or_field(params.get("markdown"), item, &ctx, "markdown")?;
            let html = markdown_to_html(&src);
            set_dot_path(&mut obj, dest_key, Value::String(html), true);
        }
        out.push(Value::Object(obj));
    }

    Ok(NodeExecOutcome::single(out))
}

fn resolve_text_param_or_field(
    param: Option<&Value>,
    item: &Value,
    ctx: &ExprContext<'_>,
    default_field: &str,
) -> Result<String, EngineError> {
    match param {
        Some(Value::String(s)) if s.starts_with('=') => {
            Ok(value_to_string(&evaluate_string(s, ctx)?))
        }
        Some(Value::String(s)) if !s.is_empty() => {
            if let Some(found) = get_dot_path(item, s) {
                Ok(value_to_string(found))
            } else {
                Ok(s.clone())
            }
        }
        Some(other) => Ok(value_to_string(&evaluate_value(other, ctx)?)),
        None => Ok(get_dot_path(item, default_field)
            .map(value_to_string)
            .unwrap_or_default()),
    }
}

fn escape_html_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Pure-Rust deterministic Markdown -> HTML renderer.
pub fn markdown_to_html(md: &str) -> String {
    let normalized = md.replace("\r\n", "\n");
    let raw_lines: Vec<&str> = normalized.split('\n').collect();

    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < raw_lines.len() {
        let line = raw_lines.get(i).copied().unwrap_or("");
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fenced code block ```
        if trimmed.starts_with("```") {
            let lang = trimmed.trim_start_matches('`').trim();
            i += 1;
            let mut code_lines = Vec::new();
            while i < raw_lines.len() {
                let cl = raw_lines.get(i).copied().unwrap_or("");
                if cl.trim().starts_with("```") {
                    i += 1;
                    break;
                }
                code_lines.push(escape_html_text(cl));
                i += 1;
            }
            let code_body = code_lines.join("\n");
            if lang.is_empty() {
                out.push(format!("<pre><code>{code_body}</code></pre>"));
            } else {
                out.push(format!(
                    "<pre><code class=\"language-{}\">{code_body}</code></pre>",
                    escape_html_text(lang)
                ));
            }
            continue;
        }

        // Horizontal rule
        if is_horizontal_rule(trimmed) {
            out.push("<hr />".to_string());
            i += 1;
            continue;
        }

        // ATX Headings # .. ######
        if let Some((hash_count, content)) = parse_atx_heading(trimmed) {
            out.push(format!(
                "<h{hash_count}>{}</h{hash_count}>",
                render_inline_markdown(content)
            ));
            i += 1;
            continue;
        }

        // Blockquote
        if trimmed.starts_with("> ") || trimmed == ">" {
            let mut quote_lines = Vec::new();
            while i < raw_lines.len() {
                let ql = raw_lines.get(i).copied().unwrap_or("").trim();
                if let Some(rest) = ql.strip_prefix("> ") {
                    quote_lines.push(rest);
                    i += 1;
                } else if ql == ">" {
                    quote_lines.push("");
                    i += 1;
                } else {
                    break;
                }
            }
            let inner = render_inline_markdown(&quote_lines.join(" "));
            out.push(format!("<blockquote><p>{inner}</p></blockquote>"));
            continue;
        }

        // GFM pipe table (`| col1 | col2 |` followed by `| --- | --- |`)
        if trimmed.contains('|')
            && i + 1 < raw_lines.len()
            && is_gfm_table_separator(raw_lines.get(i + 1).copied().unwrap_or("").trim())
        {
            let headers = split_gfm_table_row(trimmed);
            i += 2;
            let mut body_rows = Vec::new();
            while i < raw_lines.len() {
                let rl = raw_lines.get(i).copied().unwrap_or("").trim();
                if rl.is_empty() || !rl.contains('|') {
                    break;
                }
                body_rows.push(split_gfm_table_row(rl));
                i += 1;
            }
            let ths: String = headers
                .iter()
                .map(|h| format!("<th>{}</th>", render_inline_markdown(h)))
                .collect();
            let trs: String = body_rows
                .iter()
                .map(|row| {
                    let tds: String = row
                        .iter()
                        .map(|cell| format!("<td>{}</td>", render_inline_markdown(cell)))
                        .collect();
                    format!("<tr>{tds}</tr>")
                })
                .collect();
            out.push(format!(
                "<table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table>"
            ));
            continue;
        }

        // Unordered list (including GFM task list items `- [x]` / `- [ ]`)
        if trimmed.starts_with("- ") || trimmed.starts_with("* ") {
            let mut items_html = Vec::new();
            while i < raw_lines.len() {
                let ul = raw_lines.get(i).copied().unwrap_or("").trim();
                if let Some(rest) = ul.strip_prefix("- ").or_else(|| ul.strip_prefix("* ")) {
                    let body = rest.trim();
                    if let Some(task) = body
                        .strip_prefix("[x] ")
                        .or_else(|| body.strip_prefix("[X] "))
                    {
                        items_html.push(format!(
                            "<li><input type=\"checkbox\" checked disabled /> {}</li>",
                            render_inline_markdown(task.trim())
                        ));
                    } else if let Some(task) = body.strip_prefix("[ ] ") {
                        items_html.push(format!(
                            "<li><input type=\"checkbox\" disabled /> {}</li>",
                            render_inline_markdown(task.trim())
                        ));
                    } else {
                        items_html.push(format!("<li>{}</li>", render_inline_markdown(body)));
                    }
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(format!("<ul>{}</ul>", items_html.join("")));
            continue;
        }

        // Ordered list
        if is_ordered_list_line(trimmed).is_some() {
            let mut items_html = Vec::new();
            while i < raw_lines.len() {
                let ol = raw_lines.get(i).copied().unwrap_or("").trim();
                if let Some(rest) = is_ordered_list_line(ol) {
                    items_html.push(format!("<li>{}</li>", render_inline_markdown(rest.trim())));
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(format!("<ol>{}</ol>", items_html.join("")));
            continue;
        }

        // Paragraph (accumulate until blank line or block starter; always consume at least one line)
        let mut para = Vec::new();
        while i < raw_lines.len() {
            let pl = raw_lines.get(i).copied().unwrap_or("");
            let pt = pl.trim();
            if !para.is_empty() && is_markdown_block_starter(pt) {
                break;
            }
            para.push(pt);
            i += 1;
        }
        out.push(format!(
            "<p>{}</p>",
            render_inline_markdown(&para.join(" "))
        ));
    }

    out.join("\n")
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    trimmed == "---" || trimmed == "***" || trimmed == "___"
}

fn parse_atx_heading(trimmed: &str) -> Option<(usize, &str)> {
    let hash_count = trimmed.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hash_count)
        && trimmed
            .as_bytes()
            .get(hash_count)
            .is_some_and(|&b| b == b' ')
    {
        Some((
            hash_count,
            trimmed.get(hash_count + 1..).unwrap_or("").trim(),
        ))
    } else {
        None
    }
}

fn is_markdown_block_starter(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with("```")
        || is_horizontal_rule(trimmed)
        || parse_atx_heading(trimmed).is_some()
        || trimmed.starts_with("> ")
        || trimmed == ">"
        || trimmed.starts_with("- ")
        || trimmed.starts_with("* ")
        || is_ordered_list_line(trimmed).is_some()
}

fn is_gfm_table_separator(line: &str) -> bool {
    if !line.contains('-') {
        return false;
    }
    let cells = split_gfm_table_row(line);
    !cells.is_empty()
        && cells.iter().all(|c| {
            let t = c.trim();
            !t.is_empty()
                && t.chars().all(|ch| ch == '-' || ch == ':' || ch == ' ')
                && t.contains('-')
        })
}

fn split_gfm_table_row(line: &str) -> Vec<String> {
    let trimmed = line.trim().trim_start_matches('|').trim_end_matches('|');
    trimmed
        .split('|')
        .map(|cell| cell.trim().to_string())
        .collect()
}

fn sanitize_markdown_href(url: &str) -> String {
    let trimmed = url.trim();
    let lower: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_control() && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:")
    {
        "#".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_ordered_list_line(s: &str) -> Option<&str> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 && s.get(digits..digits + 2) == Some(". ") {
        s.get(digits + 2..)
    } else {
        None
    }
}

fn render_inline_markdown(input: &str) -> String {
    render_inline_markdown_depth(input, 0)
}

fn render_inline_markdown_depth(input: &str, depth: usize) -> String {
    if depth >= MAX_INLINE_MD_DEPTH {
        return escape_html_text(input);
    }
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = match chars.get(i) {
            Some(&c) => c,
            None => break,
        };

        // Inline code `...`
        if ch == '`' {
            if let Some(end_rel) = chars
                .get(i + 1..)
                .and_then(|sl| sl.iter().position(|&c| c == '`'))
            {
                let code: String = chars
                    .get(i + 1..i + 1 + end_rel)
                    .unwrap_or(&[])
                    .iter()
                    .collect();
                out.push_str("<code>");
                out.push_str(&escape_html_text(&code));
                out.push_str("</code>");
                i += end_rel + 2;
                continue;
            }
        }

        // Image ![alt](src)
        if ch == '!' && chars.get(i + 1) == Some(&'[') {
            if let Some((alt, src, next_i)) = parse_md_link(&chars, i + 1) {
                out.push_str(&format!(
                    "<img src=\"{}\" alt=\"{}\" />",
                    escape_html_text(&src),
                    escape_html_text(&alt)
                ));
                i = next_i;
                continue;
            }
        }

        // Link [label](url) — blocks dangerous javascript:/vbscript:/data: schemes
        if ch == '[' {
            if let Some((label, url, next_i)) = parse_md_link(&chars, i) {
                let safe_url = sanitize_markdown_href(&url);
                out.push_str(&format!(
                    "<a href=\"{}\">{}</a>",
                    escape_html_text(&safe_url),
                    render_inline_markdown_depth(&label, depth + 1)
                ));
                i = next_i;
                continue;
            }
        }

        // Strikethrough ~~...~~
        if ch == '~' && chars.get(i + 1) == Some(&'~') {
            if let Some(end_rel) = find_double_delim(&chars, i + 2, '~') {
                let inner: String = chars
                    .get(i + 2..i + 2 + end_rel)
                    .unwrap_or(&[])
                    .iter()
                    .collect();
                out.push_str("<del>");
                out.push_str(&render_inline_markdown_depth(&inner, depth + 1));
                out.push_str("</del>");
                i += end_rel + 4;
                continue;
            }
        }

        // Bold **...** or __...__
        if (ch == '*' && chars.get(i + 1) == Some(&'*'))
            || (ch == '_' && chars.get(i + 1) == Some(&'_'))
        {
            if let Some(end_rel) = find_double_delim(&chars, i + 2, ch) {
                let inner: String = chars
                    .get(i + 2..i + 2 + end_rel)
                    .unwrap_or(&[])
                    .iter()
                    .collect();
                out.push_str("<strong>");
                out.push_str(&render_inline_markdown_depth(&inner, depth + 1));
                out.push_str("</strong>");
                i += 2 + end_rel + 2;
                continue;
            }
        }

        // Italic *...* or _..._
        if ch == '*' || ch == '_' {
            if let Some(end_rel) = chars
                .get(i + 1..)
                .and_then(|sl| sl.iter().position(|&c| c == ch))
            {
                if end_rel > 0 {
                    let inner: String = chars
                        .get(i + 1..i + 1 + end_rel)
                        .unwrap_or(&[])
                        .iter()
                        .collect();
                    out.push_str("<em>");
                    out.push_str(&render_inline_markdown_depth(&inner, depth + 1));
                    out.push_str("</em>");
                    i += end_rel + 2;
                    continue;
                }
            }
        }

        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
        i += 1;
    }

    out
}

fn find_double_delim(chars: &[char], start: usize, delim: char) -> Option<usize> {
    let slice = chars.get(start..)?;
    (0..slice.len().saturating_sub(1))
        .find(|&idx| slice.get(idx) == Some(&delim) && slice.get(idx + 1) == Some(&delim))
}

fn parse_md_link(chars: &[char], open_bracket: usize) -> Option<(String, String, usize)> {
    let after_open = chars.get(open_bracket + 1..)?;
    let close_bracket_rel = after_open.iter().position(|&c| c == ']')?;
    let label: String = after_open.get(..close_bracket_rel)?.iter().collect();
    let paren_idx = open_bracket + 1 + close_bracket_rel + 1;
    if chars.get(paren_idx) != Some(&'(') {
        return None;
    }
    let after_paren = chars.get(paren_idx + 1..)?;
    let mut depth = 0usize;
    let mut close_paren_rel: Option<usize> = None;
    for (idx, &ch) in after_paren.iter().enumerate() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            if depth == 0 {
                close_paren_rel = Some(idx);
                break;
            }
            depth -= 1;
        }
    }
    let close_rel = close_paren_rel?;
    let url: String = after_paren.get(..close_rel)?.iter().collect();
    Some((label, url, paren_idx + 1 + close_rel + 1))
}

fn html_to_markdown_rules() -> &'static [(Regex, &'static str)] {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        let patterns: &[(&str, &str)] = &[
            (r"(?is)<h1[^>]*>(.*?)</h1>", "# $1\n\n"),
            (r"(?is)<h2[^>]*>(.*?)</h2>", "## $1\n\n"),
            (r"(?is)<h3[^>]*>(.*?)</h3>", "### $1\n\n"),
            (r"(?is)<h4[^>]*>(.*?)</h4>", "#### $1\n\n"),
            (r"(?is)<h5[^>]*>(.*?)</h5>", "##### $1\n\n"),
            (r"(?is)<h6[^>]*>(.*?)</h6>", "###### $1\n\n"),
            (
                r"(?is)<pre[^>]*><code[^>]*>(.*?)</code></pre>",
                "```\n$1\n```\n\n",
            ),
            (r"(?is)<strong[^>]*>(.*?)</strong>", "**$1**"),
            (r"(?is)<b[^>]*>(.*?)</b>", "**$1**"),
            (r"(?is)<em[^>]*>(.*?)</em>", "*$1*"),
            (r"(?is)<i[^>]*>(.*?)</i>", "*$1*"),
            (r"(?is)<code[^>]*>(.*?)</code>", "`$1`"),
            (
                r#"(?is)<a[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>"#,
                "[$2]($1)",
            ),
            (r"(?is)<blockquote[^>]*>(.*?)</blockquote>", "> $1\n\n"),
            (r"(?is)<li[^>]*>(.*?)</li>", "- $1\n"),
            (r"(?is)</?(ul|ol)[^>]*>", "\n"),
            (r"(?is)<hr\s*/?>", "---\n\n"),
            (r"(?is)<br\s*/?>", "\n"),
            (r"(?is)<p[^>]*>(.*?)</p>", "$1\n\n"),
            (r"(?is)<[^>]+>", ""),
        ];
        patterns
            .iter()
            .filter_map(|&(pat, rep)| Regex::new(pat).ok().map(|re| (re, rep)))
            .collect()
    })
}

/// Pure-Rust deterministic HTML -> Markdown converter.
pub fn html_to_markdown(html: &str) -> String {
    let mut s = html.replace("\r\n", "\n");
    for (re, rep) in html_to_markdown_rules() {
        s = re.replace_all(&s, *rep).into_owned();
    }
    let decoded = s
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    // Collapse excessive blank lines
    let mut lines = Vec::new();
    let mut prev_blank = false;
    for line in decoded.lines() {
        let t = line.trim();
        if t.is_empty() {
            if !prev_blank && !lines.is_empty() {
                lines.push(String::new());
            }
            prev_blank = true;
        } else {
            lines.push(t.to_string());
            prev_blank = false;
        }
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\n")
}

// ============================================================================
// 3. Binary Data Helpers (`item.binary`), ConvertToFile, MoveBinaryData, Compression
// ============================================================================

/// Creates a standard n8n binary attachment object `{ data, mimeType, fileName, fileExtension, fileSize }`.
pub fn make_binary_entry(bytes: &[u8], mime_type: &str, file_name: &str) -> Value {
    let ext = file_name
        .rsplit_once('.')
        .map(|(_, e)| e.to_string())
        .unwrap_or_default();
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut m = Map::new();
    m.insert("data".to_string(), Value::String(b64));
    m.insert("mimeType".to_string(), Value::String(mime_type.to_string()));
    m.insert("fileName".to_string(), Value::String(file_name.to_string()));
    m.insert("fileExtension".to_string(), Value::String(ext));
    m.insert("fileSize".to_string(), Value::from(bytes.len() as u64));
    Value::Object(m)
}

/// Reads and base64-decodes a binary entry from `item.binary[prop_name]`.
pub fn read_binary_entry(
    item: &Value,
    prop_name: &str,
    node_name: &str,
) -> Result<(Vec<u8>, String, String), EngineError> {
    let entry = item
        .get("binary")
        .and_then(|b| b.get(prop_name))
        .and_then(Value::as_object)
        .ok_or_else(|| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("missing binary property '{prop_name}'"),
        })?;
    let b64 = entry.get("data").and_then(Value::as_str).ok_or_else(|| {
        EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("binary property '{prop_name}' has no base64 'data' field"),
        }
    })?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("invalid base64 in binary property '{prop_name}': {e}"),
        })?;
    let mime = entry
        .get("mimeType")
        .and_then(Value::as_str)
        .unwrap_or("application/octet-stream")
        .to_string();
    let file_name = entry
        .get("fileName")
        .and_then(Value::as_str)
        .unwrap_or(prop_name)
        .to_string();
    Ok((bytes, mime, file_name))
}

/// `n8n-nodes-base.convertToFile`: JSON -> CSV / JSON / NDJSON / Text / Base64 binary attachment (`item.binary`).
pub fn exec_convert_to_file(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let op = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("csv");
    let bin_prop = params
        .get("binaryPropertyName")
        .or_else(|| params.get("options").and_then(|o| o.get("fileName")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let custom_file_name = params
        .get("options")
        .and_then(|o| o.get("fileName"))
        .or_else(|| params.get("fileName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    let (bytes, mime_type, file_name) = match op {
        "toJson" | "json" => {
            let pretty = params
                .get("options")
                .and_then(|o| o.get("format"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let txt = if pretty {
                serde_json::to_string_pretty(items).unwrap_or_default()
            } else {
                serde_json::to_string(items).unwrap_or_default()
            };
            (
                txt.into_bytes(),
                "application/json",
                custom_file_name.unwrap_or("data.json"),
            )
        }
        "ndjson" | "toNdjson" => {
            let lines: Vec<String> = items
                .iter()
                .map(|it| serde_json::to_string(it).unwrap_or_default())
                .collect();
            (
                lines.join("\n").into_bytes(),
                "application/x-ndjson",
                custom_file_name.unwrap_or("data.ndjson"),
            )
        }
        "toText" | "text" => {
            let src_prop = params
                .get("sourceProperty")
                .and_then(Value::as_str)
                .unwrap_or("data");
            let joined: Vec<String> = items
                .iter()
                .map(|it| {
                    get_dot_path(it, src_prop)
                        .map(value_to_string)
                        .unwrap_or_default()
                })
                .collect();
            (
                joined.join("\n").into_bytes(),
                "text/plain",
                custom_file_name.unwrap_or("data.txt"),
            )
        }
        "toBinary" | "base64" => {
            let src_prop = params
                .get("sourceProperty")
                .and_then(Value::as_str)
                .unwrap_or("data");
            let raw = items
                .first()
                .and_then(|it| get_dot_path(it, src_prop))
                .map(value_to_string)
                .unwrap_or_default();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(raw.trim())
                .unwrap_or_else(|_| raw.into_bytes());
            let mime = params
                .get("options")
                .and_then(|o| o.get("mimeType"))
                .and_then(Value::as_str)
                .unwrap_or("application/octet-stream");
            (decoded, mime, custom_file_name.unwrap_or("data.bin"))
        }
        _ => {
            // csv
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
            let csv_text = stringify_csv(items, delimiter, header_row);
            (
                csv_text.into_bytes(),
                "text/csv",
                custom_file_name.unwrap_or("data.csv"),
            )
        }
    };

    let mut binary_map = Map::new();
    binary_map.insert(
        bin_prop.to_string(),
        make_binary_entry(&bytes, mime_type, file_name),
    );
    let mut out_obj = Map::new();
    out_obj.insert("binary".to_string(), Value::Object(binary_map));
    out_obj.insert("fileName".to_string(), Value::String(file_name.to_string()));
    out_obj.insert("mimeType".to_string(), Value::String(mime_type.to_string()));
    out_obj.insert("fileSize".to_string(), Value::from(bytes.len() as u64));

    Ok(NodeExecOutcome::single(vec![Value::Object(out_obj)]))
}

/// `n8n-nodes-base.moveBinaryData`: converts between JSON fields and `item.binary`.
pub fn exec_move_binary_data(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("binaryToJson");
    let source_key = params
        .get("sourceKey")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let dest_key = params
        .get("destinationKey")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let set_all_data = params
        .get("setAllData")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let keep_source = params
        .get("options")
        .and_then(|o| o.get("keepSource"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let mut obj = item.as_object().cloned().unwrap_or_default();

        if mode == "jsonToBinary" {
            let file_name = params
                .get("options")
                .and_then(|o| o.get("fileName"))
                .and_then(Value::as_str)
                .unwrap_or("data.json");
            let mime_type = params
                .get("options")
                .and_then(|o| o.get("mimeType"))
                .and_then(Value::as_str)
                .unwrap_or("application/json");
            let encoding = params
                .get("options")
                .and_then(|o| o.get("encoding"))
                .and_then(Value::as_str)
                .unwrap_or("utf8");

            let payload_val = if set_all_data {
                let mut clean = obj.clone();
                clean.remove("binary");
                Value::Object(clean)
            } else {
                get_dot_path(item, source_key)
                    .cloned()
                    .unwrap_or(Value::Null)
            };

            let bytes = if encoding.eq_ignore_ascii_case("base64") {
                let s = value_to_string(&payload_val);
                base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .map_err(|e| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("moveBinaryData base64 decode failed: {e}"),
                    })?
            } else {
                match &payload_val {
                    Value::String(s) => s.as_bytes().to_vec(),
                    other => serde_json::to_vec(other).unwrap_or_default(),
                }
            };

            if !keep_source {
                if set_all_data {
                    let prev_bin = obj.remove("binary");
                    obj.clear();
                    if let Some(b) = prev_bin {
                        obj.insert("binary".to_string(), b);
                    }
                } else {
                    remove_dot_path(&mut obj, source_key, true);
                }
            }

            let bin_entry = make_binary_entry(&bytes, mime_type, file_name);
            let bin_obj = obj
                .entry("binary".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(bm) = bin_obj.as_object_mut() {
                bm.insert(dest_key.to_string(), bin_entry);
            }
            out.push(Value::Object(obj));
        } else {
            // binaryToJson
            let (bytes, mime, _fname) = read_binary_entry(item, source_key, &node.name)?;
            let encoding = params
                .get("options")
                .and_then(|o| o.get("encoding"))
                .and_then(Value::as_str)
                .unwrap_or("utf8");
            let parse_json = params
                .get("options")
                .and_then(|o| o.get("jsonParse"))
                .and_then(Value::as_bool)
                .unwrap_or_else(|| mime.contains("json") || set_all_data);

            let converted = if encoding.eq_ignore_ascii_case("base64") {
                Value::String(base64::engine::general_purpose::STANDARD.encode(&bytes))
            } else {
                let txt = String::from_utf8_lossy(&bytes).to_string();
                if parse_json {
                    serde_json::from_str::<Value>(&txt).unwrap_or(Value::String(txt))
                } else {
                    Value::String(txt)
                }
            };

            if !keep_source {
                if let Some(bm) = obj.get_mut("binary").and_then(Value::as_object_mut) {
                    bm.remove(source_key);
                    if bm.is_empty() {
                        obj.remove("binary");
                    }
                }
            }

            if set_all_data {
                if let Some(parsed_obj) = converted.as_object() {
                    let mut next = parsed_obj.clone();
                    if let Some(b) = obj.get("binary") {
                        next.insert("binary".to_string(), b.clone());
                    }
                    out.push(Value::Object(next));
                    continue;
                }
            }

            set_dot_path(&mut obj, dest_key, converted, true);
            out.push(Value::Object(obj));
        }
    }

    Ok(NodeExecOutcome::single(out))
}

/// `n8n-nodes-base.compression`: real gzip & PKZIP compress/decompress on `item.binary`.
pub fn exec_compression(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let operation = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("compress");
    let output_format = params
        .get("outputFormat")
        .and_then(Value::as_str)
        .unwrap_or("gzip");
    let bin_props_raw = params
        .get("binaryPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let dest_prop = params
        .get("outputPropertyName")
        .or_else(|| params.get("destinationKey"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let output_prefix = params
        .get("outputPrefix")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("file_");

    let mut out = Vec::with_capacity(items.len());

    for item in items {
        let mut obj = item.as_object().cloned().unwrap_or_default();

        if operation == "decompress" {
            let (raw_bytes, _mime, fname) = read_binary_entry(item, bin_props_raw, &node.name)?;
            let is_zip =
                raw_bytes.len() >= 4 && raw_bytes.get(..4) == Some(&[0x50, 0x4b, 0x03, 0x04]);
            let is_gzip = raw_bytes.len() >= 2 && raw_bytes.get(..2) == Some(&[0x1f, 0x8b]);

            let mut new_bin = Map::new();
            if is_zip || (!is_gzip && output_format.eq_ignore_ascii_case("zip")) {
                let entries = unzip_bytes(&raw_bytes, &node.name)?;
                for (idx, (entry_name, entry_bytes)) in entries.into_iter().enumerate() {
                    let key = format!("{output_prefix}{idx}");
                    let mime = guess_mime_from_filename(&entry_name);
                    new_bin.insert(key, make_binary_entry(&entry_bytes, mime, &entry_name));
                }
            } else if !is_gzip && output_format.eq_ignore_ascii_case("zlib") {
                let decompressed = unzlib_bytes(&raw_bytes, &node.name)?;
                let out_name = fname
                    .strip_suffix(".zlib")
                    .or_else(|| fname.strip_suffix(".zz"))
                    .unwrap_or("decompressed.bin")
                    .to_string();
                let mime = guess_mime_from_filename(&out_name);
                let out_key = if params.get("outputPrefix").is_some() {
                    format!("{output_prefix}0")
                } else {
                    dest_prop.to_string()
                };
                new_bin.insert(out_key, make_binary_entry(&decompressed, mime, &out_name));
            } else if !is_gzip && output_format.eq_ignore_ascii_case("deflate") {
                let decompressed = inflate_raw_bytes(&raw_bytes, &node.name)?;
                let out_name = fname
                    .strip_suffix(".deflate")
                    .unwrap_or("decompressed.bin")
                    .to_string();
                let mime = guess_mime_from_filename(&out_name);
                let out_key = if params.get("outputPrefix").is_some() {
                    format!("{output_prefix}0")
                } else {
                    dest_prop.to_string()
                };
                new_bin.insert(out_key, make_binary_entry(&decompressed, mime, &out_name));
            } else {
                let decompressed = gunzip_bytes(&raw_bytes, &node.name)?;
                let out_name = fname
                    .strip_suffix(".gz")
                    .unwrap_or("decompressed.bin")
                    .to_string();
                let mime = guess_mime_from_filename(&out_name);
                let out_key = if params.get("outputPrefix").is_some() {
                    format!("{output_prefix}0")
                } else {
                    dest_prop.to_string()
                };
                new_bin.insert(out_key, make_binary_entry(&decompressed, mime, &out_name));
            }
            obj.insert("binary".to_string(), Value::Object(new_bin));
            out.push(Value::Object(obj));
        } else {
            // compress
            let level = parse_compression_level(params.get("compressionLevel"));
            let prop_names: Vec<&str> = bin_props_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();

            if output_format.eq_ignore_ascii_case("zip") {
                let mut entries = Vec::new();
                for prop in &prop_names {
                    let (bytes, _mime, fname) = read_binary_entry(item, prop, &node.name)?;
                    entries.push((fname, bytes));
                }
                let zip_bytes = zip_entries(&entries, &node.name)?;
                let archive_name = params
                    .get("fileName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("archive.zip");
                let mut new_bin = Map::new();
                new_bin.insert(
                    dest_prop.to_string(),
                    make_binary_entry(&zip_bytes, "application/zip", archive_name),
                );
                obj.insert("binary".to_string(), Value::Object(new_bin));
                out.push(Value::Object(obj));
            } else if output_format.eq_ignore_ascii_case("zlib") {
                let first_prop = prop_names.first().copied().unwrap_or("data");
                let (bytes, _mime, fname) = read_binary_entry(item, first_prop, &node.name)?;
                let z_bytes = zlib_bytes_with_level(&bytes, level, &node.name)?;
                let default_z_name = format!("{fname}.zlib");
                let archive_name = params
                    .get("fileName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&default_z_name);
                let mut new_bin = Map::new();
                new_bin.insert(
                    dest_prop.to_string(),
                    make_binary_entry(&z_bytes, "application/zlib", archive_name),
                );
                obj.insert("binary".to_string(), Value::Object(new_bin));
                out.push(Value::Object(obj));
            } else if output_format.eq_ignore_ascii_case("deflate") {
                let first_prop = prop_names.first().copied().unwrap_or("data");
                let (bytes, _mime, fname) = read_binary_entry(item, first_prop, &node.name)?;
                let d_bytes = deflate_raw_bytes_with_level(&bytes, level, &node.name)?;
                let default_d_name = format!("{fname}.deflate");
                let archive_name = params
                    .get("fileName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&default_d_name);
                let mut new_bin = Map::new();
                new_bin.insert(
                    dest_prop.to_string(),
                    make_binary_entry(&d_bytes, "application/octet-stream", archive_name),
                );
                obj.insert("binary".to_string(), Value::Object(new_bin));
                out.push(Value::Object(obj));
            } else {
                // gzip
                let first_prop = prop_names.first().copied().unwrap_or("data");
                let (bytes, _mime, fname) = read_binary_entry(item, first_prop, &node.name)?;
                let gz_bytes = gzip_bytes_with_level(&bytes, level, &node.name)?;
                let default_gz_name = format!("{fname}.gz");
                let archive_name = params
                    .get("fileName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&default_gz_name);
                let mut new_bin = Map::new();
                new_bin.insert(
                    dest_prop.to_string(),
                    make_binary_entry(&gz_bytes, "application/gzip", archive_name),
                );
                obj.insert("binary".to_string(), Value::Object(new_bin));
                out.push(Value::Object(obj));
            }
        }
    }

    Ok(NodeExecOutcome::single(out))
}

fn guess_mime_from_filename(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".csv") {
        "text/csv"
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html"
    } else if lower.ends_with(".xml") {
        "application/xml"
    } else if lower.ends_with(".txt") || lower.ends_with(".md") {
        "text/plain"
    } else if lower.ends_with(".ndjson") {
        "application/x-ndjson"
    } else {
        "application/octet-stream"
    }
}

fn parse_compression_level(val: Option<&Value>) -> Compression {
    match val {
        Some(Value::Number(n)) => Compression::new((n.as_u64().unwrap_or(6).min(9)) as u32),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "none" | "0" => Compression::none(),
            "fast" | "1" => Compression::fast(),
            "best" | "9" => Compression::best(),
            other => other
                .parse::<u32>()
                .map(|l| Compression::new(l.min(9)))
                .unwrap_or_else(|_| Compression::default()),
        },
        _ => Compression::default(),
    }
}

/// Deterministic RFC 1952 GZIP encoder (fixed mtime = 0).
pub fn gzip_bytes(input: &[u8], node_name: &str) -> Result<Vec<u8>, EngineError> {
    gzip_bytes_with_level(input, Compression::default(), node_name)
}

fn gzip_bytes_with_level(
    input: &[u8],
    level: Compression,
    node_name: &str,
) -> Result<Vec<u8>, EngineError> {
    let mut encoder = GzBuilder::new().mtime(0).write(Vec::new(), level);
    encoder
        .write_all(input)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("gzip write failed: {e}"),
        })?;
    encoder
        .finish()
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("gzip finish failed: {e}"),
        })
}

/// RFC 1950 ZLIB encoder.
pub fn zlib_bytes(input: &[u8], node_name: &str) -> Result<Vec<u8>, EngineError> {
    zlib_bytes_with_level(input, Compression::default(), node_name)
}

fn zlib_bytes_with_level(
    input: &[u8],
    level: Compression,
    node_name: &str,
) -> Result<Vec<u8>, EngineError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), level);
    encoder
        .write_all(input)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("zlib write failed: {e}"),
        })?;
    encoder
        .finish()
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("zlib finish failed: {e}"),
        })
}

/// RFC 1950 ZLIB decoder with strict `MAX_DECOMPRESSED_BYTES` decompression-bomb cap.
pub fn unzlib_bytes(input: &[u8], node_name: &str) -> Result<Vec<u8>, EngineError> {
    let decoder = ZlibDecoder::new(input);
    let mut limited = decoder.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("zlib decompress failed: {e}"),
        })?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!(
                "zlib payload exceeded max decompressed size ({MAX_DECOMPRESSED_BYTES} bytes)"
            ),
        });
    }
    Ok(out)
}

/// RFC 1951 raw DEFLATE encoder.
pub fn deflate_raw_bytes_with_level(
    input: &[u8],
    level: Compression,
    node_name: &str,
) -> Result<Vec<u8>, EngineError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), level);
    encoder
        .write_all(input)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("deflate write failed: {e}"),
        })?;
    encoder
        .finish()
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("deflate finish failed: {e}"),
        })
}

/// RFC 1951 raw DEFLATE decoder with strict `MAX_DECOMPRESSED_BYTES` decompression-bomb cap.
pub fn inflate_raw_bytes(input: &[u8], node_name: &str) -> Result<Vec<u8>, EngineError> {
    let decoder = DeflateDecoder::new(input);
    let mut limited = decoder.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("deflate decompress failed: {e}"),
        })?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!(
                "deflate payload exceeded max decompressed size ({MAX_DECOMPRESSED_BYTES} bytes)"
            ),
        });
    }
    Ok(out)
}

/// Safe RFC 1952 GZIP decoder with decompression bomb cap.
pub fn gunzip_bytes(input: &[u8], node_name: &str) -> Result<Vec<u8>, EngineError> {
    let decoder = GzDecoder::new(input);
    let mut limited = decoder.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("gzip decompress failed: {e}"),
        })?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: format!("decompressed payload exceeds {MAX_DECOMPRESSED_BYTES} byte limit"),
        });
    }
    Ok(out)
}

/// Standard IEEE 802.3 CRC-32 checksum (used for PKZIP archives).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Deterministic PKZIP writer using DEFLATE (method 8) via `flate2`.
pub fn zip_entries(entries: &[(String, Vec<u8>)], node_name: &str) -> Result<Vec<u8>, EngineError> {
    let mut archive = Vec::new();
    let mut central_dir = Vec::new();

    for (name, raw) in entries {
        let crc = crc32_ieee(raw);
        let mut deflater = DeflateEncoder::new(Vec::new(), Compression::default());
        deflater
            .write_all(raw)
            .map_err(|e| EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!("zip deflate write failed: {e}"),
            })?;
        let compressed = deflater
            .finish()
            .map_err(|e| EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!("zip deflate finish failed: {e}"),
            })?;

        let local_offset = archive.len() as u32;
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap_or(u16::MAX);
        let comp_size = compressed.len() as u32;
        let uncomp_size = raw.len() as u32;

        // Local file header (30 bytes + name + compressed data)
        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes()); // version needed
        archive.extend_from_slice(&0u16.to_le_bytes()); // flags
        archive.extend_from_slice(&8u16.to_le_bytes()); // method = DEFLATE
        archive.extend_from_slice(&0u16.to_le_bytes()); // fixed mod time
        archive.extend_from_slice(&0x0021u16.to_le_bytes()); // fixed mod date (1980-01-01)
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&comp_size.to_le_bytes());
        archive.extend_from_slice(&uncomp_size.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // extra len
        archive.extend_from_slice(
            name_bytes
                .get(..usize::from(name_len))
                .unwrap_or(name_bytes),
        );
        archive.extend_from_slice(&compressed);

        // Central directory header (46 bytes + name)
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&8u16.to_le_bytes()); // method = DEFLATE
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&comp_size.to_le_bytes());
        central_dir.extend_from_slice(&uncomp_size.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(
            name_bytes
                .get(..usize::from(name_len))
                .unwrap_or(name_bytes),
        );
    }

    let cd_offset = archive.len() as u32;
    let cd_size = central_dir.len() as u32;
    let entry_count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    archive.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes)
    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&cd_size.to_le_bytes());
    archive.extend_from_slice(&cd_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());

    Ok(archive)
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([*slice.first()?, *slice.get(1)?]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
    ]))
}

/// Safe PKZIP reader supporting STORE (0) and DEFLATE (8) with CRC-32 check and size cap.
pub fn unzip_bytes(input: &[u8], node_name: &str) -> Result<Vec<(String, Vec<u8>)>, EngineError> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    let mut total_uncompressed = 0usize;

    while pos + 30 <= input.len() {
        let sig = read_u32_le(input, pos).unwrap_or(0);
        if sig != 0x0403_4b50 {
            break;
        }
        if entries.len() >= MAX_ZIP_ENTRIES {
            return Err(EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!("ZIP archive exceeds {MAX_ZIP_ENTRIES} entry limit"),
            });
        }
        let method = read_u16_le(input, pos + 8).unwrap_or(0);
        let expected_crc = read_u32_le(input, pos + 14).unwrap_or(0);
        let comp_size = read_u32_le(input, pos + 18).unwrap_or(0) as usize;
        let name_len = read_u16_le(input, pos + 26).unwrap_or(0) as usize;
        let extra_len = read_u16_le(input, pos + 28).unwrap_or(0) as usize;

        let name_start = pos + 30;
        let name_end = name_start.saturating_add(name_len);
        let data_start = name_end.saturating_add(extra_len);
        let data_end = data_start.saturating_add(comp_size);
        if data_end > input.len() {
            return Err(EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: "truncated ZIP archive entry".into(),
            });
        }

        let name =
            String::from_utf8_lossy(input.get(name_start..name_end).unwrap_or(&[])).to_string();
        let comp_slice = input.get(data_start..data_end).unwrap_or(&[]);
        let remaining = MAX_DECOMPRESSED_BYTES.saturating_sub(total_uncompressed);

        let raw = match method {
            0 => {
                if comp_slice.len() > remaining {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node_name.to_string(),
                        message: format!("ZIP payload exceeds {MAX_DECOMPRESSED_BYTES} byte limit"),
                    });
                }
                comp_slice.to_vec()
            }
            8 => {
                let dec = DeflateDecoder::new(comp_slice);
                let mut limited = dec.take((remaining.saturating_add(1)) as u64);
                let mut out = Vec::new();
                limited
                    .read_to_end(&mut out)
                    .map_err(|e| EngineError::NodeExecutionFailed {
                        node: node_name.to_string(),
                        message: format!("zip inflate failed for '{name}': {e}"),
                    })?;
                if out.len() > remaining {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node_name.to_string(),
                        message: format!("ZIP payload exceeds {MAX_DECOMPRESSED_BYTES} byte limit"),
                    });
                }
                out
            }
            other => {
                return Err(EngineError::NodeExecutionFailed {
                    node: node_name.to_string(),
                    message: format!("unsupported ZIP compression method {other}"),
                });
            }
        };

        total_uncompressed = total_uncompressed.saturating_add(raw.len());
        if total_uncompressed > MAX_DECOMPRESSED_BYTES {
            return Err(EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!("ZIP payload exceeds {MAX_DECOMPRESSED_BYTES} byte limit"),
            });
        }

        let actual_crc = crc32_ieee(&raw);
        if actual_crc != expected_crc {
            return Err(EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!(
                    "ZIP CRC-32 mismatch for '{name}': expected {expected_crc:#010x}, got {actual_crc:#010x}"
                ),
            });
        }

        entries.push((name, raw));
        pos = data_end;
    }

    if entries.is_empty() {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: "invalid or empty ZIP archive".into(),
        });
    }

    Ok(entries)
}

// ============================================================================
// 4. Summarize Node (`n8n-nodes-base.summarize`)
// ============================================================================

pub fn exec_summarize(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    if items.is_empty() {
        return Ok(NodeExecOutcome::single(Vec::new()));
    }

    let params = &node.parameters;
    let dot_notation = !params
        .get("options")
        .and_then(|o| o.get("disableDotNotation"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let split_fields: Vec<String> = match params.get("fieldsToSplitBy") {
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    };

    let agg_specs = params
        .get("fieldsToSummarize")
        .and_then(|f| f.get("values"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    // Deterministic grouping by serialized group-key tuple using BTreeMap
    type GroupEntry<'a> = (Vec<(String, Value)>, Vec<&'a Value>);
    let mut groups: BTreeMap<String, GroupEntry<'_>> = BTreeMap::new();
    for item in items {
        let mut key_vals = Vec::with_capacity(split_fields.len());
        for sf in &split_fields {
            let v = if dot_notation {
                get_dot_path(item, sf).cloned().unwrap_or(Value::Null)
            } else {
                item.get(sf).cloned().unwrap_or(Value::Null)
            };
            key_vals.push((sf.clone(), v));
        }
        let group_key =
            serde_json::to_string(&key_vals.iter().map(|(_, v)| v).collect::<Vec<&Value>>())
                .unwrap_or_default();
        groups
            .entry(group_key)
            .or_insert_with(|| (key_vals, Vec::new()))
            .1
            .push(item);
    }

    let mut out = Vec::with_capacity(groups.len());
    for (_gkey, (key_vals, group_items)) in groups {
        let mut row = Map::new();
        for (sf, sv) in key_vals {
            set_dot_path(&mut row, &sf, sv, dot_notation);
        }

        for spec in &agg_specs {
            let agg = spec
                .get("aggregation")
                .and_then(Value::as_str)
                .unwrap_or("count");
            let field = spec.get("field").and_then(Value::as_str).unwrap_or("");
            let include_empty = spec
                .get("includeEmpty")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let explicit_out = spec
                .get("outputName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());

            let vals: Vec<Value> = group_items
                .iter()
                .filter_map(|it| {
                    let v = if field.is_empty() {
                        Some((*it).clone())
                    } else if dot_notation {
                        get_dot_path(it, field).cloned()
                    } else {
                        it.get(field).cloned()
                    };
                    match v {
                        Some(Value::Null) | None if !include_empty => None,
                        Some(Value::String(ref s)) if s.is_empty() && !include_empty => None,
                        Some(v) => Some(v),
                        None => Some(Value::Null),
                    }
                })
                .collect();

            let (default_prefix, agg_val) = match agg {
                "count" => ("count", Value::from(vals.len() as u64)),
                "countUnique" => {
                    let unique: BTreeSet<String> = vals
                        .iter()
                        .map(|v| serde_json::to_string(v).unwrap_or_default())
                        .collect();
                    ("count_unique", Value::from(unique.len() as u64))
                }
                "sum" => {
                    let total: f64 = vals.iter().map(value_to_f64).sum();
                    ("sum", number_to_value(total))
                }
                "average" | "avg" => {
                    if vals.is_empty() {
                        ("average", Value::Null)
                    } else {
                        let sum: f64 = vals.iter().map(value_to_f64).sum();
                        ("average", number_to_value(sum / (vals.len() as f64)))
                    }
                }
                "min" => {
                    let min_val = vals.iter().fold(None, |acc: Option<&Value>, v| match acc {
                        None => Some(v),
                        Some(cur) => {
                            if compare_values(v, cur) == Some(std::cmp::Ordering::Less) {
                                Some(v)
                            } else {
                                Some(cur)
                            }
                        }
                    });
                    ("min", min_val.cloned().unwrap_or(Value::Null))
                }
                "max" => {
                    let max_val = vals.iter().fold(None, |acc: Option<&Value>, v| match acc {
                        None => Some(v),
                        Some(cur) => {
                            if compare_values(v, cur) == Some(std::cmp::Ordering::Greater) {
                                Some(v)
                            } else {
                                Some(cur)
                            }
                        }
                    });
                    ("max", max_val.cloned().unwrap_or(Value::Null))
                }
                "concatenate" | "concat" => {
                    let sep = match spec
                        .get("separateBy")
                        .and_then(Value::as_str)
                        .unwrap_or(",")
                    {
                        "comma" | "," => ",",
                        "commaAndSpace" | ", " => ", ",
                        "space" | " " => " ",
                        "newLine" | "\n" => "\n",
                        "other" => spec
                            .get("customSeparator")
                            .and_then(Value::as_str)
                            .unwrap_or(","),
                        other => other,
                    };
                    let joined: Vec<String> = vals.iter().map(value_to_string).collect();
                    ("concatenated", Value::String(joined.join(sep)))
                }
                "append" => ("appended", Value::Array(vals)),
                _ => ("count", Value::from(vals.len() as u64)),
            };

            let out_col = match explicit_out {
                Some(name) => name.to_string(),
                None if field.is_empty() => default_prefix.to_string(),
                None => format!("{default_prefix}_{field}"),
            };
            row.insert(out_col, agg_val);
        }

        out.push(Value::Object(row));
    }

    Ok(NodeExecOutcome::single(out))
}

// ============================================================================
// 5. RenameKeys Node (`n8n-nodes-base.renameKeys`)
// ============================================================================

pub fn exec_rename_keys(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mut renames: Vec<(String, String)> = Vec::new();
    if let Some(entries) = params
        .get("keys")
        .and_then(|k| k.get("key"))
        .and_then(Value::as_array)
    {
        for entry in entries {
            let cur = entry
                .get("currentKey")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let next = entry
                .get("newKey")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !cur.is_empty() && !next.is_empty() {
                renames.push((cur.to_string(), next.to_string()));
            }
        }
    }

    let mut regex_rules: Vec<(Regex, String)> = Vec::new();
    if let Some(reps) = params
        .get("additionalOptions")
        .and_then(|o| o.get("regexReplacements"))
        .and_then(|r| r.get("replacements"))
        .and_then(Value::as_array)
    {
        for rep in reps {
            let pat = rep.get("searchRegex").and_then(Value::as_str).unwrap_or("");
            let repl = rep
                .get("replaceRegex")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !pat.is_empty() {
                let re = Regex::new(pat).map_err(|e| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("invalid renameKeys regex '{pat}': {e}"),
                })?;
                regex_rules.push((re, repl.to_string()));
            }
        }
    }

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let mut obj = item.as_object().cloned().unwrap_or_default();
        for (cur, next) in &renames {
            if let Some(val) = remove_dot_path(&mut obj, cur, true) {
                set_dot_path(&mut obj, next, val, true);
            }
        }
        if !regex_rules.is_empty() {
            let mut updated = Map::new();
            for (k, v) in obj {
                let mut new_k = k;
                for (re, repl) in &regex_rules {
                    new_k = re.replace_all(&new_k, repl.as_str()).into_owned();
                }
                updated.insert(new_k, v);
            }
            obj = updated;
        }
        out.push(Value::Object(obj));
    }

    Ok(NodeExecOutcome::single(out))
}

// ============================================================================
// 6. EmailSend Node (`n8n-nodes-base.emailSend` with Mock SMTP Sink Recording)
// ============================================================================

pub fn exec_email_send(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let node_slug: String = node
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();

    let mut out = Vec::with_capacity(items.len());
    let mut sent_emails = Vec::with_capacity(items.len());

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);

        let from = eval_opt_str(params.get("fromEmail"), &ctx)?.unwrap_or_default();
        let to_raw = eval_opt_str(params.get("toEmail"), &ctx)?.unwrap_or_default();
        let cc_raw = eval_opt_str(params.get("ccEmail"), &ctx)?.unwrap_or_default();
        let bcc_raw = eval_opt_str(params.get("bccEmail"), &ctx)?.unwrap_or_default();
        let subject = eval_opt_str(params.get("subject"), &ctx)?.unwrap_or_default();
        let text = eval_opt_str(params.get("text"), &ctx)?.filter(|s| !s.is_empty());
        let html = eval_opt_str(params.get("html"), &ctx)?.filter(|s| !s.is_empty());

        let to = split_email_list(&to_raw);
        let cc = split_email_list(&cc_raw);
        let bcc = split_email_list(&bcc_raw);

        if to.is_empty() {
            return Err(EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: "emailSend requires at least one 'toEmail' recipient".into(),
            });
        }

        let attach_prop_raw = params
            .get("options")
            .and_then(|o| o.get("attachments"))
            .or_else(|| params.get("attachments"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut attachments = Vec::new();
        for prop in attach_prop_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(entry) = item.get("binary").and_then(|b| b.get(prop)) {
                let fname = entry
                    .get("fileName")
                    .and_then(Value::as_str)
                    .unwrap_or(prop)
                    .to_string();
                attachments.push(fname);
            }
        }

        let message_id = format!("<n8n-rs-{node_slug}-{idx}@localhost>");
        let mut accepted = Vec::new();
        accepted.extend(to.iter().cloned());
        accepted.extend(cc.iter().cloned());
        accepted.extend(bcc.iter().cloned());

        let record = RecordedEmail {
            node_name: node.name.clone(),
            item_index: idx,
            from: from.clone(),
            to: to.clone(),
            cc: cc.clone(),
            bcc: bcc.clone(),
            subject: subject.clone(),
            text: text.clone(),
            html: html.clone(),
            attachments: attachments.clone(),
            message_id: message_id.clone(),
        };
        sent_emails.push(record);

        let mut res_obj = Map::new();
        res_obj.insert(
            "accepted".to_string(),
            Value::Array(accepted.into_iter().map(Value::String).collect()),
        );
        res_obj.insert("rejected".to_string(), Value::Array(Vec::new()));
        res_obj.insert("messageId".to_string(), Value::String(message_id));
        res_obj.insert("from".to_string(), Value::String(from));
        res_obj.insert(
            "to".to_string(),
            Value::Array(to.into_iter().map(Value::String).collect()),
        );
        res_obj.insert("subject".to_string(), Value::String(subject));
        if let Some(t) = text {
            res_obj.insert("text".to_string(), Value::String(t));
        }
        if let Some(h) = html {
            res_obj.insert("html".to_string(), Value::String(h));
        }
        res_obj.insert(
            "attachmentCount".to_string(),
            Value::from(attachments.len() as u64),
        );
        out.push(Value::Object(res_obj));
    }

    let mut outcome = NodeExecOutcome::single(out);
    outcome.sent_emails = sent_emails;
    Ok(outcome)
}

fn eval_opt_str(val: Option<&Value>, ctx: &ExprContext<'_>) -> Result<Option<String>, EngineError> {
    match val {
        Some(v) => Ok(Some(value_to_string(&evaluate_value(v, ctx)?))),
        None => Ok(None),
    }
}

fn split_email_list(raw: &str) -> Vec<String> {
    raw.split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

// ============================================================================
// 7. JWT Node (`n8n-nodes-base.jwt`: HS256 / HS384 / HS512 Sign, Verify, Decode)
// ============================================================================

fn compute_jwt_hmac(
    alg: &str,
    secret: &[u8],
    signing_input: &[u8],
) -> Result<Vec<u8>, EngineError> {
    match alg {
        "HS256" => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret)
                .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
            mac.update(signing_input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "HS384" => {
            let mut mac = Hmac::<Sha384>::new_from_slice(secret)
                .map_err(|e| EngineError::Crypto(format!("HMAC-SHA384 init error: {e}")))?;
            mac.update(signing_input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "HS512" => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret)
                .map_err(|e| EngineError::Crypto(format!("HMAC-SHA512 init error: {e}")))?;
            mac.update(signing_input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        other => Err(EngineError::Crypto(format!(
            "unsupported JWT algorithm '{other}' (expected HS256, HS384, or HS512)"
        ))),
    }
}

fn verify_jwt_hmac(
    alg: &str,
    secret: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<bool, EngineError> {
    match alg {
        "HS256" => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret)
                .map_err(|e| EngineError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
            mac.update(signing_input);
            Ok(mac.verify_slice(signature).is_ok())
        }
        "HS384" => {
            let mut mac = Hmac::<Sha384>::new_from_slice(secret)
                .map_err(|e| EngineError::Crypto(format!("HMAC-SHA384 init error: {e}")))?;
            mac.update(signing_input);
            Ok(mac.verify_slice(signature).is_ok())
        }
        "HS512" => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret)
                .map_err(|e| EngineError::Crypto(format!("HMAC-SHA512 init error: {e}")))?;
            mac.update(signing_input);
            Ok(mac.verify_slice(signature).is_ok())
        }
        other => Err(EngineError::Crypto(format!(
            "unsupported JWT algorithm '{other}' (expected HS256, HS384, or HS512)"
        ))),
    }
}

fn resolve_jwt_secret(
    node: &WorkflowNode,
    ctx: &ExprContext<'_>,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Result<String, EngineError> {
    let params = &node.parameters;
    if let Some(raw_sec) = params
        .get("options")
        .and_then(|o| o.get("overrideSecret"))
        .or_else(|| params.get("secret"))
    {
        let s = value_to_string(&evaluate_value(raw_sec, ctx)?);
        if !s.is_empty() {
            return Ok(s);
        }
    }
    if let Some(cred_obj) = node.credentials.as_ref().and_then(Value::as_object) {
        for (_ctype, ref_val) in cred_obj {
            let lookup_id = ref_val.get("id").and_then(Value::as_str);
            let lookup_name = ref_val.get("name").and_then(Value::as_str);
            if let Some(cred) = lookup_id
                .and_then(|id| credentials.get(id))
                .or_else(|| lookup_name.and_then(|n| credentials.get(n)))
            {
                if let Some(sec) = cred
                    .data
                    .get("secret")
                    .or_else(|| cred.data.get("passphrase"))
                    .and_then(Value::as_str)
                {
                    return Ok(sec.to_string());
                }
            }
        }
    }
    Ok(String::new())
}

pub fn exec_jwt(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let operation = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("sign");
    let default_alg = params
        .get("algorithm")
        .and_then(Value::as_str)
        .unwrap_or("HS256")
        .to_ascii_uppercase();

    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let secret = resolve_jwt_secret(node, &ctx, credentials)?;

        match operation {
            "sign" => {
                if secret.is_empty() {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: "JWT sign requires a non-empty secret".into(),
                    });
                }
                let mut payload_map: BTreeMap<String, Value> = BTreeMap::new();
                if let Some(raw_claims) = params
                    .get("claimsJson")
                    .or_else(|| params.get("payload"))
                    .or_else(|| params.get("claims"))
                {
                    let evaluated = evaluate_value(raw_claims, &ctx)?;
                    let parsed = match evaluated {
                        Value::String(ref s) => serde_json::from_str::<Value>(s).map_err(|e| {
                            EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: format!("invalid JWT claimsJson: {e}"),
                            }
                        })?,
                        other => other,
                    };
                    if let Some(obj) = parsed.as_object() {
                        for (k, v) in obj {
                            payload_map.insert(k.clone(), v.clone());
                        }
                    }
                } else if let Some(obj) = item.as_object() {
                    for (k, v) in obj {
                        payload_map.insert(k.clone(), v.clone());
                    }
                }

                // Optional standard claims from options
                if let Some(opts) = params.get("options").and_then(Value::as_object) {
                    if let Some(iss) = opts.get("issuer") {
                        let v = value_to_string(&evaluate_value(iss, &ctx)?);
                        if !v.is_empty() {
                            payload_map.insert("iss".to_string(), Value::String(v));
                        }
                    }
                    if let Some(aud) = opts.get("audience") {
                        let v = value_to_string(&evaluate_value(aud, &ctx)?);
                        if !v.is_empty() {
                            payload_map.insert("aud".to_string(), Value::String(v));
                        }
                    }
                    if let Some(sub) = opts.get("subject") {
                        let v = value_to_string(&evaluate_value(sub, &ctx)?);
                        if !v.is_empty() {
                            payload_map.insert("sub".to_string(), Value::String(v));
                        }
                    }
                    if let Some(exp_in) = opts.get("expiresIn") {
                        let secs = value_to_f64(&evaluate_value(exp_in, &ctx)?) as i64;
                        let base_iat = payload_map
                            .get("iat")
                            .and_then(Value::as_i64)
                            .unwrap_or_else(|| ctx.current_time().timestamp());
                        payload_map
                            .entry("iat".to_string())
                            .or_insert_with(|| Value::from(base_iat));
                        payload_map.insert("exp".to_string(), Value::from(base_iat + secs));
                    }
                }

                let mut header_map = BTreeMap::new();
                header_map.insert("alg", default_alg.as_str());
                header_map.insert("typ", "JWT");
                let header_json = serde_json::to_string(&header_map).unwrap_or_default();
                let payload_json = serde_json::to_string(&payload_map).unwrap_or_default();

                let header_b64 =
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header_json.as_bytes());
                let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(payload_json.as_bytes());
                let signing_input = format!("{header_b64}.{payload_b64}");
                let sig =
                    compute_jwt_hmac(&default_alg, secret.as_bytes(), signing_input.as_bytes())?;
                let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&sig);
                let token = format!("{signing_input}.{sig_b64}");

                let mut res = Map::new();
                res.insert("token".to_string(), Value::String(token));
                out.push(Value::Object(res));
            }
            "verify" | "decode" => {
                let raw_tok = params.get("token").unwrap_or(&Value::Null);
                let token = value_to_string(&evaluate_value(raw_tok, &ctx)?);
                let parts: Vec<&str> = token.trim().split('.').collect();
                if parts.len() != 3 {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: "malformed JWT: expected 3 dot-separated segments".into(),
                    });
                }
                let h_b64 = parts.first().copied().unwrap_or("");
                let p_b64 = parts.get(1).copied().unwrap_or("");
                let s_b64 = parts.get(2).copied().unwrap_or("");

                let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(h_b64)
                    .map_err(|e| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid JWT header base64url: {e}"),
                    })?;
                let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(p_b64)
                    .map_err(|e| EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid JWT payload base64url: {e}"),
                    })?;
                let header: Value = serde_json::from_slice(&header_bytes).map_err(|e| {
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid JWT header JSON: {e}"),
                    }
                })?;
                let payload: Value = serde_json::from_slice(&payload_bytes).map_err(|e| {
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: format!("invalid JWT payload JSON: {e}"),
                    }
                })?;

                if operation == "verify" {
                    if secret.is_empty() {
                        return Err(EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: "JWT verify requires a non-empty secret".into(),
                        });
                    }
                    let token_alg = header
                        .get("alg")
                        .and_then(Value::as_str)
                        .unwrap_or(&default_alg)
                        .to_ascii_uppercase();
                    if params.get("algorithm").and_then(Value::as_str).is_some()
                        && token_alg != default_alg
                    {
                        return Err(EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: format!(
                                "JWT algorithm mismatch: expected '{default_alg}', got '{token_alg}'"
                            ),
                        });
                    }
                    let signing_input = format!("{h_b64}.{p_b64}");
                    let actual_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(s_b64)
                        .map_err(|e| EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: format!("invalid JWT signature base64url: {e}"),
                        })?;
                    let sig_ok = verify_jwt_hmac(
                        &token_alg,
                        secret.as_bytes(),
                        signing_input.as_bytes(),
                        &actual_sig,
                    )?;
                    if !sig_ok {
                        return Err(EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: "invalid JWT signature".into(),
                        });
                    }

                    // Check `exp` and `nbf` unless ignoreExpiration is true
                    let ignore_exp = params
                        .get("options")
                        .and_then(|o| o.get("ignoreExpiration"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if !ignore_exp {
                        let now_ts = ctx.current_time().timestamp();
                        if let Some(exp) = payload.get("exp").and_then(Value::as_i64) {
                            if now_ts >= exp {
                                return Err(EngineError::NodeExecutionFailed {
                                    node: node.name.clone(),
                                    message: "JWT token has expired".into(),
                                });
                            }
                        }
                        if let Some(nbf) = payload.get("nbf").and_then(Value::as_i64) {
                            if now_ts < nbf {
                                return Err(EngineError::NodeExecutionFailed {
                                    node: node.name.clone(),
                                    message: "JWT token is not yet valid (nbf)".into(),
                                });
                            }
                        }
                    }
                }

                let mut res = Map::new();
                if operation == "verify" {
                    res.insert("valid".to_string(), Value::Bool(true));
                }
                res.insert("header".to_string(), header);
                res.insert("payload".to_string(), payload);
                out.push(Value::Object(res));
            }
            other => {
                return Err(EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("unsupported JWT operation '{other}'"),
                });
            }
        }
    }

    Ok(NodeExecOutcome::single(out))
}
