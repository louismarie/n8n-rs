use crate::error::EngineError;
use crate::expr::{
    evaluate_value, get_dot_path, number_to_value, value_to_string, ExprContext, ExprRuntimeMeta,
};
use crate::nodes::NodeExecOutcome;
use crate::nodes_pass3::{parse_postgres_url, PostgresConnectionConfig};
use crate::storage::CredentialRecord;
use crate::workflow::WorkflowNode;
use base64::Engine as _;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use postgres::types::{ToSql, Type};
use postgres::{GenericClient, NoTls, Row};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Redacts credentials (passwords) from PostgreSQL connection strings and error messages.
pub fn redact_postgres_url(input: &str) -> String {
    let mut out = input.to_string();
    for scheme in ["postgres://", "postgresql://"] {
        let mut search_from = 0usize;
        while let Some(rel_idx) = out.get(search_from..).and_then(|s| s.find(scheme)) {
            let start = search_from + rel_idx + scheme.len();
            let rest = out.get(start..).unwrap_or("");
            let end_rel = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ','))
                .unwrap_or(rest.len());
            let uri_body = rest.get(..end_rel).unwrap_or("");
            if let Some(at_pos) = uri_body.rfind('@') {
                let userinfo = uri_body.get(..at_pos).unwrap_or("");
                if let Some(colon_pos) = userinfo.find(':') {
                    let pw_start = start + colon_pos + 1;
                    let pw_end = start + at_pos;
                    if pw_start <= pw_end {
                        out.replace_range(pw_start..pw_end, "[REDACTED]");
                        search_from = pw_start + "[REDACTED]".len();
                        continue;
                    }
                }
            }
            search_from = start + end_rel;
        }
    }
    out
}

/// Scrubs any explicit password strings from a PostgreSQL error message.
pub(crate) fn sanitize_pg_error(raw: &str, secret_password: Option<&str>) -> String {
    let mut cleaned = redact_postgres_url(raw);
    if let Some(pw) = secret_password {
        if !pw.is_empty() && cleaned.contains(pw) {
            cleaned = cleaned.replace(pw, "[REDACTED]");
        }
    }
    cleaned
}

/// Rewrites `:name` named parameters into PostgreSQL `$1, $2, ...` positional placeholders
/// while skipping single-quoted literals, double-quoted identifiers, and `::type` casts.
pub fn rewrite_named_params_to_pg(
    sql: &str,
    named: &BTreeMap<String, Value>,
) -> Result<(String, Vec<Value>), EngineError> {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut values: Vec<Value> = Vec::new();
    let mut assigned_idx: BTreeMap<String, usize> = BTreeMap::new();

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
            b':' => {
                // Skip PostgreSQL `::type` casts
                if bytes.get(i + 1) == Some(&b':') {
                    out.push_str("::");
                    i += 2;
                    continue;
                }
                if bytes
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
                {
                    let start = i + 1;
                    let mut end = start;
                    while bytes
                        .get(end)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
                    {
                        end += 1;
                    }
                    let key = sql.get(start..end).unwrap_or("").to_string();
                    let lookup_val = named
                        .get(&key)
                        .or_else(|| named.get(&format!(":{key}")))
                        .cloned()
                        .ok_or_else(|| {
                            EngineError::InvalidWorkflow(format!(
                                "missing named SQL parameter ':{key}'"
                            ))
                        })?;
                    let pg_idx = if let Some(&existing) = assigned_idx.get(&key) {
                        existing
                    } else {
                        values.push(lookup_val);
                        let idx = values.len();
                        assigned_idx.insert(key, idx);
                        idx
                    };
                    out.push_str(&format!("${pg_idx}"));
                    i = end;
                    continue;
                }
                out.push(':');
                i += 1;
            }
            _ => {
                if let Some(ch) = sql.get(i..).and_then(|s| s.chars().next()) {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
        }
    }

    Ok((out, values))
}

fn validate_pg_ident(name: &str, node_name: &str) -> Result<String, EngineError> {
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

pub(crate) fn wants_returning(params: &Value) -> bool {
    if params.get("returning").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if params
        .get("returning")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    if params
        .get("options")
        .and_then(|o| o.get("returning"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return true;
    }
    if params
        .get("returnFields")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    false
}

pub(crate) fn wants_transaction(params: &Value) -> bool {
    if params.get("useTransaction").and_then(Value::as_bool) == Some(true)
        || params.get("inTransaction").and_then(Value::as_bool) == Some(true)
        || params.get("transaction").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    if let Some(opts) = params.get("options") {
        if opts.get("useTransaction").and_then(Value::as_bool) == Some(true)
            || opts.get("inTransaction").and_then(Value::as_bool) == Some(true)
        {
            return true;
        }
        if opts.get("queryBatching").and_then(Value::as_str) == Some("transaction") {
            return true;
        }
    }
    false
}

/// Resolves PostgreSQL connection config from node parameters or attached credentials.
pub fn resolve_postgres_config(
    node: &WorkflowNode,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Result<Option<PostgresConnectionConfig>, EngineError> {
    let params = &node.parameters;

    if let Some(conn_str) = params.get("connectionString").and_then(Value::as_str) {
        if !conn_str.trim().is_empty() {
            return Ok(Some(parse_postgres_url(conn_str)?));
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
                if let Some(cs) = cred.data.get("connectionString").and_then(Value::as_str) {
                    if !cs.trim().is_empty() {
                        return Ok(Some(parse_postgres_url(cs)?));
                    }
                }
                if let Some(host) = cred.data.get("host").and_then(Value::as_str) {
                    if !host.trim().is_empty() {
                        let port = cred
                            .data
                            .get("port")
                            .and_then(Value::as_u64)
                            .map(|p| p as u16)
                            .unwrap_or(5432);
                        let database = cred
                            .data
                            .get("database")
                            .and_then(Value::as_str)
                            .unwrap_or("postgres")
                            .to_string();
                        let user = cred
                            .data
                            .get("user")
                            .or_else(|| cred.data.get("username"))
                            .and_then(Value::as_str)
                            .map(String::from);
                        let password = cred
                            .data
                            .get("password")
                            .and_then(Value::as_str)
                            .map(String::from);
                        return Ok(Some(PostgresConnectionConfig {
                            host: host.to_string(),
                            port,
                            user,
                            password,
                            database,
                            params: BTreeMap::new(),
                        }));
                    }
                }
            }
        }
    }

    Ok(None)
}

/// Converts a JSON value to a boxed `ToSql + Sync` matching the prepared statement's Postgres type.
fn json_to_pg_param(val: &Value, expected_ty: Option<&Type>) -> Box<dyn ToSql + Sync> {
    let ty = expected_ty.cloned().unwrap_or(Type::TEXT);

    if val.is_null() {
        return match ty {
            Type::BOOL => Box::new(Option::<bool>::None),
            Type::INT2 => Box::new(Option::<i16>::None),
            Type::INT4 => Box::new(Option::<i32>::None),
            Type::INT8 => Box::new(Option::<i64>::None),
            Type::FLOAT4 => Box::new(Option::<f32>::None),
            Type::FLOAT8 => Box::new(Option::<f64>::None),
            Type::JSON | Type::JSONB => Box::new(Option::<Value>::None),
            Type::BYTEA => Box::new(Option::<Vec<u8>>::None),
            _ => Box::new(Option::<String>::None),
        };
    }

    match ty {
        Type::BOOL => {
            let b = match val {
                Value::Bool(b) => *b,
                Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
                Value::String(s) => matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "true" | "t" | "1" | "yes"
                ),
                _ => false,
            };
            Box::new(b)
        }
        Type::INT2 => {
            let i = json_as_i64(val) as i16;
            Box::new(i)
        }
        Type::INT4 => {
            let i = json_as_i64(val) as i32;
            Box::new(i)
        }
        Type::INT8 => {
            let i = json_as_i64(val);
            Box::new(i)
        }
        Type::FLOAT4 => {
            let f = json_as_f64(val) as f32;
            Box::new(f)
        }
        Type::FLOAT8 => {
            let f = json_as_f64(val);
            Box::new(f)
        }
        Type::JSON | Type::JSONB => Box::new(val.clone()),
        Type::BYTEA => {
            let bytes = match val {
                Value::String(s) => base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .unwrap_or_else(|_| s.as_bytes().to_vec()),
                other => other.to_string().into_bytes(),
            };
            Box::new(bytes)
        }
        _ => {
            let s = match val {
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            Box::new(s)
        }
    }
}

fn json_as_i64(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Value::Bool(b) => i64::from(*b),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .or_else(|_| s.trim().parse::<f64>().map(|f| f as i64))
            .unwrap_or(0),
        _ => 0,
    }
}

fn json_as_f64(v: &Value) -> f64 {
    match v {
        Value::Number(n) => n.as_f64().unwrap_or(0.0),
        Value::Bool(b) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Value::String(s) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn pg_row_to_json(row: &Row) -> Value {
    let mut obj = Map::new();
    for (idx, col) in row.columns().iter().enumerate() {
        let name = col.name().to_string();
        let val = match *col.type_() {
            Type::BOOL => row
                .try_get::<_, Option<bool>>(idx)
                .ok()
                .flatten()
                .map(Value::Bool)
                .unwrap_or(Value::Null),
            Type::INT2 => row
                .try_get::<_, Option<i16>>(idx)
                .ok()
                .flatten()
                .map(Value::from)
                .unwrap_or(Value::Null),
            Type::INT4 => row
                .try_get::<_, Option<i32>>(idx)
                .ok()
                .flatten()
                .map(Value::from)
                .unwrap_or(Value::Null),
            Type::INT8 => row
                .try_get::<_, Option<i64>>(idx)
                .ok()
                .flatten()
                .map(Value::from)
                .unwrap_or(Value::Null),
            Type::FLOAT4 => row
                .try_get::<_, Option<f32>>(idx)
                .ok()
                .flatten()
                .map(|f| number_to_value(f64::from(f)))
                .unwrap_or(Value::Null),
            Type::FLOAT8 => row
                .try_get::<_, Option<f64>>(idx)
                .ok()
                .flatten()
                .map(number_to_value)
                .unwrap_or(Value::Null),
            Type::JSON | Type::JSONB => row
                .try_get::<_, Option<Value>>(idx)
                .ok()
                .flatten()
                .unwrap_or(Value::Null),
            Type::BYTEA => row
                .try_get::<_, Option<Vec<u8>>>(idx)
                .ok()
                .flatten()
                .map(|b| Value::String(base64::engine::general_purpose::STANDARD.encode(b)))
                .unwrap_or(Value::Null),
            Type::TIMESTAMPTZ => row
                .try_get::<_, Option<DateTime<Utc>>>(idx)
                .ok()
                .flatten()
                .map(|dt| Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
                .unwrap_or(Value::Null),
            Type::TIMESTAMP => row
                .try_get::<_, Option<NaiveDateTime>>(idx)
                .ok()
                .flatten()
                .map(|dt| Value::String(dt.format("%Y-%m-%dT%H:%M:%S%.3f").to_string()))
                .unwrap_or(Value::Null),
            Type::DATE => row
                .try_get::<_, Option<NaiveDate>>(idx)
                .ok()
                .flatten()
                .map(|d| Value::String(d.format("%Y-%m-%d").to_string()))
                .unwrap_or(Value::Null),
            _ => row
                .try_get::<_, Option<String>>(idx)
                .ok()
                .flatten()
                .map(Value::String)
                .unwrap_or(Value::Null),
        };
        obj.insert(name, val);
    }
    Value::Object(obj)
}

enum PgBindings {
    Positional(Vec<Value>),
    Named(BTreeMap<String, Value>),
}

fn resolve_pg_bindings(params: &Value, ctx: &ExprContext<'_>) -> Result<PgBindings, EngineError> {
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
        return Ok(PgBindings::Positional(Vec::new()));
    };

    let evaluated = evaluate_value(spec, ctx)?;
    match evaluated {
        Value::Null => Ok(PgBindings::Positional(Vec::new())),
        Value::Array(arr) => Ok(PgBindings::Positional(arr)),
        Value::Object(map) => {
            let mut named = BTreeMap::new();
            for (k, v) in map {
                named.insert(k, v);
            }
            Ok(PgBindings::Named(named))
        }
        Value::String(s) => {
            if s.trim().is_empty() {
                return Ok(PgBindings::Positional(Vec::new()));
            }
            let vals: Vec<Value> = s
                .split(',')
                .map(|part| Value::String(part.trim().to_string()))
                .collect();
            Ok(PgBindings::Positional(vals))
        }
        other => Ok(PgBindings::Positional(vec![other])),
    }
}

fn execute_pg_statement<C: GenericClient>(
    client: &mut C,
    sql: &str,
    bindings: &PgBindings,
    node_name: &str,
    secret_pw: Option<&str>,
) -> Result<Vec<Value>, EngineError> {
    let (final_sql, bound_values) = match bindings {
        PgBindings::Positional(vals) => (sql.to_string(), vals.clone()),
        PgBindings::Named(named) => rewrite_named_params_to_pg(sql, named)?,
    };

    let stmt = client.prepare(&final_sql).map_err(|e| {
        let msg = sanitize_pg_error(&format!("PostgreSQL prepare failed: {e}"), secret_pw);
        EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: msg,
        }
    })?;

    let param_types = stmt.params();
    let boxed_params: Vec<Box<dyn ToSql + Sync>> = bound_values
        .iter()
        .enumerate()
        .map(|(i, val)| json_to_pg_param(val, param_types.get(i)))
        .collect();
    let param_refs: Vec<&(dyn ToSql + Sync)> = boxed_params.iter().map(|b| b.as_ref()).collect();

    if !stmt.columns().is_empty() {
        let rows = client.query(&stmt, &param_refs).map_err(|e| {
            let msg = sanitize_pg_error(&format!("PostgreSQL query failed: {e}"), secret_pw);
            EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: msg,
            }
        })?;
        Ok(rows.iter().map(pg_row_to_json).collect())
    } else {
        let affected = client.execute(&stmt, &param_refs).map_err(|e| {
            let msg = sanitize_pg_error(&format!("PostgreSQL execute failed: {e}"), secret_pw);
            EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: msg,
            }
        })?;
        let mut res_obj = Map::new();
        res_obj.insert("rowCount".to_string(), Value::from(affected));
        Ok(vec![Value::Object(res_obj)])
    }
}

#[allow(clippy::too_many_arguments)]
fn run_pg_operations<C: GenericClient>(
    client: &mut C,
    node: &WorkflowNode,
    run_items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    operation: &str,
    secret_pw: Option<&str>,
) -> Result<Vec<Value>, EngineError> {
    let params = &node.parameters;
    let returning = wants_returning(params);
    let execute_once = params
        .get("options")
        .and_then(|o| o.get("executeOnce"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let iter_count = if execute_once { 1 } else { run_items.len() };
    let mut all_rows: Vec<Value> = Vec::new();

    for idx in 0..iter_count {
        let item = run_items.get(idx).unwrap_or(&Value::Null);
        let ctx = ExprContext::new(item, run_items, idx, node_outputs, meta);

        match operation {
            "executeQuery" => {
                let raw_query = params.get("query").unwrap_or(&Value::Null);
                let sql_str = value_to_string(&evaluate_value(raw_query, &ctx)?);
                if sql_str.trim().is_empty() {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: "PostgreSQL query parameter is empty".into(),
                    });
                }
                let bindings = resolve_pg_bindings(params, &ctx)?;
                let rows =
                    execute_pg_statement(client, &sql_str, &bindings, &node.name, secret_pw)?;
                all_rows.extend(rows);
            }
            "insert" | "upsert" => {
                let table_raw = params
                    .get("table")
                    .and_then(|t| t.get("value").or(Some(t)))
                    .unwrap_or(&Value::Null);
                let table_name = value_to_string(&evaluate_value(table_raw, &ctx)?);
                let safe_table = validate_pg_ident(&table_name, &node.name)?;

                let mut cols: Vec<(String, Value)> = Vec::new();
                if let Some(col_map) = params
                    .get("columns")
                    .and_then(|c| c.get("value"))
                    .and_then(Value::as_object)
                {
                    for (k, v) in col_map {
                        let ev = evaluate_value(v, &ctx)?;
                        cols.push((k.clone(), ev));
                    }
                } else if let Some(col_list) = params.get("columns").and_then(Value::as_str) {
                    for k in col_list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let v = get_dot_path(item, k).cloned().unwrap_or(Value::Null);
                        cols.push((k.to_string(), v));
                    }
                } else if let Some(obj) = item.as_object() {
                    for (k, v) in obj {
                        cols.push((k.clone(), v.clone()));
                    }
                }

                if cols.is_empty() {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: "PostgreSQL insert/upsert requires at least one column".into(),
                    });
                }

                let mut col_idents = Vec::with_capacity(cols.len());
                let mut placeholders = Vec::with_capacity(cols.len());
                let mut values = Vec::with_capacity(cols.len());
                for (i, (cname, cval)) in cols.iter().enumerate() {
                    col_idents.push(validate_pg_ident(cname, &node.name)?);
                    placeholders.push(format!("${}", i + 1));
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
                        .or_else(|| params.get("columns").and_then(|c| c.get("matchingColumns")))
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
                        conflict_idents.push(validate_pg_ident(cc, &node.name)?);
                    }
                    let conflict_set: BTreeSet<&str> =
                        conflict_cols.iter().map(String::as_str).collect();
                    let updates: Vec<String> = cols
                        .iter()
                        .filter(|(c, _)| !conflict_set.contains(c.as_str()))
                        .map(|(c, _)| {
                            let safe = validate_pg_ident(c, &node.name)?;
                            Ok(format!("{safe} = EXCLUDED.{safe}"))
                        })
                        .collect::<Result<Vec<_>, EngineError>>()?;
                    if !updates.is_empty() {
                        sql.push_str(&format!(
                            " ON CONFLICT ({}) DO UPDATE SET {}",
                            conflict_idents.join(", "),
                            updates.join(", ")
                        ));
                    } else {
                        sql.push_str(&format!(
                            " ON CONFLICT ({}) DO NOTHING",
                            conflict_idents.join(", ")
                        ));
                    }
                }

                if returning {
                    sql.push_str(" RETURNING *");
                }

                let rows = execute_pg_statement(
                    client,
                    &sql,
                    &PgBindings::Positional(values),
                    &node.name,
                    secret_pw,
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
                let safe_table = validate_pg_ident(&table_name, &node.name)?;
                let match_col = params
                    .get("matchingColumn")
                    .or_else(|| params.get("updateKey"))
                    .and_then(Value::as_str)
                    .unwrap_or("id");
                let safe_match = validate_pg_ident(match_col, &node.name)?;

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
                        let safe_c = validate_pg_ident(k, &node.name)?;
                        let ev = evaluate_value(v, &ctx)?;
                        values.push(ev);
                        set_clauses.push(format!("{safe_c} = ${}", values.len()));
                    }
                }
                if set_clauses.is_empty() {
                    return Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: "PostgreSQL update requires at least one column to update".into(),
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
                values.push(key_val);
                let mut sql = format!(
                    "UPDATE {safe_table} SET {} WHERE {safe_match} = ${}",
                    set_clauses.join(", "),
                    values.len()
                );
                if returning {
                    sql.push_str(" RETURNING *");
                }
                let rows = execute_pg_statement(
                    client,
                    &sql,
                    &PgBindings::Positional(values),
                    &node.name,
                    secret_pw,
                )?;
                all_rows.extend(rows);
            }
            "delete" => {
                let table_raw = params
                    .get("table")
                    .and_then(|t| t.get("value").or(Some(t)))
                    .unwrap_or(&Value::Null);
                let table_name = value_to_string(&evaluate_value(table_raw, &ctx)?);
                let safe_table = validate_pg_ident(&table_name, &node.name)?;
                let match_col = params
                    .get("matchingColumn")
                    .or_else(|| params.get("deleteKey"))
                    .and_then(Value::as_str)
                    .unwrap_or("id");
                let safe_match = validate_pg_ident(match_col, &node.name)?;
                let key_val = params
                    .get("value")
                    .map(|v| evaluate_value(v, &ctx))
                    .transpose()?
                    .or_else(|| get_dot_path(item, match_col).cloned())
                    .unwrap_or(Value::Null);
                let mut sql = format!("DELETE FROM {safe_table} WHERE {safe_match} = $1");
                if returning {
                    sql.push_str(" RETURNING *");
                }
                let rows = execute_pg_statement(
                    client,
                    &sql,
                    &PgBindings::Positional(vec![key_val]),
                    &node.name,
                    secret_pw,
                )?;
                all_rows.extend(rows);
            }
            "select" => {
                let table_raw = params
                    .get("table")
                    .and_then(|t| t.get("value").or(Some(t)))
                    .unwrap_or(&Value::Null);
                let table_name = value_to_string(&evaluate_value(table_raw, &ctx)?);
                let safe_table = validate_pg_ident(&table_name, &node.name)?;
                let mut where_parts = Vec::new();
                let mut values = Vec::new();
                if let Some(conds) = params
                    .get("where")
                    .and_then(|w| w.get("values"))
                    .and_then(Value::as_array)
                {
                    for cond in conds {
                        let col = cond.get("column").and_then(Value::as_str).unwrap_or("");
                        let safe_c = validate_pg_ident(col, &node.name)?;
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
                        let val = evaluate_value(cond.get("value").unwrap_or(&Value::Null), &ctx)?;
                        values.push(val);
                        where_parts.push(format!("{safe_c} {op} ${}", values.len()));
                    }
                }
                let mut sql = format!("SELECT * FROM {safe_table}");
                if !where_parts.is_empty() {
                    sql.push_str(" WHERE ");
                    sql.push_str(&where_parts.join(" AND "));
                }
                if let Some(order_col) = params.get("orderBy").and_then(Value::as_str) {
                    let safe_o = validate_pg_ident(order_col, &node.name)?;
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
                let rows = execute_pg_statement(
                    client,
                    &sql,
                    &PgBindings::Positional(values),
                    &node.name,
                    secret_pw,
                )?;
                all_rows.extend(rows);
            }
            other => {
                return Err(EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("unsupported PostgreSQL operation '{other}'"),
                });
            }
        }
    }

    Ok(all_rows)
}

/// Executes an `n8n-nodes-base.postgres` node directly over the PostgreSQL wire protocol.
pub fn exec_live_postgres(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Result<NodeExecOutcome, EngineError> {
    let pg_cfg = resolve_postgres_config(node, credentials)?.ok_or_else(|| {
        EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: "live PostgreSQL execution requires connectionString or postgres credential"
                .into(),
        }
    })?;

    let secret_pw = pg_cfg.password.as_deref();
    let mut cfg = postgres::Config::new();
    cfg.host(&pg_cfg.host);
    cfg.port(pg_cfg.port);
    cfg.dbname(&pg_cfg.database);
    if let Some(ref user) = pg_cfg.user {
        cfg.user(user);
    }
    if let Some(ref pw) = pg_cfg.password {
        cfg.password(pw);
    }
    let timeout_secs = pg_cfg
        .params
        .get("connect_timeout")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(10)
        .clamp(1, 60);
    cfg.connect_timeout(Duration::from_secs(timeout_secs));

    let mut client = match cfg.connect(NoTls) {
        Ok(c) => c,
        Err(e) => {
            let safe_msg = sanitize_pg_error(
                &format!(
                    "failed connecting to PostgreSQL {}:{}/{}: {e}",
                    pg_cfg.host, pg_cfg.port, pg_cfg.database
                ),
                secret_pw,
            );
            return Err(EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: safe_msg,
            });
        }
    };

    let params = &node.parameters;
    if let Some(setup_arr) = params.get("setupQueries").and_then(Value::as_array) {
        for ddl_val in setup_arr {
            if let Some(ddl) = ddl_val.as_str() {
                client.batch_execute(ddl).map_err(|e| {
                    let safe_msg = sanitize_pg_error(
                        &format!("PostgreSQL setup query failed: {e}"),
                        secret_pw,
                    );
                    EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: safe_msg,
                    }
                })?;
            }
        }
    }

    let operation = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("executeQuery");
    let run_items: Vec<Value> = if items.is_empty() {
        vec![Value::Object(Map::new())]
    } else {
        items.to_vec()
    };

    let use_tx = wants_transaction(params);
    let rows = if use_tx {
        let mut tx = client.transaction().map_err(|e| {
            let safe_msg = sanitize_pg_error(&format!("PostgreSQL BEGIN failed: {e}"), secret_pw);
            EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: safe_msg,
            }
        })?;
        let res = run_pg_operations(
            &mut tx,
            node,
            &run_items,
            node_outputs,
            meta,
            operation,
            secret_pw,
        )?;
        tx.commit().map_err(|e| {
            let safe_msg = sanitize_pg_error(&format!("PostgreSQL COMMIT failed: {e}"), secret_pw);
            EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: safe_msg,
            }
        })?;
        res
    } else {
        run_pg_operations(
            &mut client,
            node,
            &run_items,
            node_outputs,
            meta,
            operation,
            secret_pw,
        )?
    };

    Ok(NodeExecOutcome::single(rows))
}
