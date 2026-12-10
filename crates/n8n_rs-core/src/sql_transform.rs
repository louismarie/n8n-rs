use crate::error::EngineError;
use crate::expr::{
    evaluate_string, evaluate_value, number_to_value, value_to_string, ExprContext, ExprRuntimeMeta,
};
use crate::nodes::NodeExecOutcome;
use crate::workflow::WorkflowNode;
use base64::Engine as _;
use rusqlite::config::DbConfig;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::Connection;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Default table name for incoming primary workflow items in `SqlTransform`.
pub const DEFAULT_SQL_TRANSFORM_TABLE: &str = "items";
/// Maximum allowed SQL query text size (64 KiB).
pub const MAX_SQL_TRANSFORM_QUERY_BYTES: usize = 64 * 1024;
/// Maximum allowed single SQL cell size (8 MiB).
pub const MAX_SQL_TRANSFORM_CELL_BYTES: usize = 8 * 1024 * 1024;

/// Strictly forbidden SQL keywords/identifiers (outside quoted string literals).
/// Blocks file/DB escape (`ATTACH`/`DETACH`), engine reconfiguration (`PRAGMA`),
/// native code loading (`LOAD_EXTENSION`), and all DDL/DML/transaction mutations.
const FORBIDDEN_SQL_KEYWORDS: &[&str] = &[
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "LOAD_EXTENSION",
    "VACUUM",
    "REINDEX",
    "INSERT",
    "UPDATE",
    "DELETE",
    "CREATE",
    "DROP",
    "ALTER",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "ANALYZE",
    "EXPLAIN",
    "FTS3_TOKENIZER",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    QuotedIdent(String),
    StringLit,
    Semicolon,
    Symbol(char),
}

/// Tokenizes a SQL string while cleanly skipping `--` line comments, `/* ... */` block comments,
/// single-quoted string literals, and quoted identifiers.
fn tokenize_sql(sql: &str) -> Result<Vec<SqlToken>, EngineError> {
    if sql.as_bytes().contains(&0) {
        return Err(EngineError::InvalidInput(
            "SQL query must not contain NUL bytes".into(),
        ));
    }
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = match bytes.get(i).copied() {
            Some(c) => c,
            None => break,
        };

        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comment `-- ...`
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < len {
                if bytes.get(i) == Some(&b'\n') {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Block comment `/* ... */`
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(EngineError::InvalidInput(
                    "unterminated SQL block comment".into(),
                ));
            }
            continue;
        }

        // Single-quoted string literal `'...'` (with `''` escapes)
        if b == b'\'' {
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes.get(i) == Some(&b'\'') {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(EngineError::InvalidInput(
                    "unterminated SQL string literal".into(),
                ));
            }
            tokens.push(SqlToken::StringLit);
            continue;
        }

        // Double-quoted or backtick identifier `"..."` / `` `...` ``
        if b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut ident = String::new();
            let mut closed = false;
            while i < len {
                let ch = bytes.get(i).copied().unwrap_or(0);
                if ch == quote {
                    if bytes.get(i + 1) == Some(&quote) {
                        ident.push(quote as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                ident.push(ch as char);
                i += 1;
            }
            if !closed {
                return Err(EngineError::InvalidInput(
                    "unterminated quoted SQL identifier".into(),
                ));
            }
            tokens.push(SqlToken::QuotedIdent(ident));
            continue;
        }

        // Bracket-quoted identifier `[...]`
        if b == b'[' {
            i += 1;
            let mut ident = String::new();
            let mut closed = false;
            while i < len {
                let ch = bytes.get(i).copied().unwrap_or(0);
                if ch == b']' {
                    i += 1;
                    closed = true;
                    break;
                }
                ident.push(ch as char);
                i += 1;
            }
            if !closed {
                return Err(EngineError::InvalidInput(
                    "unterminated bracket SQL identifier".into(),
                ));
            }
            tokens.push(SqlToken::QuotedIdent(ident));
            continue;
        }

        // Semicolon
        if b == b';' {
            tokens.push(SqlToken::Semicolon);
            i += 1;
            continue;
        }

        // Unquoted identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len {
                let c = bytes.get(i).copied().unwrap_or(0);
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' {
                    i += 1;
                } else {
                    break;
                }
            }
            let word = sql.get(start..i).unwrap_or("").to_ascii_uppercase();
            tokens.push(SqlToken::Word(word));
            continue;
        }

        // Other punctuation / digits
        tokens.push(SqlToken::Symbol(b as char));
        i += 1;
    }

    Ok(tokens)
}

/// Validates that a `SqlTransform` query is a single strictly read-only `SELECT`/`WITH`/`VALUES`
/// statement with ZERO forbidden statements/functions (`ATTACH`, `DETACH`, `PRAGMA`,
/// `LOAD_EXTENSION`, DDL/DML, or multi-statement smuggling).
pub fn validate_sql_transform_query(sql: &str) -> Result<String, EngineError> {
    if sql.len() > MAX_SQL_TRANSFORM_QUERY_BYTES {
        return Err(EngineError::InvalidInput(format!(
            "SQL query exceeds maximum size ({MAX_SQL_TRANSFORM_QUERY_BYTES} bytes)"
        )));
    }
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(EngineError::InvalidInput(
            "SqlTransform requires a non-empty SQL query".into(),
        ));
    }

    let tokens = tokenize_sql(trimmed)?;
    if tokens.is_empty() {
        return Err(EngineError::InvalidInput(
            "SqlTransform query contains no executable SQL tokens".into(),
        ));
    }

    // Allow at most a single trailing semicolon; reject any mid-query semicolon
    for (idx, tok) in tokens.iter().enumerate() {
        if *tok == SqlToken::Semicolon && idx + 1 < tokens.len() {
            return Err(EngineError::InvalidInput(
                "SqlTransform allows only a single read-only SELECT statement (multi-statement SQL blocked)".into(),
            ));
        }
    }

    // First token must be SELECT, WITH, or VALUES
    match tokens.first() {
        Some(SqlToken::Word(w)) if w == "SELECT" || w == "WITH" || w == "VALUES" => {}
        Some(SqlToken::Word(w)) => {
            return Err(EngineError::InvalidInput(format!(
                "SqlTransform blocks statement starting with '{w}': only read-only SELECT/WITH queries are allowed"
            )));
        }
        _ => {
            return Err(EngineError::InvalidInput(
                "SqlTransform allows only read-only SELECT/WITH queries".into(),
            ));
        }
    }

    // Reject forbidden keywords/functions anywhere in unquoted tokens (and quoted load_extension calls)
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            SqlToken::Word(w) => {
                if FORBIDDEN_SQL_KEYWORDS.contains(&w.as_str()) {
                    return Err(EngineError::InvalidInput(format!(
                        "SqlTransform sandbox blocked forbidden SQL keyword '{w}'"
                    )));
                }
                if w == "REPLACE" {
                    if let Some(SqlToken::Word(next)) = tokens.get(idx + 1) {
                        if next == "INTO" {
                            return Err(EngineError::InvalidInput(
                                "SqlTransform sandbox blocked forbidden SQL statement 'REPLACE INTO'".into(),
                            ));
                        }
                    }
                }
            }
            SqlToken::QuotedIdent(ident) => {
                let upper = ident.to_ascii_uppercase();
                if upper == "LOAD_EXTENSION" || upper == "FTS3_TOKENIZER" {
                    return Err(EngineError::InvalidInput(format!(
                        "SqlTransform sandbox blocked forbidden SQL function '{upper}'"
                    )));
                }
            }
            _ => {}
        }
    }

    let clean = trimmed.trim_end_matches(';').trim().to_string();
    Ok(clean)
}

/// Validates a safe ephemeral SQLite table identifier (`[A-Za-z_][A-Za-z0-9_]*`, max 64 chars).
pub fn validate_sql_table_name(name: &str) -> Result<String, EngineError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(EngineError::InvalidInput(format!(
            "invalid SQL table name '{trimmed}': must be 1..=64 ASCII identifier characters"
        )));
    }
    let bytes = trimmed.as_bytes();
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(EngineError::InvalidInput(format!(
            "invalid SQL table name '{trimmed}': only [A-Za-z_][A-Za-z0-9_]* allowed"
        )));
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("SQLITE_") {
        return Err(EngineError::InvalidInput(format!(
            "reserved SQLite table name '{trimmed}' is not allowed"
        )));
    }
    Ok(trimmed.to_string())
}

/// Options controlling `run_sql_transform`.
#[derive(Debug, Clone)]
pub struct SqlTransformOptions {
    pub table_name: String,
    pub max_rows: usize,
    pub preserve_booleans: bool,
    pub parse_json_columns: bool,
    pub extra_tables: BTreeMap<String, Vec<Value>>,
    pub positional_params: Vec<Value>,
    pub named_params: BTreeMap<String, Value>,
    pub explicit_columns: Vec<String>,
}

impl Default for SqlTransformOptions {
    fn default() -> Self {
        Self {
            table_name: DEFAULT_SQL_TRANSFORM_TABLE.to_string(),
            max_rows: 100_000,
            preserve_booleans: true,
            parse_json_columns: true,
            extra_tables: BTreeMap::new(),
            positional_params: Vec::new(),
            named_params: BTreeMap::new(),
            explicit_columns: Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
struct ColumnTypeHints {
    bool_cols: BTreeSet<String>,
    json_cols: BTreeSet<String>,
}

/// Runs a strictly sandboxed, read-only analytical SQL query over ephemeral `:memory:` SQLite
/// table `items` (and any `extra_tables`) populated from workflow JSON items, emitting typed JSON rows.
pub fn run_sql_transform(
    items: &[Value],
    query: &str,
    options: &SqlTransformOptions,
) -> Result<Vec<Value>, EngineError> {
    let clean_sql = validate_sql_transform_query(query)?;
    let primary_table = validate_sql_table_name(&options.table_name)?;

    let conn = Connection::open_in_memory().map_err(|e| {
        EngineError::Storage(format!("failed opening ephemeral SQLite database: {e}"))
    })?;

    // Hardened SQLite sandbox configuration (all safe rusqlite APIs, zero unsafe)
    let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false);
    let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
    let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false);
    let _ = conn.execute_batch("PRAGMA max_page_count = 8192;");

    let mut hints = ColumnTypeHints::default();
    materialize_typed_table(
        &conn,
        &primary_table,
        items,
        &options.explicit_columns,
        &mut hints,
    )?;

    for (extra_name, extra_rows) in &options.extra_tables {
        let valid_name = validate_sql_table_name(extra_name)?;
        if valid_name == primary_table {
            continue;
        }
        materialize_typed_table(&conn, &valid_name, extra_rows, &[], &mut hints)?;
    }

    // Lock connection into read-only mode at the SQLite engine level BEFORE preparing user SQL!
    conn.execute_batch("PRAGMA query_only = ON;").map_err(|e| {
        EngineError::Storage(format!("failed enabling SQLite query_only mode: {e}"))
    })?;

    let mut stmt = conn
        .prepare(&clean_sql)
        .map_err(|e| EngineError::InvalidInput(format!("SQL prepare error: {e}")))?;
    if !stmt.readonly() {
        return Err(EngineError::InvalidInput(
            "SqlTransform sandbox rejected non-readonly SQL statement".into(),
        ));
    }

    let col_names: Vec<String> = stmt.column_names().into_iter().map(String::from).collect();
    let include_row_idx = clean_sql.contains("__row_idx");
    let include_raw_json = clean_sql.contains("_raw_json");
    let max_rows = options.max_rows;

    let mut out = Vec::new();
    if !options.named_params.is_empty() {
        let mut owned_keys: Vec<String> = Vec::with_capacity(options.named_params.len());
        let mut owned_vals: Vec<SqlValue> = Vec::with_capacity(options.named_params.len());
        for (k, v) in &options.named_params {
            let key_with_prefix = if k.starts_with(':') || k.starts_with('@') || k.starts_with('$')
            {
                k.clone()
            } else {
                format!(":{k}")
            };
            owned_keys.push(key_with_prefix);
            owned_vals.push(json_to_sql_value(v));
        }
        let param_refs: Vec<(&str, &dyn rusqlite::ToSql)> = owned_keys
            .iter()
            .zip(owned_vals.iter())
            .map(|(k, v)| (k.as_str(), v as &dyn rusqlite::ToSql))
            .collect();
        let mut rows = stmt
            .query(param_refs.as_slice())
            .map_err(|e| EngineError::InvalidInput(format!("SQL query execution error: {e}")))?;
        collect_typed_rows(
            &mut rows,
            &col_names,
            include_row_idx,
            include_raw_json,
            &hints,
            options,
            max_rows,
            &mut out,
        )?;
    } else if !options.positional_params.is_empty() {
        let bound: Vec<SqlValue> = options
            .positional_params
            .iter()
            .map(json_to_sql_value)
            .collect();
        let mut rows = stmt
            .query(rusqlite::params_from_iter(bound.iter()))
            .map_err(|e| EngineError::InvalidInput(format!("SQL query execution error: {e}")))?;
        collect_typed_rows(
            &mut rows,
            &col_names,
            include_row_idx,
            include_raw_json,
            &hints,
            options,
            max_rows,
            &mut out,
        )?;
    } else {
        let mut rows = stmt
            .query([])
            .map_err(|e| EngineError::InvalidInput(format!("SQL query execution error: {e}")))?;
        collect_typed_rows(
            &mut rows,
            &col_names,
            include_row_idx,
            include_raw_json,
            &hints,
            options,
            max_rows,
            &mut out,
        )?;
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn collect_typed_rows(
    rows: &mut rusqlite::Rows<'_>,
    col_names: &[String],
    include_row_idx: bool,
    include_raw_json: bool,
    hints: &ColumnTypeHints,
    options: &SqlTransformOptions,
    max_rows: usize,
    out: &mut Vec<Value>,
) -> Result<(), EngineError> {
    while let Some(row) = rows
        .next()
        .map_err(|e| EngineError::InvalidInput(format!("SQL row fetch error: {e}")))?
    {
        if out.len() >= max_rows {
            return Err(EngineError::MaxItemsExceeded {
                max_items: max_rows,
                actual_items: out.len().saturating_add(1),
                node: "SqlTransform".to_string(),
            });
        }
        let mut obj = Map::new();
        for (i, col_name) in col_names.iter().enumerate() {
            if col_name == "__row_idx" && !include_row_idx {
                continue;
            }
            if col_name == "_raw_json" && !include_raw_json {
                continue;
            }
            let val_ref = row.get_ref(i).unwrap_or(ValueRef::Null);
            let typed = sql_ref_to_typed_json(
                val_ref,
                col_name,
                hints,
                options.preserve_booleans,
                options.parse_json_columns,
            );
            obj.insert(col_name.clone(), typed);
        }
        out.push(Value::Object(obj));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct ColProfile {
    has_bool: bool,
    has_int: bool,
    has_real: bool,
    has_text: bool,
    has_json: bool,
}

impl ColProfile {
    fn observe(&mut self, v: &Value) {
        match v {
            Value::Null => {}
            Value::Bool(_) => self.has_bool = true,
            Value::Number(n) => {
                if n.is_i64() {
                    self.has_int = true;
                } else {
                    self.has_real = true;
                }
            }
            Value::String(_) => self.has_text = true,
            Value::Array(_) | Value::Object(_) => self.has_json = true,
        }
    }

    fn sql_affinity(&self) -> &'static str {
        if self.has_text || self.has_json {
            "TEXT"
        } else if self.has_real {
            "REAL"
        } else if self.has_int || self.has_bool {
            "INTEGER"
        } else {
            "TEXT"
        }
    }

    fn is_strictly_bool(&self) -> bool {
        self.has_bool && !self.has_int && !self.has_real && !self.has_text && !self.has_json
    }

    fn is_strictly_json(&self) -> bool {
        self.has_json && !self.has_text && !self.has_int && !self.has_real && !self.has_bool
    }
}

fn materialize_typed_table(
    conn: &Connection,
    table_name: &str,
    items: &[Value],
    explicit_columns: &[String],
    hints: &mut ColumnTypeHints,
) -> Result<(), EngineError> {
    let mut profiles: BTreeMap<String, ColProfile> = BTreeMap::new();
    for col in explicit_columns {
        if is_safe_col_name(col) {
            profiles.entry(col.clone()).or_default();
        }
    }
    let mut has_primitive_item = false;
    for item in items {
        if let Some(obj) = item.as_object() {
            for (k, v) in obj {
                if is_safe_col_name(k) {
                    profiles.entry(k.clone()).or_default().observe(v);
                }
            }
        } else {
            has_primitive_item = true;
            profiles
                .entry("value".to_string())
                .or_default()
                .observe(item);
        }
    }

    let col_list: Vec<String> = profiles.keys().cloned().collect();
    for (col, prof) in &profiles {
        if prof.is_strictly_bool() {
            hints.bool_cols.insert(col.clone());
        } else {
            hints.bool_cols.remove(col);
        }
        if prof.is_strictly_json() {
            hints.json_cols.insert(col.clone());
        } else {
            hints.json_cols.remove(col);
        }
    }

    let mut create_cols = vec![
        "\"__row_idx\" INTEGER NOT NULL".to_string(),
        "\"_raw_json\" TEXT NOT NULL".to_string(),
    ];
    for c in &col_list {
        let aff = profiles
            .get(c)
            .map(ColProfile::sql_affinity)
            .unwrap_or("TEXT");
        create_cols.push(format!("\"{c}\" {aff}"));
    }
    let ddl = format!("CREATE TABLE \"{table_name}\" ({})", create_cols.join(", "));
    conn.execute(&ddl, []).map_err(|e| {
        EngineError::Storage(format!(
            "failed creating ephemeral SQLite table '{table_name}': {e}"
        ))
    })?;

    if items.is_empty() {
        return Ok(());
    }

    let mut insert_cols = vec!["\"__row_idx\"".to_string(), "\"_raw_json\"".to_string()];
    for c in &col_list {
        insert_cols.push(format!("\"{c}\""));
    }
    let placeholders: Vec<String> = (1..=insert_cols.len()).map(|i| format!("?{i}")).collect();
    let insert_sql = format!(
        "INSERT INTO \"{table_name}\" ({}) VALUES ({})",
        insert_cols.join(", "),
        placeholders.join(", ")
    );
    let mut stmt = conn.prepare(&insert_sql).map_err(|e| {
        EngineError::Storage(format!(
            "failed preparing insert into ephemeral table '{table_name}': {e}"
        ))
    })?;

    for (row_idx, item) in items.iter().enumerate() {
        let mut bound: Vec<SqlValue> = Vec::with_capacity(insert_cols.len());
        bound.push(SqlValue::Integer(row_idx as i64));
        bound.push(SqlValue::Text(
            serde_json::to_string(item).unwrap_or_else(|_| "null".to_string()),
        ));
        for c in &col_list {
            let val_opt = if let Some(obj) = item.as_object() {
                obj.get(c)
            } else if has_primitive_item && c == "value" {
                Some(item)
            } else {
                None
            };
            bound.push(match val_opt {
                Some(v) => json_to_sql_value(v),
                None => SqlValue::Null,
            });
        }
        stmt.execute(rusqlite::params_from_iter(bound.iter()))
            .map_err(|e| {
                EngineError::Storage(format!(
                    "failed inserting row {row_idx} into ephemeral table '{table_name}': {e}"
                ))
            })?;
    }
    Ok(())
}

fn is_safe_col_name(k: &str) -> bool {
    !k.is_empty()
        && k != "__row_idx"
        && k != "_raw_json"
        && !k.contains('"')
        && !k.contains('\0')
        && k.len() <= 128
}

fn json_to_sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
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

fn sql_ref_to_typed_json(
    val: ValueRef<'_>,
    col_name: &str,
    hints: &ColumnTypeHints,
    preserve_booleans: bool,
    parse_json_columns: bool,
) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => {
            if preserve_booleans && hints.bool_cols.contains(col_name) && (i == 0 || i == 1) {
                Value::Bool(i != 0)
            } else {
                Value::from(i)
            }
        }
        ValueRef::Real(f) => {
            if f.is_finite() {
                number_to_value(f)
            } else {
                Value::Null
            }
        }
        ValueRef::Text(bytes) => {
            let s = String::from_utf8_lossy(bytes).to_string();
            if parse_json_columns && hints.json_cols.contains(col_name) {
                if let Ok(parsed) = serde_json::from_str::<Value>(&s) {
                    return parsed;
                }
            }
            Value::String(s)
        }
        ValueRef::Blob(bytes) => {
            Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
        }
    }
}

/// Workflow node executor for `n8n-nodes-base.sqlTransform` (`SqlTransform`).
/// Loads incoming JSON item array(s) into ephemeral `:memory:` SQLite table `items`
/// (plus optional multi-input `items2`/`items3` or named `additionalTables`), executes
/// a strictly sandboxed read-only SQL query (`SELECT ... GROUP BY / JOIN / WINDOW / ORDER BY`),
/// and emits typed JSON rows.
pub(crate) fn exec_sql_transform(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let primary_items = inputs.get(&0).cloned().unwrap_or_default();
    let params = &node.parameters;
    let first_item = primary_items
        .first()
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let ctx = ExprContext {
        item: &first_item,
        items: &primary_items,
        item_index: 0,
        node_outputs,
        meta,
    };

    let raw_query = params
        .get("query")
        .or_else(|| params.get("sql"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let query_val =
        evaluate_string(raw_query, &ctx).map_err(|e| EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: format!("failed evaluating SqlTransform query expression: {e}"),
        })?;
    let query = match query_val {
        Value::String(s) => s,
        other => value_to_string(&other),
    };

    let table_name = params
        .get("tableName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SQL_TRANSFORM_TABLE)
        .to_string();

    let max_rows = params
        .get("maxRows")
        .or_else(|| params.get("options").and_then(|o| o.get("maxRows")))
        .and_then(Value::as_u64)
        .map(|n| (n as usize).min(max_items))
        .unwrap_or(max_items);

    let preserve_booleans = params
        .get("preserveBooleans")
        .or_else(|| {
            params
                .get("options")
                .and_then(|o| o.get("preserveBooleans"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let parse_json_columns = params
        .get("parseJsonColumns")
        .or_else(|| {
            params
                .get("options")
                .and_then(|o| o.get("parseJsonColumns"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let explicit_columns: Vec<String> = params
        .get("columns")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let custom_input_names: Vec<String> = params
        .get("inputTableNames")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let mut extra_tables: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (&input_idx, rows) in inputs {
        if input_idx == 0 {
            continue;
        }
        let tbl_name = custom_input_names
            .get(input_idx)
            .cloned()
            .unwrap_or_else(|| format!("items{}", input_idx + 1));
        extra_tables.insert(tbl_name, rows.clone());
    }

    if let Some(add_map) = params
        .get("additionalTables")
        .or_else(|| params.get("tables"))
        .and_then(Value::as_object)
    {
        for (tbl_name, tbl_val) in add_map {
            let eval_val =
                evaluate_value(tbl_val, &ctx).map_err(|e| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("failed evaluating additional table '{tbl_name}': {e}"),
                })?;
            let rows = match eval_val {
                Value::Array(arr) => arr,
                other => vec![other],
            };
            extra_tables.insert(tbl_name.clone(), rows);
        }
    }

    let mut positional_params = Vec::new();
    let mut named_params = BTreeMap::new();
    if let Some(qparams) = params.get("parameters").or_else(|| params.get("params")) {
        let eval_params =
            evaluate_value(qparams, &ctx).map_err(|e| EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("failed evaluating SqlTransform parameters: {e}"),
            })?;
        match eval_params {
            Value::Array(arr) => positional_params = arr,
            Value::Object(map) => {
                for (k, v) in map {
                    named_params.insert(k, v);
                }
            }
            _ => {}
        }
    }

    let opts = SqlTransformOptions {
        table_name: custom_input_names.first().cloned().unwrap_or(table_name),
        max_rows,
        preserve_booleans,
        parse_json_columns,
        extra_tables,
        positional_params,
        named_params,
        explicit_columns,
    };

    let rows = run_sql_transform(&primary_items, &query, &opts).map_err(|e| match e {
        EngineError::MaxItemsExceeded {
            max_items,
            actual_items,
            ..
        } => EngineError::MaxItemsExceeded {
            max_items,
            actual_items,
            node: node.name.clone(),
        },
        other => EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: other.to_string(),
        },
    })?;

    Ok(NodeExecOutcome::single(rows))
}
