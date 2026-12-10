use crate::error::EngineError;
use crate::nodes_ext::{format_utc_datetime_with_spec, parse_datetime_utc, shift_datetime};
use crate::secrets::SecretsManager;
use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

const MAX_DEPTH: usize = 64;
const MAX_TOKENS: usize = 4096;

/// Runtime workflow & execution metadata exposed to n8n expressions
/// (`$env`, `$vars`, `$secrets`, `$execution`, `$workflow`, `$runIndex`, `$now`, `$today`).
#[derive(Debug, Clone, Default)]
pub struct ExprRuntimeMeta {
    pub execution_id: String,
    pub execution_mode: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub workflow_active: bool,
    pub run_index: usize,
    pub env: BTreeMap<String, String>,
    pub vars: BTreeMap<String, Value>,
    pub now_override: Option<DateTime<Utc>>,
    pub secrets: Option<Arc<SecretsManager>>,
}

/// Evaluation context for n8n expressions (`={{ ... }}`).
#[derive(Debug, Clone)]
pub struct ExprContext<'a> {
    pub item: &'a Value,
    pub items: &'a [Value],
    pub item_index: usize,
    pub node_outputs: &'a BTreeMap<String, Vec<Vec<Value>>>,
    pub meta: Option<&'a ExprRuntimeMeta>,
}

impl<'a> ExprContext<'a> {
    pub fn new(
        item: &'a Value,
        items: &'a [Value],
        item_index: usize,
        node_outputs: &'a BTreeMap<String, Vec<Vec<Value>>>,
        meta: Option<&'a ExprRuntimeMeta>,
    ) -> Self {
        Self {
            item,
            items,
            item_index,
            node_outputs,
            meta,
        }
    }

    pub fn single(item: &'a Value, empty_nodes: &'a BTreeMap<String, Vec<Vec<Value>>>) -> Self {
        Self {
            item,
            items: std::slice::from_ref(item),
            item_index: 0,
            node_outputs: empty_nodes,
            meta: None,
        }
    }

    pub fn with_meta(mut self, meta: &'a ExprRuntimeMeta) -> Self {
        self.meta = Some(meta);
        self
    }

    pub(crate) fn current_time(&self) -> DateTime<Utc> {
        self.meta
            .and_then(|m| m.now_override)
            .unwrap_or_else(Utc::now)
    }
}

/// Evaluates an n8n expression string or template against `ctx`.
///
/// Rules matching n8n:
/// - Strings not starting with `=` are returned verbatim as `Value::String`.
/// - Strings starting with `=` that are a single `={{ expr }}` (with optional whitespace around `{{ ... }}`)
///   evaluate `expr` and return the typed `Value` (number, bool, array, object, null, or string).
/// - Strings starting with `=` containing text around one or more `{{ expr }}` blocks interpolate
///   each block into a `Value::String`.
pub fn evaluate_string(input: &str, ctx: &ExprContext<'_>) -> Result<Value, EngineError> {
    let rest = if let Some(stripped) = input.strip_prefix('=') {
        if !stripped.contains("{{") {
            return Ok(Value::String(stripped.to_string()));
        }
        stripped
    } else if input.contains("{{$secrets.")
        || input.contains("{{ $secrets.")
        || input.contains("{{$secrets[")
        || input.contains("{{ $secrets[")
    {
        input
    } else {
        return Ok(Value::String(input.to_string()));
    };

    let segments = split_template_segments(rest)?;

    // Single pure expression (e.g. `={{ $json.amount * 2 }}`) returns typed JSON Value.
    if segments.len() == 1 {
        if let Some(TemplateSegment::Expr(code)) = segments.first() {
            return eval_raw_expression(code, ctx);
        }
    }

    // Multiple segments or mixed literal + expression -> string interpolation.
    let mut out = String::new();
    for seg in segments {
        match seg {
            TemplateSegment::Literal(lit) => out.push_str(&lit),
            TemplateSegment::Expr(code) => {
                let val = eval_raw_expression(&code, ctx)?;
                out.push_str(&value_to_string(&val));
            }
        }
    }
    Ok(Value::String(out))
}

/// Evaluates a raw expression (without leading `=` or `{{ }}`) directly.
pub fn eval_raw_expression(code: &str, ctx: &ExprContext<'_>) -> Result<Value, EngineError> {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return Ok(Value::Null);
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser::new(&tokens);
    let ast = parser.parse_expr(0)?;
    eval_ast(&ast, ctx, 0)
}

/// Recursively evaluates all string expressions inside a JSON value.
pub fn evaluate_value(val: &Value, ctx: &ExprContext<'_>) -> Result<Value, EngineError> {
    evaluate_value_depth(val, ctx, 0)
}

fn evaluate_value_depth(
    val: &Value,
    ctx: &ExprContext<'_>,
    depth: usize,
) -> Result<Value, EngineError> {
    if depth > MAX_DEPTH {
        return Err(EngineError::Expression(
            "maximum nesting depth exceeded".into(),
        ));
    }
    match val {
        Value::String(s) => evaluate_string(s, ctx),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                out.push(evaluate_value_depth(elem, ctx, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), evaluate_value_depth(v, ctx, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Reads a dot/bracket path like `"a.b[0].c"` or `"user.name"` from a JSON value.
pub fn get_dot_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(root);
    }
    let mut current = root;
    for segment in split_path_segments(path) {
        match segment {
            PathSegment::Key(k) => {
                current = current.as_object()?.get(&k)?;
            }
            PathSegment::Index(idx) => {
                current = current.as_array()?.get(idx)?;
            }
        }
    }
    Some(current)
}

/// Sets a dot-separated path (e.g. `"user.profile.tier"`) into a JSON object map.
pub fn set_dot_path(obj: &mut Map<String, Value>, path: &str, value: Value, dot_notation: bool) {
    if !dot_notation || !path.contains('.') {
        obj.insert(path.to_string(), value);
        return;
    }
    let parts: Vec<&str> = path.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        obj.insert(path.to_string(), value);
        return;
    }
    let mut current = obj;
    for (i, part) in parts.iter().enumerate() {
        if i + 1 == parts.len() {
            current.insert((*part).to_string(), value);
            return;
        }
        let entry = current
            .entry((*part).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        if let Some(next_map) = entry.as_object_mut() {
            current = next_map;
        } else {
            return;
        }
    }
}

/// Removes a dot-separated path (e.g. `"user.profile.tier"`) from a JSON object map,
/// returning the removed value if present.
pub fn remove_dot_path(
    obj: &mut Map<String, Value>,
    path: &str,
    dot_notation: bool,
) -> Option<Value> {
    if !dot_notation || !path.contains('.') {
        return obj.remove(path);
    }
    let parts: Vec<&str> = path.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return obj.remove(path);
    }
    let mut current = obj;
    for (i, part) in parts.iter().enumerate() {
        if i + 1 == parts.len() {
            return current.remove(*part);
        }
        current = current.get_mut(*part)?.as_object_mut()?;
    }
    None
}

#[derive(Debug)]
enum PathSegment {
    Key(String),
    Index(usize),
}

fn split_path_segments(path: &str) -> Vec<PathSegment> {
    let mut out = Vec::new();
    let mut chars = path.chars().peekable();
    let mut buf = String::new();

    while let Some(c) = chars.next() {
        match c {
            '.' => {
                if !buf.is_empty() {
                    out.push(PathSegment::Key(std::mem::take(&mut buf)));
                }
            }
            '[' => {
                if !buf.is_empty() {
                    out.push(PathSegment::Key(std::mem::take(&mut buf)));
                }
                let mut inner = String::new();
                for ic in chars.by_ref() {
                    if ic == ']' {
                        break;
                    }
                    inner.push(ic);
                }
                let trimmed = inner.trim();
                let unquoted = trimmed
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| {
                        trimmed
                            .strip_prefix('\'')
                            .and_then(|s| s.strip_suffix('\''))
                    });
                if let Some(key) = unquoted {
                    out.push(PathSegment::Key(key.to_string()));
                } else if let Ok(idx) = trimmed.parse::<usize>() {
                    out.push(PathSegment::Index(idx));
                } else if !trimmed.is_empty() {
                    out.push(PathSegment::Key(trimmed.to_string()));
                }
            }
            _ => buf.push(c),
        }
    }
    if !buf.is_empty() {
        out.push(PathSegment::Key(buf));
    }
    out
}

enum TemplateSegment {
    Literal(String),
    Expr(String),
}

fn split_template_segments(input: &str) -> Result<Vec<TemplateSegment>, EngineError> {
    let mut segments = Vec::new();
    let mut rest = input;

    while let Some(start) = rest.find("{{") {
        let prefix = rest.get(..start).unwrap_or("");
        if !prefix.is_empty() {
            segments.push(TemplateSegment::Literal(prefix.to_string()));
        }
        let after_open = rest.get(start + 2..).unwrap_or("");
        let Some(end_rel) = find_closing_double_brace(after_open) else {
            return Err(EngineError::Expression(
                "unterminated '{{' expression".into(),
            ));
        };
        let expr_code = after_open.get(..end_rel).unwrap_or("");
        segments.push(TemplateSegment::Expr(expr_code.to_string()));
        rest = after_open.get(end_rel + 2..).unwrap_or("");
    }

    if !rest.is_empty() {
        segments.push(TemplateSegment::Literal(rest.to_string()));
    }

    Ok(segments)
}

/// Finds `}}` outside of single/double quoted strings and tracks nested `{ ... }` braces.
fn find_closing_double_brace(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut brace_depth = 0usize;

    while i < bytes.len() {
        let b = *bytes.get(i)?;
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => {
                in_quote = Some(b);
                i += 1;
            }
            b'{' => {
                brace_depth += 1;
                i += 1;
            }
            b'}' => {
                if brace_depth > 0 {
                    brace_depth -= 1;
                    i += 1;
                } else if bytes.get(i + 1) == Some(&b'}') {
                    return Some(i);
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    None
}

// ============================================================================
// Tokenizer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Number(f64),
    Str(String),
    Bool(bool),
    Null,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    EqEq,
    EqEqEq,
    BangEq,
    BangEqEq,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
    Nullish,
    Bang,
    Question,
    QuestionDot,
    Colon,
    Dot,
    Comma,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
}

fn tokenize(input: &str) -> Result<Vec<Token>, EngineError> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        if tokens.len() >= MAX_TOKENS {
            return Err(EngineError::Expression(
                "expression token limit exceeded".into(),
            ));
        }
        let c = match chars.get(i) {
            Some(&ch) => ch,
            None => break,
        };
        if c.is_whitespace() {
            i += 1;
            continue;
        }

        // String literal
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while let Some(&ch) = chars.get(i) {
                if ch == '\\' {
                    i += 1;
                    if let Some(&esc) = chars.get(i) {
                        match esc {
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            '\\' => s.push('\\'),
                            '\'' => s.push('\''),
                            '"' => s.push('"'),
                            other => s.push(other),
                        }
                        i += 1;
                    }
                    continue;
                }
                if ch == quote {
                    closed = true;
                    i += 1;
                    break;
                }
                s.push(ch);
                i += 1;
            }
            if !closed {
                return Err(EngineError::Expression(
                    "unterminated string literal".into(),
                ));
            }
            tokens.push(Token::Str(s));
            continue;
        }

        // Number literal
        if c.is_ascii_digit() || (c == '.' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()))
        {
            let start = i;
            let mut has_dot = false;
            while let Some(&ch) = chars.get(i) {
                if ch.is_ascii_digit() {
                    i += 1;
                } else if ch == '.' && !has_dot {
                    has_dot = true;
                    i += 1;
                } else {
                    break;
                }
            }
            // Optional exponent
            if matches!(chars.get(i), Some('e' | 'E')) {
                i += 1;
                if matches!(chars.get(i), Some('+' | '-')) {
                    i += 1;
                }
                while chars.get(i).is_some_and(|ch| ch.is_ascii_digit()) {
                    i += 1;
                }
            }
            let raw: String = chars.get(start..i).unwrap_or(&[]).iter().collect();
            let num = raw
                .parse::<f64>()
                .map_err(|_| EngineError::Expression(format!("invalid number '{raw}'")))?;
            tokens.push(Token::Number(num));
            continue;
        }

        // Identifier / keyword
        if c.is_alphabetic() || c == '_' || c == '$' {
            let start = i;
            i += 1;
            while let Some(&ch) = chars.get(i) {
                if ch.is_alphanumeric() || ch == '_' || ch == '$' {
                    i += 1;
                } else {
                    break;
                }
            }
            let ident: String = chars.get(start..i).unwrap_or(&[]).iter().collect();
            let tok = match ident.as_str() {
                "true" => Token::Bool(true),
                "false" => Token::Bool(false),
                "null" | "undefined" => Token::Null,
                _ => Token::Ident(ident),
            };
            tokens.push(tok);
            continue;
        }

        // Multi-char operators
        let next = chars.get(i + 1).copied();
        let next2 = chars.get(i + 2).copied();
        match (c, next, next2) {
            ('=', Some('='), Some('=')) => {
                tokens.push(Token::EqEqEq);
                i += 3;
            }
            ('!', Some('='), Some('=')) => {
                tokens.push(Token::BangEqEq);
                i += 3;
            }
            ('=', Some('='), _) => {
                tokens.push(Token::EqEq);
                i += 2;
            }
            ('!', Some('='), _) => {
                tokens.push(Token::BangEq);
                i += 2;
            }
            ('<', Some('='), _) => {
                tokens.push(Token::Le);
                i += 2;
            }
            ('>', Some('='), _) => {
                tokens.push(Token::Ge);
                i += 2;
            }
            ('&', Some('&'), _) => {
                tokens.push(Token::AndAnd);
                i += 2;
            }
            ('|', Some('|'), _) => {
                tokens.push(Token::OrOr);
                i += 2;
            }
            ('?', Some('?'), _) => {
                tokens.push(Token::Nullish);
                i += 2;
            }
            ('?', Some('.'), _) => {
                tokens.push(Token::QuestionDot);
                i += 2;
            }
            ('+', _, _) => {
                tokens.push(Token::Plus);
                i += 1;
            }
            ('-', _, _) => {
                tokens.push(Token::Minus);
                i += 1;
            }
            ('*', _, _) => {
                tokens.push(Token::Star);
                i += 1;
            }
            ('/', _, _) => {
                tokens.push(Token::Slash);
                i += 1;
            }
            ('%', _, _) => {
                tokens.push(Token::Percent);
                i += 1;
            }
            ('<', _, _) => {
                tokens.push(Token::Lt);
                i += 1;
            }
            ('>', _, _) => {
                tokens.push(Token::Gt);
                i += 1;
            }
            ('!', _, _) => {
                tokens.push(Token::Bang);
                i += 1;
            }
            ('?', _, _) => {
                tokens.push(Token::Question);
                i += 1;
            }
            (':', _, _) => {
                tokens.push(Token::Colon);
                i += 1;
            }
            ('.', _, _) => {
                tokens.push(Token::Dot);
                i += 1;
            }
            (',', _, _) => {
                tokens.push(Token::Comma);
                i += 1;
            }
            ('(', _, _) => {
                tokens.push(Token::LParen);
                i += 1;
            }
            (')', _, _) => {
                tokens.push(Token::RParen);
                i += 1;
            }
            ('[', _, _) => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            (']', _, _) => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            ('{', _, _) => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            ('}', _, _) => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            _ => {
                return Err(EngineError::Expression(format!(
                    "unexpected character '{c}'"
                )));
            }
        }
    }

    Ok(tokens)
}

// ============================================================================
// AST & Recursive-Descent Parser
// ============================================================================

#[derive(Debug, Clone)]
enum Expr {
    Literal(Value),
    Ident(String),
    Array(Vec<Expr>),
    Object(Vec<(String, Expr)>),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Ternary {
        cond: Box<Expr>,
        then_branch: Box<Expr>,
        else_branch: Box<Expr>,
    },
    Member {
        object: Box<Expr>,
        property: String,
        optional: bool,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone, Copy)]
enum UnaryOp {
    Not,
    Neg,
    Pos,
    TypeOf,
}

#[derive(Debug, Clone, Copy)]
enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    StrictEq,
    Ne,
    StrictNe,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Nullish,
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &Token) -> Result<(), EngineError> {
        match self.advance() {
            Some(tok) if tok == expected => Ok(()),
            Some(other) => Err(EngineError::Expression(format!(
                "expected {expected:?}, found {other:?}"
            ))),
            None => Err(EngineError::Expression(format!(
                "expected {expected:?}, reached end of expression"
            ))),
        }
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, EngineError> {
        if depth > MAX_DEPTH {
            return Err(EngineError::Expression(
                "expression depth limit exceeded".into(),
            ));
        }
        self.parse_ternary(depth + 1)
    }

    fn parse_ternary(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let cond = self.parse_nullish(depth + 1)?;
        if matches!(self.peek(), Some(Token::Question)) {
            self.advance();
            let then_branch = self.parse_expr(depth + 1)?;
            self.expect(&Token::Colon)?;
            let else_branch = self.parse_expr(depth + 1)?;
            Ok(Expr::Ternary {
                cond: Box::new(cond),
                then_branch: Box::new(then_branch),
                else_branch: Box::new(else_branch),
            })
        } else {
            Ok(cond)
        }
    }

    fn parse_nullish(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_or(depth + 1)?;
        while matches!(self.peek(), Some(Token::Nullish)) {
            self.advance();
            let right = self.parse_or(depth + 1)?;
            left = Expr::Binary {
                op: BinaryOp::Nullish,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.advance();
            let right = self.parse_and(depth + 1)?;
            left = Expr::Binary {
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_equality(depth + 1)?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.advance();
            let right = self.parse_equality(depth + 1)?;
            left = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_equality(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_relational(depth + 1)?;
        loop {
            let op = match self.peek() {
                Some(Token::EqEq) => BinaryOp::Eq,
                Some(Token::EqEqEq) => BinaryOp::StrictEq,
                Some(Token::BangEq) => BinaryOp::Ne,
                Some(Token::BangEqEq) => BinaryOp::StrictNe,
                _ => break,
            };
            self.advance();
            let right = self.parse_relational(depth + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_relational(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_additive(depth + 1)?;
        loop {
            let op = match self.peek() {
                Some(Token::Lt) => BinaryOp::Lt,
                Some(Token::Le) => BinaryOp::Le,
                Some(Token::Gt) => BinaryOp::Gt,
                Some(Token::Ge) => BinaryOp::Ge,
                _ => break,
            };
            self.advance();
            let right = self.parse_additive(depth + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_multiplicative(depth + 1)?;
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => BinaryOp::Add,
                Some(Token::Minus) => BinaryOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative(depth + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut left = self.parse_unary(depth + 1)?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => BinaryOp::Mul,
                Some(Token::Slash) => BinaryOp::Div,
                Some(Token::Percent) => BinaryOp::Rem,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary(depth + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr, EngineError> {
        if depth > MAX_DEPTH {
            return Err(EngineError::Expression(
                "expression depth limit exceeded".into(),
            ));
        }
        match self.peek() {
            Some(Token::Bang) => {
                self.advance();
                let expr = self.parse_unary(depth + 1)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(expr),
                })
            }
            Some(Token::Minus) => {
                self.advance();
                let expr = self.parse_unary(depth + 1)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                })
            }
            Some(Token::Plus) => {
                self.advance();
                let expr = self.parse_unary(depth + 1)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Pos,
                    expr: Box::new(expr),
                })
            }
            Some(Token::Ident(name)) if name == "typeof" => {
                self.advance();
                let expr = self.parse_unary(depth + 1)?;
                Ok(Expr::Unary {
                    op: UnaryOp::TypeOf,
                    expr: Box::new(expr),
                })
            }
            _ => self.parse_postfix(depth + 1),
        }
    }

    fn parse_postfix(&mut self, depth: usize) -> Result<Expr, EngineError> {
        let mut expr = self.parse_primary(depth + 1)?;
        loop {
            match self.peek() {
                Some(Token::Dot) | Some(Token::QuestionDot) => {
                    let optional = matches!(self.peek(), Some(Token::QuestionDot));
                    self.advance();
                    let prop = match self.advance() {
                        Some(Token::Ident(s)) => s.clone(),
                        Some(Token::Bool(b)) => b.to_string(),
                        Some(Token::Null) => "null".to_string(),
                        other => {
                            return Err(EngineError::Expression(format!(
                                "expected property name after '.', found {other:?}"
                            )));
                        }
                    };
                    expr = Expr::Member {
                        object: Box::new(expr),
                        property: prop,
                        optional,
                    };
                }
                Some(Token::LBracket) => {
                    self.advance();
                    let idx = self.parse_expr(depth + 1)?;
                    self.expect(&Token::RBracket)?;
                    expr = Expr::Index {
                        object: Box::new(expr),
                        index: Box::new(idx),
                    };
                }
                Some(Token::LParen) => {
                    self.advance();
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Some(Token::RParen)) {
                        loop {
                            args.push(self.parse_expr(depth + 1)?);
                            if matches!(self.peek(), Some(Token::Comma)) {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Token::RParen)?;
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args,
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, EngineError> {
        if depth > MAX_DEPTH {
            return Err(EngineError::Expression(
                "expression depth limit exceeded".into(),
            ));
        }
        match self.advance().cloned() {
            Some(Token::Number(n)) => Ok(Expr::Literal(number_to_value(n))),
            Some(Token::Str(s)) => Ok(Expr::Literal(Value::String(s))),
            Some(Token::Bool(b)) => Ok(Expr::Literal(Value::Bool(b))),
            Some(Token::Null) => Ok(Expr::Literal(Value::Null)),
            Some(Token::Ident(name)) => Ok(Expr::Ident(name)),
            Some(Token::LParen) => {
                let inner = self.parse_expr(depth + 1)?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            Some(Token::LBracket) => {
                let mut elems = Vec::new();
                if !matches!(self.peek(), Some(Token::RBracket)) {
                    loop {
                        elems.push(self.parse_expr(depth + 1)?);
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.advance();
                            if matches!(self.peek(), Some(Token::RBracket)) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(Expr::Array(elems))
            }
            Some(Token::LBrace) => {
                let mut pairs = Vec::new();
                if !matches!(self.peek(), Some(Token::RBrace)) {
                    loop {
                        let key = match self.advance().cloned() {
                            Some(Token::Ident(s)) | Some(Token::Str(s)) => s,
                            other => {
                                return Err(EngineError::Expression(format!(
                                    "expected object key, found {other:?}"
                                )));
                            }
                        };
                        self.expect(&Token::Colon)?;
                        let val = self.parse_expr(depth + 1)?;
                        pairs.push((key, val));
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.advance();
                            if matches!(self.peek(), Some(Token::RBrace)) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBrace)?;
                Ok(Expr::Object(pairs))
            }
            other => Err(EngineError::Expression(format!(
                "unexpected token {other:?}"
            ))),
        }
    }
}

// ============================================================================
// Evaluator
// ============================================================================

fn eval_ast(expr: &Expr, ctx: &ExprContext<'_>, depth: usize) -> Result<Value, EngineError> {
    if depth > MAX_DEPTH {
        return Err(EngineError::Expression(
            "evaluation depth limit exceeded".into(),
        ));
    }
    match expr {
        Expr::Literal(v) => Ok(v.clone()),
        Expr::Ident(name) => Ok(resolve_ident(name, ctx)),
        Expr::Array(elems) => {
            let mut out = Vec::with_capacity(elems.len());
            for e in elems {
                out.push(eval_ast(e, ctx, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Expr::Object(pairs) => {
            let mut map = Map::new();
            for (k, v) in pairs {
                map.insert(k.clone(), eval_ast(v, ctx, depth + 1)?);
            }
            Ok(Value::Object(map))
        }
        Expr::Unary { op, expr } => {
            let val = eval_ast(expr, ctx, depth + 1)?;
            Ok(match op {
                UnaryOp::Not => Value::Bool(!is_truthy(&val)),
                UnaryOp::Neg => number_to_value(-value_to_f64(&val)),
                UnaryOp::Pos => number_to_value(value_to_f64(&val)),
                UnaryOp::TypeOf => Value::String(
                    match val {
                        Value::Null => "object",
                        Value::Bool(_) => "boolean",
                        Value::Number(_) => "number",
                        Value::String(_) => "string",
                        Value::Array(_) | Value::Object(_) => "object",
                    }
                    .to_string(),
                ),
            })
        }
        Expr::Binary { op, left, right } => eval_binary(*op, left, right, ctx, depth + 1),
        Expr::Ternary {
            cond,
            then_branch,
            else_branch,
        } => {
            let c = eval_ast(cond, ctx, depth + 1)?;
            if is_truthy(&c) {
                eval_ast(then_branch, ctx, depth + 1)
            } else {
                eval_ast(else_branch, ctx, depth + 1)
            }
        }
        Expr::Member {
            object,
            property,
            optional,
        } => {
            if let Expr::Ident(ref name) = **object {
                if name == "$env" {
                    return Ok(lookup_env_var(property, ctx));
                }
            }
            if let Some(provider) = extract_secrets_provider_expr(object, ctx, depth + 1)? {
                return lookup_external_secret(&provider, property, ctx);
            }
            let obj = eval_ast(object, ctx, depth + 1)?;
            if *optional && obj.is_null() {
                return Ok(Value::Null);
            }
            Ok(access_property(&obj, property))
        }
        Expr::Index { object, index } => {
            // Special cases: $node["NodeName"], $env["VAR"], and $secrets.<provider>["key"]
            if let Expr::Ident(ref name) = **object {
                if name == "$node" {
                    let key_val = eval_ast(index, ctx, depth + 1)?;
                    let node_name = value_to_string(&key_val);
                    return Ok(build_node_proxy(&node_name, ctx));
                }
                if name == "$env" {
                    let key_val = eval_ast(index, ctx, depth + 1)?;
                    let env_key = value_to_string(&key_val);
                    return Ok(lookup_env_var(&env_key, ctx));
                }
            }
            if let Some(provider) = extract_secrets_provider_expr(object, ctx, depth + 1)? {
                let key_val = eval_ast(index, ctx, depth + 1)?;
                let key = value_to_string(&key_val);
                return lookup_external_secret(&provider, &key, ctx);
            }
            let obj = eval_ast(object, ctx, depth + 1)?;
            let idx = eval_ast(index, ctx, depth + 1)?;
            Ok(access_index(&obj, &idx))
        }
        Expr::Call { callee, args } => eval_call(callee, args, ctx, depth + 1),
    }
}

fn extract_secrets_provider_expr(
    object: &Expr,
    ctx: &ExprContext<'_>,
    depth: usize,
) -> Result<Option<String>, EngineError> {
    match object {
        Expr::Member {
            object: inner,
            property,
            ..
        } => {
            if let Expr::Ident(ref name) = **inner {
                if name == "$secrets" {
                    return Ok(Some(property.clone()));
                }
            }
            Ok(None)
        }
        Expr::Index {
            object: inner,
            index,
        } => {
            if let Expr::Ident(ref name) = **inner {
                if name == "$secrets" {
                    let prov_val = eval_ast(index, ctx, depth + 1)?;
                    return Ok(Some(value_to_string(&prov_val)));
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

fn lookup_external_secret(
    provider: &str,
    key: &str,
    ctx: &ExprContext<'_>,
) -> Result<Value, EngineError> {
    if let Some(secrets) = ctx.meta.and_then(|m| m.secrets.as_ref()) {
        return secrets.resolve(provider, key);
    }
    if provider.eq_ignore_ascii_case("env") {
        let val = lookup_env_var(key, ctx);
        if !val.is_null() {
            return Ok(val);
        }
        return Err(EngineError::Expression(format!(
            "external secret 'env.{key}' not found"
        )));
    }
    Err(EngineError::Expression(format!(
        "external secrets provider '{provider}' is not configured for '$secrets.{provider}.{key}'"
    )))
}

fn lookup_env_var(key: &str, ctx: &ExprContext<'_>) -> Value {
    if let Some(val) = ctx.meta.and_then(|m| m.env.get(key)) {
        return Value::String(val.clone());
    }
    match std::env::var(key) {
        Ok(val) => Value::String(val),
        Err(_) => Value::Null,
    }
}

fn resolve_ident(name: &str, ctx: &ExprContext<'_>) -> Value {
    match name {
        "$json" => ctx.item.clone(),
        "$binary" => ctx
            .item
            .get("binary")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new())),
        "$itemIndex" => Value::Number(Number::from(ctx.item_index as u64)),
        "$runIndex" => Value::Number(Number::from(
            ctx.meta.map(|m| m.run_index as u64).unwrap_or(0),
        )),
        "$items" => Value::Array(ctx.items.to_vec()),
        "$node" => {
            let mut map = Map::new();
            for node_name in ctx.node_outputs.keys() {
                map.insert(node_name.clone(), build_node_proxy(node_name, ctx));
            }
            Value::Object(map)
        }
        "$input" => build_input_proxy(ctx),
        "$env" => {
            let mut map = Map::new();
            if let Some(meta) = ctx.meta {
                for (k, v) in &meta.env {
                    map.insert(k.clone(), Value::String(v.clone()));
                }
            }
            Value::Object(map)
        }
        "$vars" => {
            let mut map = Map::new();
            if let Some(meta) = ctx.meta {
                for (k, v) in &meta.vars {
                    map.insert(k.clone(), v.clone());
                }
            }
            Value::Object(map)
        }
        "$execution" => {
            let mut map = Map::new();
            let (id, mode) = match ctx.meta {
                Some(meta) => (
                    if meta.execution_id.is_empty() {
                        "exec-local".to_string()
                    } else {
                        meta.execution_id.clone()
                    },
                    if meta.execution_mode.is_empty() {
                        "manual".to_string()
                    } else {
                        meta.execution_mode.clone()
                    },
                ),
                None => ("exec-local".to_string(), "manual".to_string()),
            };
            map.insert("id".to_string(), Value::String(id));
            map.insert("mode".to_string(), Value::String(mode));
            Value::Object(map)
        }
        "$workflow" => {
            let mut map = Map::new();
            if let Some(meta) = ctx.meta {
                map.insert("id".to_string(), Value::String(meta.workflow_id.clone()));
                map.insert(
                    "name".to_string(),
                    Value::String(meta.workflow_name.clone()),
                );
                map.insert("active".to_string(), Value::Bool(meta.workflow_active));
            } else {
                map.insert("id".to_string(), Value::String(String::new()));
                map.insert("name".to_string(), Value::String(String::new()));
                map.insert("active".to_string(), Value::Bool(false));
            }
            Value::Object(map)
        }
        "$now" => {
            let dt = ctx.current_time();
            Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        }
        "$today" => {
            let dt = ctx.current_time();
            let midnight = dt
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .map(|ndt| Utc.from_utc_datetime(&ndt))
                .unwrap_or(dt);
            Value::String(midnight.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        }
        "DateTime" => Value::String("__builtin_DateTime__".to_string()),
        "Math" => Value::String("__builtin_Math__".to_string()),
        "JSON" => Value::String("__builtin_JSON__".to_string()),
        "Object" => Value::String("__builtin_Object__".to_string()),
        _ => Value::Null,
    }
}

fn build_node_proxy(node_name: &str, ctx: &ExprContext<'_>) -> Value {
    let mut map = Map::new();
    let branch0 = ctx
        .node_outputs
        .get(node_name)
        .and_then(|branches| branches.first());
    let item = branch0
        .and_then(|items| items.get(ctx.item_index).or_else(|| items.first()))
        .cloned()
        .unwrap_or(Value::Null);
    map.insert("json".to_string(), item.clone());
    let mut item_wrap = Map::new();
    item_wrap.insert("json".to_string(), item);
    map.insert("item".to_string(), Value::Object(item_wrap));
    map.insert(
        "isExecuted".to_string(),
        Value::Bool(ctx.node_outputs.contains_key(node_name)),
    );
    map.insert(
        "__n8n_node_ref__".to_string(),
        Value::String(node_name.to_string()),
    );
    Value::Object(map)
}

fn build_input_proxy(ctx: &ExprContext<'_>) -> Value {
    let mut map = Map::new();
    let mut item_wrap = Map::new();
    item_wrap.insert("json".to_string(), ctx.item.clone());
    map.insert("item".to_string(), Value::Object(item_wrap));
    map.insert("__n8n_input_ref__".to_string(), Value::Bool(true));
    Value::Object(map)
}

fn access_property(obj: &Value, prop: &str) -> Value {
    match obj {
        Value::Object(map) => {
            if let Some(v) = map.get(prop) {
                v.clone()
            } else {
                Value::Null
            }
        }
        Value::Array(arr) => {
            if prop == "length" {
                Value::Number(Number::from(arr.len() as u64))
            } else if let Ok(idx) = prop.parse::<usize>() {
                arr.get(idx).cloned().unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }
        Value::String(s) => {
            if prop == "length" {
                Value::Number(Number::from(s.chars().count() as u64))
            } else if matches!(
                prop,
                "year" | "month" | "day" | "hour" | "minute" | "second" | "weekday"
            ) {
                if let Some(dt) = parse_datetime_utc(s) {
                    let n: i64 = match prop {
                        "year" => i64::from(dt.year()),
                        "month" => i64::from(dt.month()),
                        "day" => i64::from(dt.day()),
                        "hour" => i64::from(dt.hour()),
                        "minute" => i64::from(dt.minute()),
                        "second" => i64::from(dt.second()),
                        "weekday" => i64::from(dt.weekday().number_from_monday()),
                        _ => 0,
                    };
                    Value::Number(Number::from(n))
                } else {
                    Value::Null
                }
            } else {
                Value::Null
            }
        }
        _ => Value::Null,
    }
}

fn access_index(obj: &Value, idx: &Value) -> Value {
    match obj {
        Value::Array(arr) => {
            if let Some(i) = idx.as_u64() {
                arr.get(i as usize).cloned().unwrap_or(Value::Null)
            } else if let Some(s) = idx.as_str() {
                if s == "length" {
                    Value::Number(Number::from(arr.len() as u64))
                } else if let Ok(i) = s.parse::<usize>() {
                    arr.get(i).cloned().unwrap_or(Value::Null)
                } else {
                    Value::Null
                }
            } else {
                Value::Null
            }
        }
        Value::Object(map) => {
            let key = value_to_string(idx);
            map.get(&key).cloned().unwrap_or(Value::Null)
        }
        Value::String(s) => {
            if let Some(i) = idx.as_u64() {
                s.chars()
                    .nth(i as usize)
                    .map(|ch| Value::String(ch.to_string()))
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }
        _ => Value::Null,
    }
}

fn eval_binary(
    op: BinaryOp,
    left_expr: &Expr,
    right_expr: &Expr,
    ctx: &ExprContext<'_>,
    depth: usize,
) -> Result<Value, EngineError> {
    // Short-circuit logical & nullish operators
    match op {
        BinaryOp::And => {
            let l = eval_ast(left_expr, ctx, depth)?;
            return if !is_truthy(&l) {
                Ok(l)
            } else {
                eval_ast(right_expr, ctx, depth)
            };
        }
        BinaryOp::Or => {
            let l = eval_ast(left_expr, ctx, depth)?;
            return if is_truthy(&l) {
                Ok(l)
            } else {
                eval_ast(right_expr, ctx, depth)
            };
        }
        BinaryOp::Nullish => {
            let l = eval_ast(left_expr, ctx, depth)?;
            return if !l.is_null() {
                Ok(l)
            } else {
                eval_ast(right_expr, ctx, depth)
            };
        }
        _ => {}
    }

    let l = eval_ast(left_expr, ctx, depth)?;
    let r = eval_ast(right_expr, ctx, depth)?;

    Ok(match op {
        BinaryOp::Add => {
            if l.is_string() || r.is_string() {
                Value::String(format!("{}{}", value_to_string(&l), value_to_string(&r)))
            } else {
                number_to_value(value_to_f64(&l) + value_to_f64(&r))
            }
        }
        BinaryOp::Sub => number_to_value(value_to_f64(&l) - value_to_f64(&r)),
        BinaryOp::Mul => number_to_value(value_to_f64(&l) * value_to_f64(&r)),
        BinaryOp::Div => {
            let denom = value_to_f64(&r);
            if denom == 0.0 {
                Value::Null
            } else {
                number_to_value(value_to_f64(&l) / denom)
            }
        }
        BinaryOp::Rem => {
            let denom = value_to_f64(&r);
            if denom == 0.0 {
                Value::Null
            } else {
                number_to_value(value_to_f64(&l) % denom)
            }
        }
        BinaryOp::StrictEq => Value::Bool(strict_eq(&l, &r)),
        BinaryOp::StrictNe => Value::Bool(!strict_eq(&l, &r)),
        BinaryOp::Eq => Value::Bool(loose_eq(&l, &r)),
        BinaryOp::Ne => Value::Bool(!loose_eq(&l, &r)),
        BinaryOp::Lt => Value::Bool(compare_values(&l, &r) == Some(std::cmp::Ordering::Less)),
        BinaryOp::Le => Value::Bool(matches!(
            compare_values(&l, &r),
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
        )),
        BinaryOp::Gt => Value::Bool(compare_values(&l, &r) == Some(std::cmp::Ordering::Greater)),
        BinaryOp::Ge => Value::Bool(matches!(
            compare_values(&l, &r),
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
        )),
        BinaryOp::And | BinaryOp::Or | BinaryOp::Nullish => Value::Null,
    })
}

fn eval_call(
    callee: &Expr,
    arg_exprs: &[Expr],
    ctx: &ExprContext<'_>,
    depth: usize,
) -> Result<Value, EngineError> {
    let mut args = Vec::with_capacity(arg_exprs.len());
    for a in arg_exprs {
        args.push(eval_ast(a, ctx, depth)?);
    }

    // Global function calls
    if let Expr::Ident(name) = callee {
        if name == "$jmespath" || name == "jmespath" {
            let data = args.first().unwrap_or(&Value::Null);
            let query = args.get(1).map(value_to_string).unwrap_or_default();
            return crate::jmespath::evaluate_jmespath(data, &query);
        }
        return Ok(match name.as_str() {
            "$" => {
                let node_name = args.first().map(value_to_string).unwrap_or_default();
                build_node_proxy(&node_name, ctx)
            }
            "$items" => {
                let list: Vec<Value> = if let Some(first) = args.first() {
                    let node_name = value_to_string(first);
                    ctx.node_outputs
                        .get(&node_name)
                        .and_then(|b| b.first())
                        .cloned()
                        .unwrap_or_default()
                } else {
                    ctx.items.to_vec()
                };
                Value::Array(
                    list.into_iter()
                        .map(|v| {
                            let mut m = Map::new();
                            m.insert("json".to_string(), v);
                            Value::Object(m)
                        })
                        .collect(),
                )
            }
            "Number" => args
                .first()
                .map(|v| number_to_value(value_to_f64(v)))
                .unwrap_or_else(|| number_to_value(0.0)),
            "String" => args
                .first()
                .map(|v| Value::String(value_to_string(v)))
                .unwrap_or_else(|| Value::String(String::new())),
            "Boolean" => args
                .first()
                .map(|v| Value::Bool(is_truthy(v)))
                .unwrap_or(Value::Bool(false)),
            "parseInt" => {
                let s = args.first().map(value_to_string).unwrap_or_default();
                let radix = args
                    .get(1)
                    .and_then(|v| v.as_u64())
                    .map(|r| r.clamp(2, 36) as u32)
                    .unwrap_or(10);
                i64::from_str_radix(s.trim(), radix)
                    .map(|n| Value::Number(Number::from(n)))
                    .unwrap_or(Value::Null)
            }
            "parseFloat" => {
                let s = args.first().map(value_to_string).unwrap_or_default();
                s.trim()
                    .parse::<f64>()
                    .map(number_to_value)
                    .unwrap_or(Value::Null)
            }
            _ => Value::Null,
        });
    }

    // Method calls: receiver.method(args...)
    if let Expr::Member {
        object,
        property,
        optional,
    } = callee
    {
        let receiver = eval_ast(object, ctx, depth)?;
        if *optional && receiver.is_null() {
            return Ok(Value::Null);
        }
        return eval_method(&receiver, property, &args, ctx);
    }

    Ok(Value::Null)
}

fn eval_value_is_empty(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(arr) => arr.is_empty(),
        Value::Object(map) => map.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

fn apply_luxon_duration(mut dt: DateTime<Utc>, spec: &Value, sign: i64) -> DateTime<Utc> {
    if let Some(obj) = spec.as_object() {
        let keys = [
            ("years", "years"),
            ("year", "years"),
            ("months", "months"),
            ("month", "months"),
            ("weeks", "weeks"),
            ("week", "weeks"),
            ("days", "days"),
            ("day", "days"),
            ("hours", "hours"),
            ("hour", "hours"),
            ("minutes", "minutes"),
            ("minute", "minutes"),
            ("seconds", "seconds"),
            ("second", "seconds"),
        ];
        for (k, unit) in keys {
            if let Some(v) = obj.get(k) {
                let amount = value_to_f64(v) as i64;
                if amount != 0 {
                    dt = shift_datetime(dt, amount.saturating_mul(sign), unit);
                }
            }
        }
        if let Some(ms_val) = obj.get("milliseconds").or_else(|| obj.get("millisecond")) {
            let ms = value_to_f64(ms_val) as i64;
            if ms != 0 {
                dt += chrono::Duration::milliseconds(ms.saturating_mul(sign));
            }
        }
    } else if let Some(n) = spec.as_f64() {
        let ms = (n as i64).saturating_mul(sign);
        dt += chrono::Duration::milliseconds(ms);
    }
    dt
}

fn apply_luxon_start_or_end(dt: DateTime<Utc>, unit: &str, is_end: bool) -> DateTime<Utc> {
    let naive = match unit {
        "year" => {
            if is_end {
                chrono::NaiveDate::from_ymd_opt(dt.year(), 12, 31)
                    .and_then(|d| d.and_hms_milli_opt(23, 59, 59, 999))
            } else {
                chrono::NaiveDate::from_ymd_opt(dt.year(), 1, 1)
                    .and_then(|d| d.and_hms_opt(0, 0, 0))
            }
        }
        "month" => {
            if is_end {
                let next_month = if dt.month() == 12 {
                    chrono::NaiveDate::from_ymd_opt(dt.year() + 1, 1, 1)
                } else {
                    chrono::NaiveDate::from_ymd_opt(dt.year(), dt.month() + 1, 1)
                };
                next_month
                    .and_then(|d| d.pred_opt())
                    .and_then(|d| d.and_hms_milli_opt(23, 59, 59, 999))
            } else {
                chrono::NaiveDate::from_ymd_opt(dt.year(), dt.month(), 1)
                    .and_then(|d| d.and_hms_opt(0, 0, 0))
            }
        }
        "day" => {
            if is_end {
                dt.date_naive().and_hms_milli_opt(23, 59, 59, 999)
            } else {
                dt.date_naive().and_hms_opt(0, 0, 0)
            }
        }
        "hour" => {
            if is_end {
                dt.date_naive().and_hms_milli_opt(dt.hour(), 59, 59, 999)
            } else {
                dt.date_naive().and_hms_opt(dt.hour(), 0, 0)
            }
        }
        "minute" => {
            if is_end {
                dt.date_naive()
                    .and_hms_milli_opt(dt.hour(), dt.minute(), 59, 999)
            } else {
                dt.date_naive().and_hms_opt(dt.hour(), dt.minute(), 0)
            }
        }
        _ => None,
    };
    naive.map(|ndt| Utc.from_utc_datetime(&ndt)).unwrap_or(dt)
}

fn eval_method(
    receiver: &Value,
    method: &str,
    args: &[Value],
    ctx: &ExprContext<'_>,
) -> Result<Value, EngineError> {
    // Universal n8n Data Transformation helper methods
    match method {
        "isEmpty" => return Ok(Value::Bool(eval_value_is_empty(receiver))),
        "isNotEmpty" => return Ok(Value::Bool(!eval_value_is_empty(receiver))),
        "toJsonString" => {
            return Ok(Value::String(
                serde_json::to_string(receiver).unwrap_or_default(),
            ));
        }
        _ => {}
    }

    // Built-in namespaces
    if let Some(ns) = receiver.as_str() {
        match ns {
            "__builtin_DateTime__" => {
                return Ok(match method {
                    "now" => {
                        let dt = ctx.current_time();
                        Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                    }
                    "fromISO" => {
                        let raw = args.first().map(value_to_string).unwrap_or_default();
                        parse_datetime_utc(&raw)
                            .map(|dt| {
                                Value::String(
                                    dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                                )
                            })
                            .unwrap_or(Value::Null)
                    }
                    "fromMillis" => {
                        let ms = args.first().map(value_to_f64).unwrap_or(0.0) as i64;
                        Utc.timestamp_millis_opt(ms)
                            .single()
                            .map(|dt| {
                                Value::String(
                                    dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                                )
                            })
                            .unwrap_or(Value::Null)
                    }
                    _ => Value::Null,
                });
            }
            "__builtin_Math__" => {
                return Ok(eval_math_method(method, args));
            }
            "__builtin_JSON__" => {
                return Ok(match method {
                    "stringify" => args
                        .first()
                        .and_then(|v| serde_json::to_string(v).ok())
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                    "parse" => args
                        .first()
                        .and_then(Value::as_str)
                        .and_then(|s| serde_json::from_str(s).ok())
                        .unwrap_or(Value::Null),
                    _ => Value::Null,
                });
            }
            "__builtin_Object__" => {
                return Ok(match method {
                    "keys" => match args.first().and_then(Value::as_object) {
                        Some(m) => {
                            Value::Array(m.keys().map(|k| Value::String(k.clone())).collect())
                        }
                        None => Value::Array(Vec::new()),
                    },
                    "values" => match args.first().and_then(Value::as_object) {
                        Some(m) => Value::Array(m.values().cloned().collect()),
                        None => Value::Array(Vec::new()),
                    },
                    _ => Value::Null,
                });
            }
            _ => {}
        }
    }

    // Node/Input proxy methods: first(), last(), all(), itemMatching(idx)
    if let Some(obj) = receiver.as_object() {
        if let Some(node_name) = obj.get("__n8n_node_ref__").and_then(Value::as_str) {
            let items = ctx
                .node_outputs
                .get(node_name)
                .and_then(|b| b.first())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            return Ok(eval_proxy_collection_method(method, items, args));
        }
        if obj.get("__n8n_input_ref__").and_then(Value::as_bool) == Some(true) {
            return Ok(eval_proxy_collection_method(method, ctx.items, args));
        }
    }

    // String methods
    if let Some(s) = receiver.as_str() {
        return Ok(match method {
            "toLowerCase" => Value::String(s.to_lowercase()),
            "toUpperCase" => Value::String(s.to_uppercase()),
            "trim" => Value::String(s.trim().to_string()),
            "trimStart" => Value::String(s.trim_start().to_string()),
            "trimEnd" => Value::String(s.trim_end().to_string()),
            "includes" => {
                let needle = args.first().map(value_to_string).unwrap_or_default();
                Value::Bool(s.contains(&needle))
            }
            "startsWith" => {
                let needle = args.first().map(value_to_string).unwrap_or_default();
                Value::Bool(s.starts_with(&needle))
            }
            "endsWith" => {
                let needle = args.first().map(value_to_string).unwrap_or_default();
                Value::Bool(s.ends_with(&needle))
            }
            "split" => {
                let sep = args.first().map(value_to_string).unwrap_or_default();
                let parts: Vec<Value> = if sep.is_empty() {
                    s.chars().map(|c| Value::String(c.to_string())).collect()
                } else {
                    s.split(&sep)
                        .map(|p| Value::String(p.to_string()))
                        .collect()
                };
                Value::Array(parts)
            }
            "replace" => {
                let from = args.first().map(value_to_string).unwrap_or_default();
                let to = args.get(1).map(value_to_string).unwrap_or_default();
                Value::String(s.replacen(&from, &to, 1))
            }
            "replaceAll" => {
                let from = args.first().map(value_to_string).unwrap_or_default();
                let to = args.get(1).map(value_to_string).unwrap_or_default();
                Value::String(s.replace(&from, &to))
            }
            "slice" | "substring" => {
                let chars: Vec<char> = s.chars().collect();
                let len = chars.len() as i64;
                let raw_start = args.first().map(value_to_f64).unwrap_or(0.0) as i64;
                let raw_end = args.get(1).map(|v| value_to_f64(v) as i64).unwrap_or(len);
                let start = normalize_slice_idx(raw_start, len);
                let end = normalize_slice_idx(raw_end, len);
                if start >= end {
                    Value::String(String::new())
                } else {
                    let sliced: String = chars.get(start..end).unwrap_or(&[]).iter().collect();
                    Value::String(sliced)
                }
            }
            "indexOf" => {
                let needle = args.first().map(value_to_string).unwrap_or_default();
                match s.find(&needle) {
                    Some(byte_idx) => {
                        let char_idx = s.get(..byte_idx).map(|p| p.chars().count()).unwrap_or(0);
                        Value::Number(Number::from(char_idx as i64))
                    }
                    None => Value::Number(Number::from(-1)),
                }
            }
            "parseJson" => {
                return serde_json::from_str::<Value>(s)
                    .map_err(|e| EngineError::Expression(format!("parseJson failed: {e}")));
            }
            "toDateTime" => parse_datetime_utc(s)
                .map(|dt| Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
                .unwrap_or(Value::Null),
            "plus" => {
                if let Some(dt) = parse_datetime_utc(s) {
                    let spec = args.first().unwrap_or(&Value::Null);
                    let shifted = apply_luxon_duration(dt, spec, 1);
                    Value::String(shifted.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                } else {
                    Value::Null
                }
            }
            "minus" => {
                if let Some(dt) = parse_datetime_utc(s) {
                    let spec = args.first().unwrap_or(&Value::Null);
                    let shifted = apply_luxon_duration(dt, spec, -1);
                    Value::String(shifted.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                } else {
                    Value::Null
                }
            }
            "toISO" => parse_datetime_utc(s)
                .map(|dt| Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
                .unwrap_or_else(|| Value::String(s.to_string())),
            "toFormat" => {
                let fmt = args
                    .first()
                    .map(value_to_string)
                    .unwrap_or_else(|| "yyyy-MM-dd".to_string());
                parse_datetime_utc(s)
                    .map(|dt| Value::String(format_utc_datetime_with_spec(dt, &fmt)))
                    .unwrap_or(Value::Null)
            }
            "toMillis" => parse_datetime_utc(s)
                .map(|dt| Value::Number(Number::from(dt.timestamp_millis())))
                .unwrap_or(Value::Null),
            "toSeconds" => parse_datetime_utc(s)
                .map(|dt| Value::Number(Number::from(dt.timestamp())))
                .unwrap_or(Value::Null),
            "startOf" => {
                let unit = args
                    .first()
                    .map(value_to_string)
                    .unwrap_or_else(|| "day".to_string());
                parse_datetime_utc(s)
                    .map(|dt| {
                        let out = apply_luxon_start_or_end(dt, &unit, false);
                        Value::String(out.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                    })
                    .unwrap_or(Value::Null)
            }
            "endOf" => {
                let unit = args
                    .first()
                    .map(value_to_string)
                    .unwrap_or_else(|| "day".to_string());
                parse_datetime_utc(s)
                    .map(|dt| {
                        let out = apply_luxon_start_or_end(dt, &unit, true);
                        Value::String(out.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                    })
                    .unwrap_or(Value::Null)
            }
            "toString" => Value::String(s.to_string()),
            _ => Value::Null,
        });
    }

    // Array methods
    if let Some(arr) = receiver.as_array() {
        return Ok(match method {
            "includes" => {
                let target = args.first().unwrap_or(&Value::Null);
                Value::Bool(arr.iter().any(|item| loose_eq(item, target)))
            }
            "join" => {
                let sep = args
                    .first()
                    .map(value_to_string)
                    .unwrap_or_else(|| ",".to_string());
                let joined: Vec<String> = arr.iter().map(value_to_string).collect();
                Value::String(joined.join(&sep))
            }
            "slice" => {
                let len = arr.len() as i64;
                let raw_start = args.first().map(value_to_f64).unwrap_or(0.0) as i64;
                let raw_end = args.get(1).map(|v| value_to_f64(v) as i64).unwrap_or(len);
                let start = normalize_slice_idx(raw_start, len);
                let end = normalize_slice_idx(raw_end, len);
                if start >= end {
                    Value::Array(Vec::new())
                } else {
                    Value::Array(arr.get(start..end).unwrap_or(&[]).to_vec())
                }
            }
            "indexOf" => {
                let target = args.first().unwrap_or(&Value::Null);
                match arr.iter().position(|item| loose_eq(item, target)) {
                    Some(idx) => Value::Number(Number::from(idx as i64)),
                    None => Value::Number(Number::from(-1)),
                }
            }
            "at" => {
                let raw = args.first().map(value_to_f64).unwrap_or(0.0) as i64;
                let idx = if raw < 0 {
                    (arr.len() as i64) + raw
                } else {
                    raw
                };
                if idx >= 0 {
                    arr.get(idx as usize).cloned().unwrap_or(Value::Null)
                } else {
                    Value::Null
                }
            }
            "concat" => {
                let mut out = arr.clone();
                for arg in args {
                    if let Some(other) = arg.as_array() {
                        out.extend(other.iter().cloned());
                    } else {
                        out.push(arg.clone());
                    }
                }
                Value::Array(out)
            }
            "toString" => Value::String(value_to_string(receiver)),
            _ => Value::Null,
        });
    }

    // Number methods
    if let Some(num) = receiver.as_f64() {
        return Ok(match method {
            "toFixed" => {
                let digits = args
                    .first()
                    .map(|v| value_to_f64(v).clamp(0.0, 20.0) as usize)
                    .unwrap_or(0);
                Value::String(format!("{num:.digits$}"))
            }
            "toString" => Value::String(value_to_string(receiver)),
            _ => Value::Null,
        });
    }

    if method == "toString" {
        return Ok(Value::String(value_to_string(receiver)));
    }

    Ok(Value::Null)
}

fn eval_proxy_collection_method(method: &str, items: &[Value], args: &[Value]) -> Value {
    let wrap = |v: &Value| {
        let mut m = Map::new();
        m.insert("json".to_string(), v.clone());
        Value::Object(m)
    };
    match method {
        "first" => items.first().map(wrap).unwrap_or(Value::Null),
        "last" => items.last().map(wrap).unwrap_or(Value::Null),
        "all" => Value::Array(items.iter().map(wrap).collect()),
        "itemMatching" => {
            let idx = args.first().map(value_to_f64).unwrap_or(0.0);
            if idx < 0.0 {
                Value::Null
            } else {
                items.get(idx as usize).map(wrap).unwrap_or(Value::Null)
            }
        }
        _ => Value::Null,
    }
}

fn eval_math_method(method: &str, args: &[Value]) -> Value {
    match method {
        "round" => args
            .first()
            .map(|v| number_to_value(value_to_f64(v).round()))
            .unwrap_or(Value::Null),
        "floor" => args
            .first()
            .map(|v| number_to_value(value_to_f64(v).floor()))
            .unwrap_or(Value::Null),
        "ceil" => args
            .first()
            .map(|v| number_to_value(value_to_f64(v).ceil()))
            .unwrap_or(Value::Null),
        "abs" => args
            .first()
            .map(|v| number_to_value(value_to_f64(v).abs()))
            .unwrap_or(Value::Null),
        "min" => {
            if args.is_empty() {
                Value::Null
            } else {
                let m = args.iter().map(value_to_f64).fold(f64::INFINITY, f64::min);
                number_to_value(m)
            }
        }
        "max" => {
            if args.is_empty() {
                Value::Null
            } else {
                let m = args
                    .iter()
                    .map(value_to_f64)
                    .fold(f64::NEG_INFINITY, f64::max);
                number_to_value(m)
            }
        }
        _ => Value::Null,
    }
}

fn normalize_slice_idx(raw: i64, len: i64) -> usize {
    let resolved = if raw < 0 { len + raw } else { raw };
    resolved.clamp(0, len) as usize
}

// ============================================================================
// Value Conversion & Comparison Helpers (shared with conditions & nodes)
// ============================================================================

pub fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

pub fn value_to_f64(v: &Value) -> f64 {
    match v {
        Value::Number(n) => n.as_f64().unwrap_or(0.0),
        Value::Bool(true) => 1.0,
        Value::Bool(false) | Value::Null => 0.0,
        Value::String(s) => s.trim().parse::<f64>().unwrap_or(0.0),
        Value::Array(_) | Value::Object(_) => 0.0,
    }
}

pub fn value_to_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => serde_json::to_string(v).unwrap_or_default(),
    }
}

pub fn number_to_value(n: f64) -> Value {
    if !n.is_finite() {
        return Value::Null;
    }
    if n.fract() == 0.0 && n >= (i64::MIN as f64) && n <= (i64::MAX as f64) {
        let i = n as i64;
        if (i as f64) == n {
            return Value::Number(Number::from(i));
        }
    }
    Number::from_f64(n)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

pub fn strict_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(xf), Some(yf)) => xf == yf,
            _ => x == y,
        },
        _ => a == b,
    }
}

pub fn loose_eq(a: &Value, b: &Value) -> bool {
    if strict_eq(a, b) {
        return true;
    }
    match (a, b) {
        (Value::Number(n), Value::String(s)) | (Value::String(s), Value::Number(n)) => {
            match (n.as_f64(), s.trim().parse::<f64>().ok()) {
                (Some(nf), Some(sf)) => nf == sf,
                _ => false,
            }
        }
        (Value::Bool(b_val), Value::Number(n)) | (Value::Number(n), Value::Bool(b_val)) => {
            let bf = if *b_val { 1.0 } else { 0.0 };
            n.as_f64() == Some(bf)
        }
        (Value::Bool(b_val), Value::String(s)) | (Value::String(s), Value::Bool(b_val)) => {
            s.eq_ignore_ascii_case(&b_val.to_string())
        }
        _ => false,
    }
}

pub fn compare_values(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64()?.partial_cmp(&y.as_f64()?),
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        (Value::Number(x), Value::String(y)) => {
            let yf = y.trim().parse::<f64>().ok()?;
            x.as_f64()?.partial_cmp(&yf)
        }
        (Value::String(x), Value::Number(y)) => {
            let xf = x.trim().parse::<f64>().ok()?;
            xf.partial_cmp(&y.as_f64()?)
        }
        _ => None,
    }
}
