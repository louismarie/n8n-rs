use crate::error::EngineError;
use serde_json::{Map, Number, Value};
use std::cmp::Ordering;

const MAX_JMESPATH_DEPTH: usize = 64;
const MAX_JMESPATH_TOKENS: usize = 4096;

/// Evaluates a JMESPath expression against a JSON [`Value`].
///
/// Implements the standard JMESPath specification used by n8n's `$jmespath(data, expr)`:
/// - Identifiers (unquoted & double-quoted), raw string literals (`'...'`), JSON literals (`` `...` ``), `@`
/// - Sub-expressions (`a.b.c`), positive/negative indexing (`[0]`, `[-1]`), slices (`[start:stop:step]`)
/// - Wildcards (`[*]`, `*`), flatten (`[]`), filter projections (`[?price > `10`]`), pipes (`|`)
/// - Multi-select lists (`[a, b]`) and multi-select hashes (`{k: a, v: b}`)
/// - Logical & comparison operators (`||`, `&&`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`)
/// - Expression references (`&field`) and built-in functions (`length`, `sort`, `sort_by`, `keys`,
///   `values`, `join`, `contains`, `max`, `min`, `max_by`, `min_by`, `reverse`, `sum`, `avg`,
///   `abs`, `ceil`, `floor`, `to_string`, `to_number`, `to_array`, `type`, `starts_with`,
///   `ends_with`, `not_null`, `merge`, `map`).
pub fn evaluate_jmespath(data: &Value, query: &str) -> Result<Value, EngineError> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(EngineError::Expression("empty JMESPath expression".into()));
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser::new(&tokens);
    let ast = parser.parse_expr(0, 0)?;
    if parser.peek().is_some() {
        return Err(EngineError::Expression(format!(
            "unexpected trailing token in JMESPath expression: {:?}",
            parser.peek()
        )));
    }
    eval(&ast, data, 0)
}

// ============================================================================
// Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    QuotedIdent(String),
    RawString(String),
    JsonLiteral(Value),
    Number(i64),
    Current, // @
    Dot,     // .
    Star,    // *
    Pipe,    // |
    Or,      // ||
    And,     // &&
    Not,     // !
    Eq,      // ==
    Ne,      // !=
    Lt,      // <
    Le,      // <=
    Gt,      // >
    Ge,      // >=
    Flatten, // []
    Filter,  // [?
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    Colon,
    Amp, // &
}

fn tokenize(input: &str) -> Result<Vec<Tok>, EngineError> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < chars.len() {
        if tokens.len() >= MAX_JMESPATH_TOKENS {
            return Err(EngineError::Expression(
                "JMESPath token limit exceeded".into(),
            ));
        }
        let Some(&c) = chars.get(i) else {
            break;
        };
        if c.is_whitespace() {
            i += 1;
            continue;
        }

        match c {
            '@' => {
                tokens.push(Tok::Current);
                i += 1;
            }
            '.' => {
                tokens.push(Tok::Dot);
                i += 1;
            }
            '*' => {
                tokens.push(Tok::Star);
                i += 1;
            }
            ',' => {
                tokens.push(Tok::Comma);
                i += 1;
            }
            ':' => {
                tokens.push(Tok::Colon);
                i += 1;
            }
            '(' => {
                tokens.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Tok::RParen);
                i += 1;
            }
            '{' => {
                tokens.push(Tok::LBrace);
                i += 1;
            }
            '}' => {
                tokens.push(Tok::RBrace);
                i += 1;
            }
            ']' => {
                tokens.push(Tok::RBracket);
                i += 1;
            }
            '[' => match chars.get(i + 1) {
                Some(']') => {
                    tokens.push(Tok::Flatten);
                    i += 2;
                }
                Some('?') => {
                    tokens.push(Tok::Filter);
                    i += 2;
                }
                _ => {
                    tokens.push(Tok::LBracket);
                    i += 1;
                }
            },
            '|' => {
                if chars.get(i + 1) == Some(&'|') {
                    tokens.push(Tok::Or);
                    i += 2;
                } else {
                    tokens.push(Tok::Pipe);
                    i += 1;
                }
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    tokens.push(Tok::And);
                    i += 2;
                } else {
                    tokens.push(Tok::Amp);
                    i += 1;
                }
            }
            '!' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Tok::Ne);
                    i += 2;
                } else {
                    tokens.push(Tok::Not);
                    i += 1;
                }
            }
            '=' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Tok::Eq);
                    i += 2;
                } else {
                    return Err(EngineError::Expression(
                        "JMESPath syntax error: expected '=='".into(),
                    ));
                }
            }
            '<' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Tok::Le);
                    i += 2;
                } else {
                    tokens.push(Tok::Lt);
                    i += 1;
                }
            }
            '>' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Tok::Ge);
                    i += 2;
                } else {
                    tokens.push(Tok::Gt);
                    i += 1;
                }
            }
            '\'' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while let Some(&ch) = chars.get(i) {
                    if ch == '\\' {
                        if let Some(&next) = chars.get(i + 1) {
                            if next == '\'' || next == '\\' {
                                s.push(next);
                                i += 2;
                                continue;
                            }
                        }
                    }
                    if ch == '\'' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    s.push(ch);
                    i += 1;
                }
                if !closed {
                    return Err(EngineError::Expression(
                        "unterminated JMESPath raw string literal".into(),
                    ));
                }
                tokens.push(Tok::RawString(s));
            }
            '"' => {
                let start = i;
                i += 1;
                let mut closed = false;
                while let Some(&ch) = chars.get(i) {
                    if ch == '\\' {
                        i += 2;
                        continue;
                    }
                    if ch == '"' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(EngineError::Expression(
                        "unterminated JMESPath quoted identifier".into(),
                    ));
                }
                let raw: String = chars.get(start..i).unwrap_or(&[]).iter().collect();
                let parsed: String = serde_json::from_str(&raw).map_err(|e| {
                    EngineError::Expression(format!("invalid JMESPath quoted identifier: {e}"))
                })?;
                tokens.push(Tok::QuotedIdent(parsed));
            }
            '`' => {
                i += 1;
                let mut buf = String::new();
                let mut closed = false;
                while let Some(&ch) = chars.get(i) {
                    if ch == '\\' && chars.get(i + 1) == Some(&'`') {
                        buf.push('`');
                        i += 2;
                        continue;
                    }
                    if ch == '`' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    buf.push(ch);
                    i += 1;
                }
                if !closed {
                    return Err(EngineError::Expression(
                        "unterminated JMESPath JSON literal".into(),
                    ));
                }
                let trimmed_lit = buf.trim();
                let val = serde_json::from_str::<Value>(trimmed_lit)
                    .unwrap_or_else(|_| Value::String(trimmed_lit.to_string()));
                tokens.push(Tok::JsonLiteral(val));
            }
            '-' | '0'..='9' => {
                let start = i;
                if c == '-' {
                    i += 1;
                    if !chars.get(i).is_some_and(char::is_ascii_digit) {
                        return Err(EngineError::Expression(
                            "unexpected '-' in JMESPath expression".into(),
                        ));
                    }
                }
                while chars.get(i).is_some_and(char::is_ascii_digit) {
                    i += 1;
                }
                let raw: String = chars.get(start..i).unwrap_or(&[]).iter().collect();
                let n = raw.parse::<i64>().map_err(|_| {
                    EngineError::Expression(format!("invalid JMESPath integer '{raw}'"))
                })?;
                tokens.push(Tok::Number(n));
            }
            ch if ch.is_ascii_alphabetic() || ch == '_' => {
                let start = i;
                i += 1;
                while chars
                    .get(i)
                    .is_some_and(|x| x.is_ascii_alphanumeric() || *x == '_')
                {
                    i += 1;
                }
                let ident: String = chars.get(start..i).unwrap_or(&[]).iter().collect();
                tokens.push(Tok::Ident(ident));
            }
            other => {
                return Err(EngineError::Expression(format!(
                    "unexpected character '{other}' in JMESPath expression"
                )));
            }
        }
    }

    Ok(tokens)
}

// ============================================================================
// AST & Pratt Parser
// ============================================================================

#[derive(Debug, Clone)]
enum JExpr {
    Identity,
    Field(String),
    Literal(Value),
    SubExpr {
        lhs: Box<JExpr>,
        rhs: Box<JExpr>,
    },
    Index {
        lhs: Box<JExpr>,
        index: i64,
    },
    Slice {
        lhs: Box<JExpr>,
        start: Option<i64>,
        stop: Option<i64>,
        step: Option<i64>,
    },
    ListWildcard(Box<JExpr>),
    ObjectWildcard(Box<JExpr>),
    Flatten(Box<JExpr>),
    Filter {
        lhs: Box<JExpr>,
        cond: Box<JExpr>,
    },
    Projection {
        lhs: Box<JExpr>,
        rhs: Box<JExpr>,
    },
    Pipe {
        lhs: Box<JExpr>,
        rhs: Box<JExpr>,
    },
    Or {
        lhs: Box<JExpr>,
        rhs: Box<JExpr>,
    },
    And {
        lhs: Box<JExpr>,
        rhs: Box<JExpr>,
    },
    Not(Box<JExpr>),
    Compare {
        op: CmpOp,
        lhs: Box<JExpr>,
        rhs: Box<JExpr>,
    },
    MultiSelectList(Vec<JExpr>),
    MultiSelectHash(Vec<(String, JExpr)>),
    Function {
        name: String,
        args: Vec<JExpr>,
    },
    ExpRef(Box<JExpr>),
}

#[derive(Debug, Clone, Copy)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

const BP_PIPE: u8 = 1;
const BP_OR: u8 = 2;
const BP_AND: u8 = 3;
const BP_CMP: u8 = 5;
const BP_FLATTEN: u8 = 9;
const BP_PROJECTION_STOP: u8 = 10;
const BP_STAR: u8 = 20;
const BP_FILTER: u8 = 21;
const BP_DOT: u8 = 40;
const BP_NOT: u8 = 45;
const BP_LBRACKET: u8 = 55;

fn binding_power(tok: Option<&Tok>) -> u8 {
    match tok {
        Some(Tok::Pipe) => BP_PIPE,
        Some(Tok::Or) => BP_OR,
        Some(Tok::And) => BP_AND,
        Some(Tok::Eq | Tok::Ne | Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge) => BP_CMP,
        Some(Tok::Flatten) => BP_FLATTEN,
        Some(Tok::Star) => BP_STAR,
        Some(Tok::Filter) => BP_FILTER,
        Some(Tok::Dot) => BP_DOT,
        Some(Tok::Not) => BP_NOT,
        Some(Tok::LBracket) => BP_LBRACKET,
        _ => 0,
    }
}

struct Parser<'a> {
    tokens: &'a [Tok],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Tok]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<&Tok> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &Tok) -> Result<(), EngineError> {
        match self.advance() {
            Some(tok) if tok == expected => Ok(()),
            Some(other) => Err(EngineError::Expression(format!(
                "JMESPath expected {expected:?}, found {other:?}"
            ))),
            None => Err(EngineError::Expression(format!(
                "JMESPath expected {expected:?}, reached end of input"
            ))),
        }
    }

    fn parse_expr(&mut self, rbp: u8, depth: usize) -> Result<JExpr, EngineError> {
        if depth > MAX_JMESPATH_DEPTH {
            return Err(EngineError::Expression(
                "JMESPath nesting depth limit exceeded".into(),
            ));
        }
        let mut left = self.nud(depth + 1)?;
        while rbp < binding_power(self.peek()) {
            left = self.led(left, depth + 1)?;
        }
        Ok(left)
    }

    fn nud(&mut self, depth: usize) -> Result<JExpr, EngineError> {
        let tok = self.advance().cloned().ok_or_else(|| {
            EngineError::Expression("unexpected end of JMESPath expression".into())
        })?;

        match tok {
            Tok::Ident(name) => {
                if self.peek() == Some(&Tok::LParen) {
                    self.parse_function_call(name, depth)
                } else {
                    Ok(JExpr::Field(name))
                }
            }
            Tok::QuotedIdent(name) => Ok(JExpr::Field(name)),
            Tok::RawString(s) => Ok(JExpr::Literal(Value::String(s))),
            Tok::JsonLiteral(v) => Ok(JExpr::Literal(v)),
            Tok::Current => Ok(JExpr::Identity),
            Tok::Not => {
                let inner = self.parse_expr(BP_NOT, depth + 1)?;
                Ok(JExpr::Not(Box::new(inner)))
            }
            Tok::Amp => {
                let inner = self.parse_expr(2, depth + 1)?;
                Ok(JExpr::ExpRef(Box::new(inner)))
            }
            Tok::LParen => {
                let inner = self.parse_expr(0, depth + 1)?;
                self.expect(&Tok::RParen)?;
                Ok(inner)
            }
            Tok::Star => {
                let rhs = self.parse_projection_rhs(BP_STAR, depth + 1)?;
                Ok(JExpr::Projection {
                    lhs: Box::new(JExpr::ObjectWildcard(Box::new(JExpr::Identity))),
                    rhs: Box::new(rhs),
                })
            }
            Tok::Flatten => {
                let rhs = self.parse_projection_rhs(BP_FLATTEN, depth + 1)?;
                Ok(JExpr::Projection {
                    lhs: Box::new(JExpr::Flatten(Box::new(JExpr::Identity))),
                    rhs: Box::new(rhs),
                })
            }
            Tok::Filter => self.parse_filter(JExpr::Identity, depth + 1),
            Tok::LBracket => self.parse_nud_bracket(depth + 1),
            Tok::LBrace => self.parse_multi_select_hash(depth + 1),
            other => Err(EngineError::Expression(format!(
                "unexpected token {other:?} in JMESPath expression"
            ))),
        }
    }

    fn led(&mut self, left: JExpr, depth: usize) -> Result<JExpr, EngineError> {
        let tok = self.advance().cloned().ok_or_else(|| {
            EngineError::Expression("unexpected end of JMESPath expression".into())
        })?;

        match tok {
            Tok::Dot => {
                if self.peek() == Some(&Tok::Star) {
                    self.advance();
                    let rhs = self.parse_projection_rhs(BP_STAR, depth + 1)?;
                    Ok(JExpr::Projection {
                        lhs: Box::new(JExpr::ObjectWildcard(Box::new(left))),
                        rhs: Box::new(rhs),
                    })
                } else {
                    let rhs = self.parse_dot_rhs(BP_DOT, depth + 1)?;
                    Ok(JExpr::SubExpr {
                        lhs: Box::new(left),
                        rhs: Box::new(rhs),
                    })
                }
            }
            Tok::Pipe => {
                let rhs = self.parse_expr(BP_PIPE, depth + 1)?;
                Ok(JExpr::Pipe {
                    lhs: Box::new(left),
                    rhs: Box::new(rhs),
                })
            }
            Tok::Or => {
                let rhs = self.parse_expr(BP_OR, depth + 1)?;
                Ok(JExpr::Or {
                    lhs: Box::new(left),
                    rhs: Box::new(rhs),
                })
            }
            Tok::And => {
                let rhs = self.parse_expr(BP_AND, depth + 1)?;
                Ok(JExpr::And {
                    lhs: Box::new(left),
                    rhs: Box::new(rhs),
                })
            }
            Tok::Eq | Tok::Ne | Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge => {
                let op = match tok {
                    Tok::Eq => CmpOp::Eq,
                    Tok::Ne => CmpOp::Ne,
                    Tok::Lt => CmpOp::Lt,
                    Tok::Le => CmpOp::Le,
                    Tok::Gt => CmpOp::Gt,
                    Tok::Ge => CmpOp::Ge,
                    _ => CmpOp::Eq,
                };
                let rhs = self.parse_expr(BP_CMP, depth + 1)?;
                Ok(JExpr::Compare {
                    op,
                    lhs: Box::new(left),
                    rhs: Box::new(rhs),
                })
            }
            Tok::Flatten => {
                let rhs = self.parse_projection_rhs(BP_FLATTEN, depth + 1)?;
                Ok(JExpr::Projection {
                    lhs: Box::new(JExpr::Flatten(Box::new(left))),
                    rhs: Box::new(rhs),
                })
            }
            Tok::Filter => self.parse_filter(left, depth + 1),
            Tok::LBracket => self.parse_led_bracket(left, depth + 1),
            other => Err(EngineError::Expression(format!(
                "unexpected infix token {other:?} in JMESPath"
            ))),
        }
    }

    fn parse_function_call(&mut self, name: String, depth: usize) -> Result<JExpr, EngineError> {
        self.expect(&Tok::LParen)?;
        let mut args = Vec::new();
        if self.peek() != Some(&Tok::RParen) {
            loop {
                args.push(self.parse_expr(0, depth + 1)?);
                if self.peek() == Some(&Tok::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
        }
        self.expect(&Tok::RParen)?;
        Ok(JExpr::Function { name, args })
    }

    fn parse_filter(&mut self, left: JExpr, depth: usize) -> Result<JExpr, EngineError> {
        let cond = self.parse_expr(0, depth + 1)?;
        self.expect(&Tok::RBracket)?;
        let rhs = self.parse_projection_rhs(BP_FILTER, depth + 1)?;
        Ok(JExpr::Projection {
            lhs: Box::new(JExpr::Filter {
                lhs: Box::new(left),
                cond: Box::new(cond),
            }),
            rhs: Box::new(rhs),
        })
    }

    fn parse_nud_bracket(&mut self, depth: usize) -> Result<JExpr, EngineError> {
        if self.peek() == Some(&Tok::Star) {
            self.advance();
            self.expect(&Tok::RBracket)?;
            let rhs = self.parse_projection_rhs(BP_STAR, depth + 1)?;
            return Ok(JExpr::Projection {
                lhs: Box::new(JExpr::ListWildcard(Box::new(JExpr::Identity))),
                rhs: Box::new(rhs),
            });
        }
        if matches!(self.peek(), Some(Tok::Number(_) | Tok::Colon)) {
            return self.parse_index_or_slice(JExpr::Identity, depth + 1);
        }
        // Multi-select list `[expr1, expr2]`
        let mut items = Vec::new();
        if self.peek() == Some(&Tok::RBracket) {
            return Err(EngineError::Expression(
                "empty multi-select list in JMESPath".into(),
            ));
        }
        loop {
            items.push(self.parse_expr(0, depth + 1)?);
            if self.peek() == Some(&Tok::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(&Tok::RBracket)?;
        Ok(JExpr::MultiSelectList(items))
    }

    fn parse_led_bracket(&mut self, left: JExpr, depth: usize) -> Result<JExpr, EngineError> {
        if self.peek() == Some(&Tok::Star) {
            self.advance();
            self.expect(&Tok::RBracket)?;
            let rhs = self.parse_projection_rhs(BP_STAR, depth + 1)?;
            return Ok(JExpr::Projection {
                lhs: Box::new(JExpr::ListWildcard(Box::new(left))),
                rhs: Box::new(rhs),
            });
        }
        self.parse_index_or_slice(left, depth + 1)
    }

    fn parse_index_or_slice(&mut self, left: JExpr, depth: usize) -> Result<JExpr, EngineError> {
        let mut parts: [Option<i64>; 3] = [None, None, None];
        let mut colons = 0usize;

        while self.peek() != Some(&Tok::RBracket) {
            match self.peek() {
                Some(Tok::Colon) => {
                    self.advance();
                    colons += 1;
                    if colons > 2 {
                        return Err(EngineError::Expression(
                            "too many ':' in JMESPath slice expression".into(),
                        ));
                    }
                }
                Some(Tok::Number(n)) => {
                    let val = *n;
                    self.advance();
                    if let Some(slot) = parts.get_mut(colons) {
                        *slot = Some(val);
                    }
                }
                other => {
                    return Err(EngineError::Expression(format!(
                        "unexpected token {other:?} inside JMESPath index/slice"
                    )));
                }
            }
        }
        self.expect(&Tok::RBracket)?;

        if colons == 0 {
            let idx = parts[0].ok_or_else(|| {
                EngineError::Expression("missing index inside JMESPath brackets".into())
            })?;
            Ok(JExpr::Index {
                lhs: Box::new(left),
                index: idx,
            })
        } else {
            let slice = JExpr::Slice {
                lhs: Box::new(left),
                start: parts[0],
                stop: parts[1],
                step: parts[2],
            };
            let rhs = self.parse_projection_rhs(BP_STAR, depth + 1)?;
            Ok(JExpr::Projection {
                lhs: Box::new(slice),
                rhs: Box::new(rhs),
            })
        }
    }

    fn parse_multi_select_hash(&mut self, depth: usize) -> Result<JExpr, EngineError> {
        let mut pairs = Vec::new();
        if self.peek() == Some(&Tok::RBrace) {
            return Err(EngineError::Expression(
                "empty multi-select hash in JMESPath".into(),
            ));
        }
        loop {
            let key = match self.advance().cloned() {
                Some(Tok::Ident(k)) | Some(Tok::QuotedIdent(k)) => k,
                other => {
                    return Err(EngineError::Expression(format!(
                        "expected key in JMESPath multi-select hash, found {other:?}"
                    )));
                }
            };
            self.expect(&Tok::Colon)?;
            let val = self.parse_expr(0, depth + 1)?;
            pairs.push((key, val));
            if self.peek() == Some(&Tok::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(&Tok::RBrace)?;
        Ok(JExpr::MultiSelectHash(pairs))
    }

    fn parse_dot_rhs(&mut self, rbp: u8, depth: usize) -> Result<JExpr, EngineError> {
        match self.peek() {
            Some(Tok::Ident(_) | Tok::QuotedIdent(_) | Tok::LBrace | Tok::LBracket) => {
                self.parse_expr(rbp, depth + 1)
            }
            Some(Tok::Star) => {
                self.advance();
                let rhs = self.parse_projection_rhs(BP_STAR, depth + 1)?;
                Ok(JExpr::Projection {
                    lhs: Box::new(JExpr::ObjectWildcard(Box::new(JExpr::Identity))),
                    rhs: Box::new(rhs),
                })
            }
            other => Err(EngineError::Expression(format!(
                "expected identifier or multi-select after '.' in JMESPath, found {other:?}"
            ))),
        }
    }

    fn parse_projection_rhs(&mut self, rbp: u8, depth: usize) -> Result<JExpr, EngineError> {
        if binding_power(self.peek()) < BP_PROJECTION_STOP {
            return Ok(JExpr::Identity);
        }
        match self.peek() {
            Some(Tok::Dot) => {
                self.advance();
                self.parse_dot_rhs(rbp, depth + 1)
            }
            Some(Tok::LBracket | Tok::Filter) => self.parse_expr(rbp, depth + 1),
            _ => Ok(JExpr::Identity),
        }
    }
}

// ============================================================================
// Evaluator
// ============================================================================

fn eval(expr: &JExpr, current: &Value, depth: usize) -> Result<Value, EngineError> {
    if depth > MAX_JMESPATH_DEPTH {
        return Err(EngineError::Expression(
            "JMESPath evaluation depth limit exceeded".into(),
        ));
    }

    match expr {
        JExpr::Identity => Ok(current.clone()),
        JExpr::Literal(v) => Ok(v.clone()),
        JExpr::Field(name) => Ok(current
            .as_object()
            .and_then(|m| m.get(name))
            .cloned()
            .unwrap_or(Value::Null)),
        JExpr::SubExpr { lhs, rhs } => {
            let lv = eval(lhs, current, depth + 1)?;
            if lv.is_null() {
                return Ok(Value::Null);
            }
            eval(rhs, &lv, depth + 1)
        }
        JExpr::Index { lhs, index } => {
            let lv = eval(lhs, current, depth + 1)?;
            let Some(arr) = lv.as_array() else {
                return Ok(Value::Null);
            };
            let len = arr.len() as i64;
            let resolved = if *index < 0 { len + *index } else { *index };
            if resolved < 0 || resolved >= len {
                Ok(Value::Null)
            } else {
                Ok(arr.get(resolved as usize).cloned().unwrap_or(Value::Null))
            }
        }
        JExpr::Slice {
            lhs,
            start,
            stop,
            step,
        } => {
            let lv = eval(lhs, current, depth + 1)?;
            let Some(arr) = lv.as_array() else {
                return Ok(Value::Null);
            };
            let st = step.unwrap_or(1);
            if st == 0 {
                return Err(EngineError::Expression(
                    "JMESPath slice step cannot be 0".into(),
                ));
            }
            Ok(Value::Array(apply_slice(arr, *start, *stop, st)))
        }
        JExpr::ListWildcard(lhs) => {
            let lv = eval(lhs, current, depth + 1)?;
            match lv {
                Value::Array(arr) => Ok(Value::Array(arr)),
                _ => Ok(Value::Null),
            }
        }
        JExpr::ObjectWildcard(lhs) => {
            let lv = eval(lhs, current, depth + 1)?;
            match lv {
                Value::Object(map) => Ok(Value::Array(map.into_values().collect())),
                _ => Ok(Value::Null),
            }
        }
        JExpr::Flatten(lhs) => {
            let lv = eval(lhs, current, depth + 1)?;
            let Some(arr) = lv.as_array() else {
                return Ok(Value::Null);
            };
            let mut out = Vec::new();
            for elem in arr {
                if let Some(sub) = elem.as_array() {
                    out.extend(sub.iter().cloned());
                } else {
                    out.push(elem.clone());
                }
            }
            Ok(Value::Array(out))
        }
        JExpr::Filter { lhs, cond } => {
            let lv = eval(lhs, current, depth + 1)?;
            let Some(arr) = lv.as_array() else {
                return Ok(Value::Null);
            };
            let mut out = Vec::new();
            for elem in arr {
                let cv = eval(cond, elem, depth + 1)?;
                if jmespath_is_truthy(&cv) {
                    out.push(elem.clone());
                }
            }
            Ok(Value::Array(out))
        }
        JExpr::Projection { lhs, rhs } => {
            let lv = eval(lhs, current, depth + 1)?;
            let Some(arr) = lv.as_array() else {
                return Ok(Value::Null);
            };
            if matches!(rhs.as_ref(), JExpr::Identity) {
                return Ok(Value::Array(arr.clone()));
            }
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                let projected = eval(rhs, elem, depth + 1)?;
                if !projected.is_null() {
                    out.push(projected);
                }
            }
            Ok(Value::Array(out))
        }
        JExpr::Pipe { lhs, rhs } => {
            let lv = eval(lhs, current, depth + 1)?;
            eval(rhs, &lv, depth + 1)
        }
        JExpr::Or { lhs, rhs } => {
            let lv = eval(lhs, current, depth + 1)?;
            if jmespath_is_truthy(&lv) {
                Ok(lv)
            } else {
                eval(rhs, current, depth + 1)
            }
        }
        JExpr::And { lhs, rhs } => {
            let lv = eval(lhs, current, depth + 1)?;
            if !jmespath_is_truthy(&lv) {
                Ok(lv)
            } else {
                eval(rhs, current, depth + 1)
            }
        }
        JExpr::Not(inner) => {
            let v = eval(inner, current, depth + 1)?;
            Ok(Value::Bool(!jmespath_is_truthy(&v)))
        }
        JExpr::Compare { op, lhs, rhs } => {
            let lv = eval(lhs, current, depth + 1)?;
            let rv = eval(rhs, current, depth + 1)?;
            Ok(eval_compare(*op, &lv, &rv))
        }
        JExpr::MultiSelectList(exprs) => {
            if current.is_null() {
                return Ok(Value::Null);
            }
            let mut out = Vec::with_capacity(exprs.len());
            for e in exprs {
                out.push(eval(e, current, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        JExpr::MultiSelectHash(pairs) => {
            if current.is_null() {
                return Ok(Value::Null);
            }
            let mut map = Map::new();
            for (k, e) in pairs {
                map.insert(k.clone(), eval(e, current, depth + 1)?);
            }
            Ok(Value::Object(map))
        }
        JExpr::Function { name, args } => eval_function(name, args, current, depth + 1),
        JExpr::ExpRef(_) => Err(EngineError::Expression(
            "JMESPath expression reference '&...' can only be passed as a function argument".into(),
        )),
    }
}

fn apply_slice(arr: &[Value], start: Option<i64>, stop: Option<i64>, step: i64) -> Vec<Value> {
    let len = arr.len() as i64;
    if len == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    if step > 0 {
        let mut s = start.unwrap_or(0);
        let mut e = stop.unwrap_or(len);
        if s < 0 {
            s = (len + s).max(0);
        } else if s > len {
            s = len;
        }
        if e < 0 {
            e = (len + e).max(0);
        } else if e > len {
            e = len;
        }
        let mut idx = s;
        while idx < e {
            if let Some(v) = arr.get(idx as usize) {
                out.push(v.clone());
            }
            idx = idx.saturating_add(step);
        }
    } else {
        let mut s = start.unwrap_or(len - 1);
        let mut e = stop.unwrap_or(-1);
        if s < 0 {
            s = (len + s).max(-1);
        } else if s >= len {
            s = len - 1;
        }
        if stop.is_some() {
            if e < 0 {
                e = (len + e).max(-1);
            } else if e >= len {
                e = len - 1;
            }
        }
        let mut idx = s;
        while idx > e {
            if idx >= 0 {
                if let Some(v) = arr.get(idx as usize) {
                    out.push(v.clone());
                }
            }
            idx = idx.saturating_add(step);
        }
    }
    out
}

fn jmespath_is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Number(_) => true, // Per JMESPath spec, all numbers including 0 are truthy!
    }
}

fn jmespath_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(xf), Some(yf)) => xf == yf,
            _ => x == y,
        },
        (Value::Array(xa), Value::Array(ya)) => {
            xa.len() == ya.len() && xa.iter().zip(ya.iter()).all(|(x, y)| jmespath_eq(x, y))
        }
        (Value::Object(xm), Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| jmespath_eq(xv, yv)))
        }
        _ => a == b,
    }
}

fn eval_compare(op: CmpOp, lv: &Value, rv: &Value) -> Value {
    match op {
        CmpOp::Eq => Value::Bool(jmespath_eq(lv, rv)),
        CmpOp::Ne => Value::Bool(!jmespath_eq(lv, rv)),
        CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
            let (Some(lf), Some(rf)) = (lv.as_f64(), rv.as_f64()) else {
                return Value::Null;
            };
            let Some(ord) = lf.partial_cmp(&rf) else {
                return Value::Null;
            };
            let res = match op {
                CmpOp::Lt => ord == Ordering::Less,
                CmpOp::Le => matches!(ord, Ordering::Less | Ordering::Equal),
                CmpOp::Gt => ord == Ordering::Greater,
                CmpOp::Ge => matches!(ord, Ordering::Greater | Ordering::Equal),
                _ => false,
            };
            Value::Bool(res)
        }
    }
}

fn eval_function(
    name: &str,
    arg_exprs: &[JExpr],
    current: &Value,
    depth: usize,
) -> Result<Value, EngineError> {
    match name {
        "sort_by" => {
            if arg_exprs.len() != 2 {
                return Err(EngineError::Expression(
                    "JMESPath sort_by() requires 2 arguments".into(),
                ));
            }
            let target = eval(
                arg_exprs
                    .first()
                    .ok_or_else(|| EngineError::Expression("missing arg".into()))?,
                current,
                depth + 1,
            )?;
            let key_expr = match arg_exprs.get(1) {
                Some(JExpr::ExpRef(inner)) => inner.as_ref(),
                _ => {
                    return Err(EngineError::Expression(
                        "JMESPath sort_by() second argument must be &expression".into(),
                    ))
                }
            };
            let Some(arr) = target.as_array() else {
                return Ok(Value::Null);
            };
            let mut keyed: Vec<(Value, Value)> = Vec::with_capacity(arr.len());
            for elem in arr {
                let k = eval(key_expr, elem, depth + 1)?;
                keyed.push((k, elem.clone()));
            }
            keyed.sort_by(|(a, _), (b, _)| compare_sortable(a, b));
            return Ok(Value::Array(keyed.into_iter().map(|(_, v)| v).collect()));
        }
        "max_by" | "min_by" => {
            if arg_exprs.len() != 2 {
                return Err(EngineError::Expression(format!(
                    "JMESPath {name}() requires 2 arguments"
                )));
            }
            let target = eval(
                arg_exprs
                    .first()
                    .ok_or_else(|| EngineError::Expression("missing arg".into()))?,
                current,
                depth + 1,
            )?;
            let key_expr = match arg_exprs.get(1) {
                Some(JExpr::ExpRef(inner)) => inner.as_ref(),
                _ => {
                    return Err(EngineError::Expression(format!(
                        "JMESPath {name}() second argument must be &expression"
                    )))
                }
            };
            let Some(arr) = target.as_array() else {
                return Ok(Value::Null);
            };
            let mut best: Option<(Value, Value)> = None;
            for elem in arr {
                let k = eval(key_expr, elem, depth + 1)?;
                let replace = match &best {
                    None => true,
                    Some((bk, _)) => {
                        let ord = compare_sortable(&k, bk);
                        if name == "max_by" {
                            ord == Ordering::Greater
                        } else {
                            ord == Ordering::Less
                        }
                    }
                };
                if replace {
                    best = Some((k, elem.clone()));
                }
            }
            return Ok(best.map(|(_, v)| v).unwrap_or(Value::Null));
        }
        "map" => {
            if arg_exprs.len() != 2 {
                return Err(EngineError::Expression(
                    "JMESPath map() requires 2 arguments".into(),
                ));
            }
            let mapper = match arg_exprs.first() {
                Some(JExpr::ExpRef(inner)) => inner.as_ref(),
                _ => {
                    return Err(EngineError::Expression(
                        "JMESPath map() first argument must be &expression".into(),
                    ))
                }
            };
            let target = eval(
                arg_exprs
                    .get(1)
                    .ok_or_else(|| EngineError::Expression("missing arg".into()))?,
                current,
                depth + 1,
            )?;
            let Some(arr) = target.as_array() else {
                return Ok(Value::Null);
            };
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                out.push(eval(mapper, elem, depth + 1)?);
            }
            return Ok(Value::Array(out));
        }
        _ => {}
    }

    let mut args = Vec::with_capacity(arg_exprs.len());
    for a in arg_exprs {
        args.push(eval(a, current, depth + 1)?);
    }

    match name {
        "length" => {
            let Some(v) = args.first() else {
                return Err(EngineError::Expression(
                    "JMESPath length() requires 1 argument".into(),
                ));
            };
            let len = match v {
                Value::String(s) => s.chars().count(),
                Value::Array(a) => a.len(),
                Value::Object(m) => m.len(),
                _ => return Ok(Value::Null),
            };
            Ok(Value::Number(Number::from(len as u64)))
        }
        "sort" => {
            let Some(arr) = args.first().and_then(Value::as_array) else {
                return Ok(Value::Null);
            };
            let mut sorted = arr.clone();
            sorted.sort_by(compare_sortable);
            Ok(Value::Array(sorted))
        }
        "reverse" => {
            let Some(v) = args.first() else {
                return Ok(Value::Null);
            };
            match v {
                Value::Array(arr) => {
                    let mut out = arr.clone();
                    out.reverse();
                    Ok(Value::Array(out))
                }
                Value::String(s) => Ok(Value::String(s.chars().rev().collect())),
                _ => Ok(Value::Null),
            }
        }
        "keys" => {
            let Some(map) = args.first().and_then(Value::as_object) else {
                return Ok(Value::Null);
            };
            Ok(Value::Array(
                map.keys().map(|k| Value::String(k.clone())).collect(),
            ))
        }
        "values" => {
            let Some(map) = args.first().and_then(Value::as_object) else {
                return Ok(Value::Null);
            };
            Ok(Value::Array(map.values().cloned().collect()))
        }
        "join" => {
            if args.len() != 2 {
                return Err(EngineError::Expression(
                    "JMESPath join() requires 2 arguments (glue, array)".into(),
                ));
            }
            let Some(glue) = args.first().and_then(Value::as_str) else {
                return Ok(Value::Null);
            };
            let Some(arr) = args.get(1).and_then(Value::as_array) else {
                return Ok(Value::Null);
            };
            let mut parts = Vec::with_capacity(arr.len());
            for elem in arr {
                let Some(s) = elem.as_str() else {
                    return Ok(Value::Null);
                };
                parts.push(s);
            }
            Ok(Value::String(parts.join(glue)))
        }
        "contains" => {
            if args.len() != 2 {
                return Err(EngineError::Expression(
                    "JMESPath contains() requires 2 arguments".into(),
                ));
            }
            let subject = args.first().unwrap_or(&Value::Null);
            let search = args.get(1).unwrap_or(&Value::Null);
            let found = match subject {
                Value::Array(arr) => arr.iter().any(|el| jmespath_eq(el, search)),
                Value::String(s) => search.as_str().is_some_and(|needle| s.contains(needle)),
                _ => return Ok(Value::Null),
            };
            Ok(Value::Bool(found))
        }
        "max" | "min" => {
            let Some(arr) = args.first().and_then(Value::as_array) else {
                return Ok(Value::Null);
            };
            if arr.is_empty() {
                return Ok(Value::Null);
            }
            let mut best = arr.first().cloned().unwrap_or(Value::Null);
            for item in arr.iter().skip(1) {
                let ord = compare_sortable(item, &best);
                if (name == "max" && ord == Ordering::Greater)
                    || (name == "min" && ord == Ordering::Less)
                {
                    best = item.clone();
                }
            }
            Ok(best)
        }
        "sum" | "avg" => {
            let Some(arr) = args.first().and_then(Value::as_array) else {
                return Ok(Value::Null);
            };
            if arr.is_empty() {
                return Ok(if name == "sum" {
                    Value::Number(Number::from(0))
                } else {
                    Value::Null
                });
            }
            let mut total = 0.0f64;
            for item in arr {
                let Some(n) = item.as_f64() else {
                    return Ok(Value::Null);
                };
                total += n;
            }
            let out = if name == "avg" {
                total / (arr.len() as f64)
            } else {
                total
            };
            Ok(f64_to_json(out))
        }
        "abs" => Ok(args
            .first()
            .and_then(Value::as_f64)
            .map(|n| f64_to_json(n.abs()))
            .unwrap_or(Value::Null)),
        "ceil" => Ok(args
            .first()
            .and_then(Value::as_f64)
            .map(|n| f64_to_json(n.ceil()))
            .unwrap_or(Value::Null)),
        "floor" => Ok(args
            .first()
            .and_then(Value::as_f64)
            .map(|n| f64_to_json(n.floor()))
            .unwrap_or(Value::Null)),
        "to_string" => {
            let v = args.first().unwrap_or(&Value::Null);
            match v {
                Value::String(s) => Ok(Value::String(s.clone())),
                other => Ok(Value::String(
                    serde_json::to_string(other).unwrap_or_default(),
                )),
            }
        }
        "to_number" => {
            let v = args.first().unwrap_or(&Value::Null);
            match v {
                Value::Number(_) => Ok(v.clone()),
                Value::String(s) => Ok(s
                    .trim()
                    .parse::<f64>()
                    .map(f64_to_json)
                    .unwrap_or(Value::Null)),
                _ => Ok(Value::Null),
            }
        }
        "to_array" => {
            let v = args.first().unwrap_or(&Value::Null);
            match v {
                Value::Array(_) => Ok(v.clone()),
                other => Ok(Value::Array(vec![other.clone()])),
            }
        }
        "type" => {
            let v = args.first().unwrap_or(&Value::Null);
            let t = match v {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            Ok(Value::String(t.to_string()))
        }
        "starts_with" => {
            let (Some(s), Some(p)) = (
                args.first().and_then(Value::as_str),
                args.get(1).and_then(Value::as_str),
            ) else {
                return Ok(Value::Null);
            };
            Ok(Value::Bool(s.starts_with(p)))
        }
        "ends_with" => {
            let (Some(s), Some(p)) = (
                args.first().and_then(Value::as_str),
                args.get(1).and_then(Value::as_str),
            ) else {
                return Ok(Value::Null);
            };
            Ok(Value::Bool(s.ends_with(p)))
        }
        "not_null" => {
            for a in args {
                if !a.is_null() {
                    return Ok(a);
                }
            }
            Ok(Value::Null)
        }
        "merge" => {
            let mut out = Map::new();
            for a in args {
                if let Some(m) = a.as_object() {
                    for (k, v) in m {
                        out.insert(k.clone(), v.clone());
                    }
                }
            }
            Ok(Value::Object(out))
        }
        unknown => Err(EngineError::Expression(format!(
            "unknown JMESPath function '{unknown}'"
        ))),
    }
}

fn compare_sortable(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(xf), Some(yf)) => xf.partial_cmp(&yf).unwrap_or(Ordering::Equal),
            _ => Ordering::Equal,
        },
        (Value::String(x), Value::String(y)) => x.cmp(y),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        _ => serde_json::to_string(a)
            .unwrap_or_default()
            .cmp(&serde_json::to_string(b).unwrap_or_default()),
    }
}

fn f64_to_json(n: f64) -> Value {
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
