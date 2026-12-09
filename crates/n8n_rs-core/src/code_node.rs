use crate::error::EngineError;
use crate::workflow::{unwrap_n8n_item, WorkflowNode};
use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;

/// Default instruction budget per Code node invocation to prevent infinite loops.
pub const DEFAULT_CODE_MAX_INSTRUCTIONS: usize = 100_000;
/// Hard cap on any single JS string allocation inside the Code sandbox (1 MiB).
pub const DEFAULT_CODE_MAX_STRING_BYTES: usize = 1024 * 1024;
/// Hard cumulative string/buffer allocation cap per Code node invocation (4 MiB).
pub const DEFAULT_CODE_MAX_ALLOC_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARRAY_LEN: usize = 100_000;
const MAX_REGEX_SIZE_BYTES: usize = 256 * 1024;
const MAX_PARSE_DEPTH: usize = 64;
const MAX_CALL_DEPTH: usize = 64;

fn is_forbidden_proto_key(key: &str) -> bool {
    matches!(key, "__proto__" | "prototype" | "constructor")
}

/// Executes an `n8n-nodes-base.code` (or legacy `function` / `functionItem`) node
/// inside a deterministic, pure-Rust sandboxed JavaScript interpreter.
pub fn execute_code_node(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    max_items: usize,
    max_instructions: usize,
) -> Result<Vec<Value>, EngineError> {
    let params = &node.parameters;
    let code = params
        .get("jsCode")
        .or_else(|| params.get("functionCode"))
        .or_else(|| params.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("return $input.all();");

    let default_mode = if node.node_type == "n8n-nodes-base.functionItem" {
        "runOnceForEachItem"
    } else {
        "runOnceForAllItems"
    };
    let mode = params
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or(default_mode);

    let program = parse_program(code).map_err(|msg| EngineError::CodeSandbox {
        node: node.name.clone(),
        message: msg,
    })?;

    if mode == "runOnceForEachItem" {
        let mut results = Vec::with_capacity(items.len());
        let mut budget_remaining = max_instructions;
        for (idx, item) in items.iter().enumerate() {
            let mut rt = Runtime::new(
                &node.name,
                items,
                Some((idx, item)),
                node_outputs,
                budget_remaining,
                max_instructions,
            );
            let ret = rt.exec_program(&program)?;
            budget_remaining = rt.budget;
            match ret {
                JsVal::Undefined | JsVal::Null => {}
                JsVal::Array(arr) => {
                    for el in arr {
                        let v = unwrap_n8n_item(&el.to_json());
                        results.push(v);
                        if results.len() > max_items {
                            return Err(EngineError::MaxItemsExceeded {
                                max_items,
                                actual_items: results.len(),
                                node: node.name.clone(),
                            });
                        }
                    }
                }
                other => {
                    let v = unwrap_n8n_item(&other.to_json());
                    results.push(v);
                    if results.len() > max_items {
                        return Err(EngineError::MaxItemsExceeded {
                            max_items,
                            actual_items: results.len(),
                            node: node.name.clone(),
                        });
                    }
                }
            }
        }
        Ok(results)
    } else {
        let first_pair = items.first().map(|it| (0usize, it));
        let mut rt = Runtime::new(
            &node.name,
            items,
            first_pair,
            node_outputs,
            max_instructions,
            max_instructions,
        );
        let ret = rt.exec_program(&program)?;
        match ret {
            JsVal::Undefined | JsVal::Null => Ok(Vec::new()),
            JsVal::Array(arr) => {
                if arr.len() > max_items {
                    return Err(EngineError::MaxItemsExceeded {
                        max_items,
                        actual_items: arr.len(),
                        node: node.name.clone(),
                    });
                }
                Ok(arr
                    .into_iter()
                    .map(|el| unwrap_n8n_item(&el.to_json()))
                    .collect())
            }
            other => {
                let v = unwrap_n8n_item(&other.to_json());
                Ok(vec![v])
            }
        }
    }
}

// ============================================================================
// Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Number(f64),
    Str(String),
    Template(Vec<TemplatePart>),
    Regex(String, String),
    Ident(String),
    // Keywords
    Const,
    Let,
    Var,
    Function,
    Return,
    If,
    Else,
    For,
    Of,
    In,
    While,
    Do,
    Switch,
    Case,
    Default,
    Break,
    Continue,
    Try,
    Catch,
    Finally,
    Throw,
    New,
    Typeof,
    True,
    False,
    Null,
    Undefined,
    // Punctuation & operators
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Semi,
    Dot,
    QDot,
    DotDotDot,
    Arrow,
    Question,
    QQ,
    Plus,
    Minus,
    Star,
    StarStar,
    Slash,
    Percent,
    PlusPlus,
    MinusMinus,
    Eq,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    EqEq,
    EqEqEq,
    BangEq,
    BangEqEq,
    Lt,
    Le,
    Gt,
    Ge,
    Bang,
    AndAnd,
    OrOr,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Shl,
    Shr,
    Eof,
}

#[derive(Debug, Clone, PartialEq)]
enum TemplatePart {
    Literal(String),
    Expr(String),
}

fn can_precede_regex(prev: Option<&Token>) -> bool {
    matches!(
        prev,
        None | Some(
            Token::LParen
                | Token::LBracket
                | Token::LBrace
                | Token::Comma
                | Token::Colon
                | Token::Semi
                | Token::Question
                | Token::QQ
                | Token::Eq
                | Token::PlusEq
                | Token::MinusEq
                | Token::StarEq
                | Token::SlashEq
                | Token::PercentEq
                | Token::EqEq
                | Token::EqEqEq
                | Token::BangEq
                | Token::BangEqEq
                | Token::Lt
                | Token::Le
                | Token::Gt
                | Token::Ge
                | Token::Plus
                | Token::Minus
                | Token::Star
                | Token::Slash
                | Token::Percent
                | Token::Bang
                | Token::AndAnd
                | Token::OrOr
                | Token::Arrow
                | Token::Return
                | Token::Throw
                | Token::Case
                | Token::In
                | Token::Of
        )
    )
}

fn tokenize(src: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < chars.len() {
        let ch = match chars.get(i) {
            Some(&c) => c,
            None => break,
        };

        if ch.is_whitespace() {
            i += 1;
            continue;
        }

        // Line comment
        if ch == '/' && chars.get(i + 1) == Some(&'/') {
            i += 2;
            while i < chars.len() && chars.get(i) != Some(&'\n') {
                i += 1;
            }
            continue;
        }
        // Block comment
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < chars.len() {
                if chars.get(i) == Some(&'*') && chars.get(i + 1) == Some(&'/') {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment".into());
            }
            continue;
        }

        // Regex literal
        if ch == '/' && can_precede_regex(tokens.last()) {
            i += 1;
            let mut pat = String::new();
            let mut in_class = false;
            let mut closed = false;
            while i < chars.len() {
                let c = match chars.get(i) {
                    Some(&c) => c,
                    None => break,
                };
                if c == '\\' {
                    pat.push(c);
                    i += 1;
                    if let Some(&next_c) = chars.get(i) {
                        pat.push(next_c);
                        i += 1;
                    }
                    continue;
                }
                if c == '[' {
                    in_class = true;
                } else if c == ']' {
                    in_class = false;
                } else if c == '/' && !in_class {
                    i += 1;
                    closed = true;
                    break;
                }
                pat.push(c);
                i += 1;
            }
            if !closed {
                return Err("unterminated regex literal".into());
            }
            let mut flags = String::new();
            while let Some(&fc) = chars.get(i) {
                if fc.is_ascii_alphabetic() {
                    flags.push(fc);
                    i += 1;
                } else {
                    break;
                }
            }
            tokens.push(Token::Regex(pat, flags));
            continue;
        }

        // Strings
        if ch == '\'' || ch == '"' {
            let quote = ch;
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = match chars.get(i) {
                    Some(&c) => c,
                    None => break,
                };
                if c == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                if c == '\\' {
                    i += 1;
                    let esc = decode_escape(&chars, &mut i)?;
                    s.push(esc);
                } else {
                    s.push(c);
                    i += 1;
                }
            }
            if !closed {
                return Err("unterminated string literal".into());
            }
            tokens.push(Token::Str(s));
            continue;
        }

        // Template literal
        if ch == '`' {
            i += 1;
            let mut parts = Vec::new();
            let mut lit = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = match chars.get(i) {
                    Some(&c) => c,
                    None => break,
                };
                if c == '`' {
                    i += 1;
                    closed = true;
                    break;
                }
                if c == '\\' {
                    i += 1;
                    let esc = decode_escape(&chars, &mut i)?;
                    lit.push(esc);
                    continue;
                }
                if c == '$' && chars.get(i + 1) == Some(&'{') {
                    if !lit.is_empty() {
                        parts.push(TemplatePart::Literal(std::mem::take(&mut lit)));
                    }
                    i += 2;
                    let mut depth = 1usize;
                    let mut expr_src = String::new();
                    let mut in_str: Option<char> = None;
                    while i < chars.len() && depth > 0 {
                        let ec = match chars.get(i) {
                            Some(&ec) => ec,
                            None => break,
                        };
                        if let Some(q) = in_str {
                            expr_src.push(ec);
                            i += 1;
                            if ec == '\\' {
                                if let Some(&nc) = chars.get(i) {
                                    expr_src.push(nc);
                                    i += 1;
                                }
                            } else if ec == q {
                                in_str = None;
                            }
                            continue;
                        }
                        if ec == '\'' || ec == '"' || ec == '`' {
                            in_str = Some(ec);
                            expr_src.push(ec);
                            i += 1;
                        } else if ec == '{' {
                            depth += 1;
                            expr_src.push(ec);
                            i += 1;
                        } else if ec == '}' {
                            depth -= 1;
                            i += 1;
                            if depth > 0 {
                                expr_src.push(ec);
                            }
                        } else {
                            expr_src.push(ec);
                            i += 1;
                        }
                    }
                    if depth != 0 {
                        return Err("unterminated template expression".into());
                    }
                    parts.push(TemplatePart::Expr(expr_src));
                    continue;
                }
                lit.push(c);
                i += 1;
            }
            if !closed {
                return Err("unterminated template literal".into());
            }
            if !lit.is_empty() || parts.is_empty() {
                parts.push(TemplatePart::Literal(lit));
            }
            tokens.push(Token::Template(parts));
            continue;
        }

        // Numbers
        if ch.is_ascii_digit() || (ch == '.' && chars.get(i + 1).is_some_and(char::is_ascii_digit))
        {
            let start = i;
            if ch == '0' && matches!(chars.get(i + 1), Some('x' | 'X')) {
                i += 2;
                while chars.get(i).is_some_and(char::is_ascii_hexdigit) {
                    i += 1;
                }
                let hex_str: String = chars.get(start + 2..i).unwrap_or(&[]).iter().collect();
                let val = u64::from_str_radix(&hex_str, 16)
                    .map_err(|_| format!("invalid hex literal: 0x{hex_str}"))?;
                tokens.push(Token::Number(val as f64));
                continue;
            }
            while chars
                .get(i)
                .is_some_and(|c| c.is_ascii_digit() || *c == '_')
            {
                i += 1;
            }
            if chars.get(i) == Some(&'.') && chars.get(i + 1).is_some_and(char::is_ascii_digit) {
                i += 1;
                while chars
                    .get(i)
                    .is_some_and(|c| c.is_ascii_digit() || *c == '_')
                {
                    i += 1;
                }
            }
            if matches!(chars.get(i), Some('e' | 'E')) {
                i += 1;
                if matches!(chars.get(i), Some('+' | '-')) {
                    i += 1;
                }
                while chars.get(i).is_some_and(char::is_ascii_digit) {
                    i += 1;
                }
            }
            let num_str: String = chars
                .get(start..i)
                .unwrap_or(&[])
                .iter()
                .filter(|&&c| c != '_')
                .collect();
            let n = num_str
                .parse::<f64>()
                .map_err(|_| format!("invalid number literal '{num_str}'"))?;
            tokens.push(Token::Number(n));
            continue;
        }

        // Identifiers & keywords
        if ch.is_ascii_alphabetic() || ch == '_' || ch == '$' {
            let start = i;
            i += 1;
            while chars
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
            {
                i += 1;
            }
            let word: String = chars.get(start..i).unwrap_or(&[]).iter().collect();
            let tok = match word.as_str() {
                "const" => Token::Const,
                "let" => Token::Let,
                "var" => Token::Var,
                "function" => Token::Function,
                "return" => Token::Return,
                "if" => Token::If,
                "else" => Token::Else,
                "for" => Token::For,
                "of" => Token::Of,
                "in" => Token::In,
                "while" => Token::While,
                "do" => Token::Do,
                "switch" => Token::Switch,
                "case" => Token::Case,
                "default" => Token::Default,
                "break" => Token::Break,
                "continue" => Token::Continue,
                "try" => Token::Try,
                "catch" => Token::Catch,
                "finally" => Token::Finally,
                "throw" => Token::Throw,
                "new" => Token::New,
                "typeof" => Token::Typeof,
                "true" => Token::True,
                "false" => Token::False,
                "null" => Token::Null,
                "undefined" => Token::Undefined,
                _ => Token::Ident(word),
            };
            tokens.push(tok);
            continue;
        }

        // Multi-char operators
        let next = chars.get(i + 1).copied();
        let next2 = chars.get(i + 2).copied();

        let (tok, step) = match (ch, next, next2) {
            ('=', Some('='), Some('=')) => (Token::EqEqEq, 3),
            ('!', Some('='), Some('=')) => (Token::BangEqEq, 3),
            ('.', Some('.'), Some('.')) => (Token::DotDotDot, 3),
            ('=', Some('>'), _) => (Token::Arrow, 2),
            ('=', Some('='), _) => (Token::EqEq, 2),
            ('!', Some('='), _) => (Token::BangEq, 2),
            ('<', Some('='), _) => (Token::Le, 2),
            ('>', Some('='), _) => (Token::Ge, 2),
            ('<', Some('<'), _) => (Token::Shl, 2),
            ('>', Some('>'), _) => (Token::Shr, 2),
            ('&', Some('&'), _) => (Token::AndAnd, 2),
            ('|', Some('|'), _) => (Token::OrOr, 2),
            ('?', Some('?'), _) => (Token::QQ, 2),
            ('?', Some('.'), _) => (Token::QDot, 2),
            ('+', Some('+'), _) => (Token::PlusPlus, 2),
            ('-', Some('-'), _) => (Token::MinusMinus, 2),
            ('+', Some('='), _) => (Token::PlusEq, 2),
            ('-', Some('='), _) => (Token::MinusEq, 2),
            ('*', Some('*'), _) => (Token::StarStar, 2),
            ('*', Some('='), _) => (Token::StarEq, 2),
            ('/', Some('='), _) => (Token::SlashEq, 2),
            ('%', Some('='), _) => (Token::PercentEq, 2),
            ('(', _, _) => (Token::LParen, 1),
            (')', _, _) => (Token::RParen, 1),
            ('{', _, _) => (Token::LBrace, 1),
            ('}', _, _) => (Token::RBrace, 1),
            ('[', _, _) => (Token::LBracket, 1),
            (']', _, _) => (Token::RBracket, 1),
            (',', _, _) => (Token::Comma, 1),
            (':', _, _) => (Token::Colon, 1),
            (';', _, _) => (Token::Semi, 1),
            ('.', _, _) => (Token::Dot, 1),
            ('?', _, _) => (Token::Question, 1),
            ('+', _, _) => (Token::Plus, 1),
            ('-', _, _) => (Token::Minus, 1),
            ('*', _, _) => (Token::Star, 1),
            ('/', _, _) => (Token::Slash, 1),
            ('%', _, _) => (Token::Percent, 1),
            ('=', _, _) => (Token::Eq, 1),
            ('<', _, _) => (Token::Lt, 1),
            ('>', _, _) => (Token::Gt, 1),
            ('!', _, _) => (Token::Bang, 1),
            ('&', _, _) => (Token::Amp, 1),
            ('|', _, _) => (Token::Pipe, 1),
            ('^', _, _) => (Token::Caret, 1),
            ('~', _, _) => (Token::Tilde, 1),
            _ => return Err(format!("unexpected character '{ch}'")),
        };
        tokens.push(tok);
        i += step;
    }

    tokens.push(Token::Eof);
    Ok(tokens)
}

fn decode_escape(chars: &[char], i: &mut usize) -> Result<char, String> {
    let Some(&esc) = chars.get(*i) else {
        return Err("trailing escape in string".into());
    };
    *i += 1;
    let c = match esc {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        '\\' => '\\',
        '\'' => '\'',
        '"' => '"',
        '`' => '`',
        '$' => '$',
        '0' => '\0',
        'u' => {
            let hex: String = chars.get(*i..*i + 4).unwrap_or(&[]).iter().collect();
            if hex.len() == 4 {
                if let Ok(code) = u32::from_str_radix(&hex, 16) {
                    *i += 4;
                    char::from_u32(code).unwrap_or('\u{FFFD}')
                } else {
                    'u'
                }
            } else {
                'u'
            }
        }
        other => other,
    };
    Ok(c)
}

// ============================================================================
// AST
// ============================================================================

#[derive(Debug, Clone)]
enum Pattern {
    Ident(String),
    Object(Vec<(String, Pattern)>),
    Array(Vec<Pattern>),
}

#[derive(Debug, Clone)]
struct ParamSpec {
    pattern: Pattern,
    default: Option<Expr>,
}

#[derive(Debug, Clone)]
enum Stmt {
    Empty,
    Block(Vec<Stmt>),
    VarDecl(Vec<(Pattern, Option<Expr>)>),
    FuncDecl {
        name: String,
        params: Vec<ParamSpec>,
        body: Vec<Stmt>,
    },
    Expr(Expr),
    Return(Option<Expr>),
    If {
        cond: Expr,
        then_branch: Box<Stmt>,
        else_branch: Option<Box<Stmt>>,
    },
    While {
        cond: Expr,
        body: Box<Stmt>,
    },
    DoWhile {
        body: Box<Stmt>,
        cond: Expr,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        update: Option<Expr>,
        body: Box<Stmt>,
    },
    ForOf {
        pat: Pattern,
        iter: Expr,
        body: Box<Stmt>,
    },
    ForIn {
        pat: Pattern,
        obj: Expr,
        body: Box<Stmt>,
    },
    Switch {
        discriminant: Expr,
        cases: Vec<(Option<Expr>, Vec<Stmt>)>,
    },
    Break,
    Continue,
    Throw(Expr),
    TryCatch {
        try_body: Vec<Stmt>,
        catch_param: Option<String>,
        catch_body: Vec<Stmt>,
        finally_body: Vec<Stmt>,
    },
}

#[derive(Debug, Clone)]
enum ObjEntry {
    Prop(Expr, Expr),
    Spread(Expr),
}

#[derive(Debug, Clone)]
enum ArrElem {
    Item(Expr),
    Spread(Expr),
}

#[derive(Debug, Clone)]
enum Expr {
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Regex(String, String),
    Template(Vec<TemplateExprPart>),
    Ident(String),
    Array(Vec<ArrElem>),
    Object(Vec<ObjEntry>),
    Func {
        params: Vec<ParamSpec>,
        body: Vec<Stmt>,
    },
    Unary(UnaryOp, Box<Expr>),
    Update {
        op: UpdateOp,
        prefix: bool,
        target: Box<Expr>,
    },
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Assign(AssignOp, Box<Expr>, Box<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Member {
        object: Box<Expr>,
        property: String,
        optional: bool,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
        optional: bool,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<ArrElem>,
        optional: bool,
    },
    New {
        callee: Box<Expr>,
        args: Vec<ArrElem>,
    },
}

#[derive(Debug, Clone)]
enum TemplateExprPart {
    Lit(String),
    Expr(Expr),
}

#[derive(Debug, Clone, Copy)]
enum UnaryOp {
    Neg,
    Pos,
    Not,
    BitNot,
    Typeof,
}

#[derive(Debug, Clone, Copy)]
enum UpdateOp {
    Inc,
    Dec,
}

#[derive(Debug, Clone, Copy)]
enum AssignOp {
    Set,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone, Copy)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Eq,
    StrictEq,
    Ne,
    StrictNe,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    And,
    Or,
    Nullish,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
}

// ============================================================================
// Parser
// ============================================================================

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

fn parse_program(src: &str) -> Result<Vec<Stmt>, String> {
    let tokens = tokenize(src)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let mut stmts = Vec::new();
    while !p.is_eof() {
        stmts.push(p.parse_stmt()?);
    }
    Ok(stmts)
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens.get(self.pos + offset).unwrap_or(&Token::Eof)
    }

    fn is_eof(&self) -> bool {
        matches!(self.peek(), Token::Eof)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, expected: &Token) -> bool {
        if self.peek() == expected {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Token) -> Result<(), String> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(format!("expected {expected:?}, got {:?}", self.peek()))
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err("maximum syntax nesting depth exceeded".into());
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn eat_semi(&mut self) {
        self.eat(&Token::Semi);
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        self.enter()?;
        let res = self.parse_stmt_inner();
        self.leave();
        res
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt, String> {
        match self.peek() {
            Token::Semi => {
                self.advance();
                Ok(Stmt::Empty)
            }
            Token::LBrace => {
                let stmts = self.parse_block_stmts()?;
                Ok(Stmt::Block(stmts))
            }
            Token::Const | Token::Let | Token::Var => {
                self.advance();
                let decls = self.parse_var_declarators()?;
                self.eat_semi();
                Ok(Stmt::VarDecl(decls))
            }
            Token::Function => {
                self.advance();
                let name = self.expect_ident()?;
                let params = self.parse_param_list()?;
                let body = self.parse_block_stmts()?;
                Ok(Stmt::FuncDecl { name, params, body })
            }
            Token::Return => {
                self.advance();
                if matches!(self.peek(), Token::Semi | Token::RBrace | Token::Eof) {
                    self.eat_semi();
                    Ok(Stmt::Return(None))
                } else {
                    let expr = self.parse_expr()?;
                    self.eat_semi();
                    Ok(Stmt::Return(Some(expr)))
                }
            }
            Token::If => {
                self.advance();
                self.expect(&Token::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                let then_branch = Box::new(self.parse_stmt()?);
                let else_branch = if self.eat(&Token::Else) {
                    Some(Box::new(self.parse_stmt()?))
                } else {
                    None
                };
                Ok(Stmt::If {
                    cond,
                    then_branch,
                    else_branch,
                })
            }
            Token::While => {
                self.advance();
                self.expect(&Token::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                let body = Box::new(self.parse_stmt()?);
                Ok(Stmt::While { cond, body })
            }
            Token::Do => {
                self.advance();
                let body = Box::new(self.parse_stmt()?);
                self.expect(&Token::While)?;
                self.expect(&Token::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                self.eat_semi();
                Ok(Stmt::DoWhile { body, cond })
            }
            Token::For => self.parse_for_stmt(),
            Token::Switch => self.parse_switch_stmt(),
            Token::Break => {
                self.advance();
                self.eat_semi();
                Ok(Stmt::Break)
            }
            Token::Continue => {
                self.advance();
                self.eat_semi();
                Ok(Stmt::Continue)
            }
            Token::Throw => {
                self.advance();
                let expr = self.parse_expr()?;
                self.eat_semi();
                Ok(Stmt::Throw(expr))
            }
            Token::Try => {
                self.advance();
                let try_body = self.parse_block_stmts()?;
                let mut catch_param = None;
                let mut catch_body = Vec::new();
                if self.eat(&Token::Catch) {
                    if self.eat(&Token::LParen) {
                        catch_param = Some(self.expect_ident()?);
                        self.expect(&Token::RParen)?;
                    }
                    catch_body = self.parse_block_stmts()?;
                }
                let finally_body = if self.eat(&Token::Finally) {
                    self.parse_block_stmts()?
                } else {
                    Vec::new()
                };
                Ok(Stmt::TryCatch {
                    try_body,
                    catch_param,
                    catch_body,
                    finally_body,
                })
            }
            _ => {
                let expr = self.parse_expr()?;
                self.eat_semi();
                Ok(Stmt::Expr(expr))
            }
        }
    }

    fn parse_for_stmt(&mut self) -> Result<Stmt, String> {
        self.advance(); // 'for'
        self.expect(&Token::LParen)?;

        // Check for `for (const/let/var pat of/in expr)`
        let checkpoint = self.pos;
        if matches!(self.peek(), Token::Const | Token::Let | Token::Var) {
            self.advance();
            if let Ok(pat) = self.parse_pattern() {
                if self.eat(&Token::Of) {
                    let iter = self.parse_expr()?;
                    self.expect(&Token::RParen)?;
                    let body = Box::new(self.parse_stmt()?);
                    return Ok(Stmt::ForOf { pat, iter, body });
                } else if self.eat(&Token::In) {
                    let obj = self.parse_expr()?;
                    self.expect(&Token::RParen)?;
                    let body = Box::new(self.parse_stmt()?);
                    return Ok(Stmt::ForIn { pat, obj, body });
                }
            }
            self.pos = checkpoint;
        }

        let init = if self.eat(&Token::Semi) {
            None
        } else if matches!(self.peek(), Token::Const | Token::Let | Token::Var) {
            self.advance();
            let decls = self.parse_var_declarators()?;
            self.expect(&Token::Semi)?;
            Some(Box::new(Stmt::VarDecl(decls)))
        } else {
            let e = self.parse_expr()?;
            self.expect(&Token::Semi)?;
            Some(Box::new(Stmt::Expr(e)))
        };

        let cond = if self.eat(&Token::Semi) {
            None
        } else {
            let e = self.parse_expr()?;
            self.expect(&Token::Semi)?;
            Some(e)
        };

        let update = if self.eat(&Token::RParen) {
            None
        } else {
            let e = self.parse_expr()?;
            self.expect(&Token::RParen)?;
            Some(e)
        };

        let body = Box::new(self.parse_stmt()?);
        Ok(Stmt::For {
            init,
            cond,
            update,
            body,
        })
    }

    fn parse_switch_stmt(&mut self) -> Result<Stmt, String> {
        self.advance(); // 'switch'
        self.expect(&Token::LParen)?;
        let discriminant = self.parse_expr()?;
        self.expect(&Token::RParen)?;
        self.expect(&Token::LBrace)?;
        let mut cases = Vec::new();
        while !matches!(self.peek(), Token::RBrace | Token::Eof) {
            let test = if self.eat(&Token::Case) {
                let e = self.parse_expr()?;
                self.expect(&Token::Colon)?;
                Some(e)
            } else if self.eat(&Token::Default) {
                self.expect(&Token::Colon)?;
                None
            } else {
                return Err(format!("expected case or default, got {:?}", self.peek()));
            };
            let mut body = Vec::new();
            while !matches!(
                self.peek(),
                Token::Case | Token::Default | Token::RBrace | Token::Eof
            ) {
                body.push(self.parse_stmt()?);
            }
            cases.push((test, body));
        }
        self.expect(&Token::RBrace)?;
        Ok(Stmt::Switch {
            discriminant,
            cases,
        })
    }

    fn parse_block_stmts(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(&Token::LBrace)?;
        let mut stmts = Vec::new();
        while !matches!(self.peek(), Token::RBrace | Token::Eof) {
            stmts.push(self.parse_stmt()?);
        }
        self.expect(&Token::RBrace)?;
        Ok(stmts)
    }

    fn parse_var_declarators(&mut self) -> Result<Vec<(Pattern, Option<Expr>)>, String> {
        let mut decls = Vec::new();
        loop {
            let pat = self.parse_pattern()?;
            let init = if self.eat(&Token::Eq) {
                Some(self.parse_expr()?)
            } else {
                None
            };
            decls.push((pat, init));
            if !self.eat(&Token::Comma) {
                break;
            }
        }
        Ok(decls)
    }

    fn parse_pattern(&mut self) -> Result<Pattern, String> {
        match self.peek() {
            Token::LBrace => {
                self.advance();
                let mut entries = Vec::new();
                while !matches!(self.peek(), Token::RBrace | Token::Eof) {
                    let key = self.parse_prop_name()?;
                    let pat = if self.eat(&Token::Colon) {
                        self.parse_pattern()?
                    } else {
                        Pattern::Ident(key.clone())
                    };
                    entries.push((key, pat));
                    if !self.eat(&Token::Comma) {
                        break;
                    }
                }
                self.expect(&Token::RBrace)?;
                Ok(Pattern::Object(entries))
            }
            Token::LBracket => {
                self.advance();
                let mut pats = Vec::new();
                while !matches!(self.peek(), Token::RBracket | Token::Eof) {
                    pats.push(self.parse_pattern()?);
                    if !self.eat(&Token::Comma) {
                        break;
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(Pattern::Array(pats))
            }
            _ => Ok(Pattern::Ident(self.expect_ident()?)),
        }
    }

    fn parse_param_list(&mut self) -> Result<Vec<ParamSpec>, String> {
        self.expect(&Token::LParen)?;
        let mut params = Vec::new();
        while !matches!(self.peek(), Token::RParen | Token::Eof) {
            let pattern = self.parse_pattern()?;
            let default = if self.eat(&Token::Eq) {
                Some(self.parse_expr()?)
            } else {
                None
            };
            params.push(ParamSpec { pattern, default });
            if !self.eat(&Token::Comma) {
                break;
            }
        }
        self.expect(&Token::RParen)?;
        Ok(params)
    }

    fn expect_ident(&mut self) -> Result<String, String> {
        match self.advance() {
            Token::Ident(s) => Ok(s),
            other => Err(format!("expected identifier, got {other:?}")),
        }
    }

    fn parse_prop_name(&mut self) -> Result<String, String> {
        match self.advance() {
            Token::Ident(s) | Token::Str(s) => Ok(s),
            Token::Number(n) => Ok(format_js_number(n)),
            Token::Default => Ok("default".into()),
            Token::In => Ok("in".into()),
            Token::Of => Ok("of".into()),
            Token::If => Ok("if".into()),
            Token::For => Ok("for".into()),
            Token::Return => Ok("return".into()),
            Token::True => Ok("true".into()),
            Token::False => Ok("false".into()),
            Token::Null => Ok("null".into()),
            Token::New => Ok("new".into()),
            Token::Try => Ok("try".into()),
            Token::Catch => Ok("catch".into()),
            Token::Case => Ok("case".into()),
            Token::Switch => Ok("switch".into()),
            Token::Typeof => Ok("typeof".into()),
            other => Err(format!("expected property name, got {other:?}")),
        }
    }

    // Expressions
    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let res = self.parse_assign();
        self.leave();
        res
    }

    fn try_parse_arrow_fn(&mut self) -> Option<Result<Expr, String>> {
        let checkpoint = self.pos;
        // Case 1: ident => ...
        if let Token::Ident(name) = self.peek().clone() {
            if matches!(self.peek_at(1), Token::Arrow) {
                self.advance();
                self.advance();
                let params = vec![ParamSpec {
                    pattern: Pattern::Ident(name),
                    default: None,
                }];
                return Some(self.parse_arrow_body(params));
            }
        }
        // Case 2: (params) => ...
        if matches!(self.peek(), Token::LParen) {
            if let Ok(params) = self.parse_param_list() {
                if self.eat(&Token::Arrow) {
                    return Some(self.parse_arrow_body(params));
                }
            }
            self.pos = checkpoint;
        }
        None
    }

    fn parse_arrow_body(&mut self, params: Vec<ParamSpec>) -> Result<Expr, String> {
        let body = if matches!(self.peek(), Token::LBrace) {
            self.parse_block_stmts()?
        } else {
            let expr = self.parse_expr()?;
            vec![Stmt::Return(Some(expr))]
        };
        Ok(Expr::Func { params, body })
    }

    fn parse_assign(&mut self) -> Result<Expr, String> {
        if let Some(arrow_res) = self.try_parse_arrow_fn() {
            return arrow_res;
        }
        let left = self.parse_ternary()?;
        let op = match self.peek() {
            Token::Eq => Some(AssignOp::Set),
            Token::PlusEq => Some(AssignOp::Add),
            Token::MinusEq => Some(AssignOp::Sub),
            Token::StarEq => Some(AssignOp::Mul),
            Token::SlashEq => Some(AssignOp::Div),
            Token::PercentEq => Some(AssignOp::Mod),
            _ => None,
        };
        if let Some(op) = op {
            self.advance();
            let right = self.parse_assign()?;
            Ok(Expr::Assign(op, Box::new(left), Box::new(right)))
        } else {
            Ok(left)
        }
    }

    fn parse_ternary(&mut self) -> Result<Expr, String> {
        let cond = self.parse_nullish()?;
        if self.eat(&Token::Question) {
            let then_e = self.parse_expr()?;
            self.expect(&Token::Colon)?;
            let else_e = self.parse_expr()?;
            Ok(Expr::Ternary(
                Box::new(cond),
                Box::new(then_e),
                Box::new(else_e),
            ))
        } else {
            Ok(cond)
        }
    }

    fn parse_nullish(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_or()?;
        while self.eat(&Token::QQ) {
            let right = self.parse_or()?;
            left = Expr::Binary(BinOp::Nullish, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while self.eat(&Token::OrOr) {
            let right = self.parse_and()?;
            left = Expr::Binary(BinOp::Or, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_bitor()?;
        while self.eat(&Token::AndAnd) {
            let right = self.parse_bitor()?;
            left = Expr::Binary(BinOp::And, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_bitor(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_bitxor()?;
        while self.eat(&Token::Pipe) {
            let right = self.parse_bitxor()?;
            left = Expr::Binary(BinOp::BitOr, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_bitxor(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_bitand()?;
        while self.eat(&Token::Caret) {
            let right = self.parse_bitand()?;
            left = Expr::Binary(BinOp::BitXor, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_bitand(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_equality()?;
        while self.eat(&Token::Amp) {
            let right = self.parse_equality()?;
            left = Expr::Binary(BinOp::BitAnd, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_relational()?;
        loop {
            let op = match self.peek() {
                Token::EqEq => BinOp::Eq,
                Token::EqEqEq => BinOp::StrictEq,
                Token::BangEq => BinOp::Ne,
                Token::BangEqEq => BinOp::StrictNe,
                _ => break,
            };
            self.advance();
            let right = self.parse_relational()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_relational(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_shift()?;
        loop {
            let op = match self.peek() {
                Token::Lt => BinOp::Lt,
                Token::Le => BinOp::Le,
                Token::Gt => BinOp::Gt,
                Token::Ge => BinOp::Ge,
                Token::In => BinOp::In,
                _ => break,
            };
            self.advance();
            let right = self.parse_shift()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_shift(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek() {
                Token::Shl => BinOp::Shl,
                Token::Shr => BinOp::Shr,
                _ => break,
            };
            self.advance();
            let right = self.parse_additive()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                Token::Plus => BinOp::Add,
                Token::Minus => BinOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_pow()?;
        loop {
            let op = match self.peek() {
                Token::Star => BinOp::Mul,
                Token::Slash => BinOp::Div,
                Token::Percent => BinOp::Mod,
                _ => break,
            };
            self.advance();
            let right = self.parse_pow()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_pow(&mut self) -> Result<Expr, String> {
        let left = self.parse_unary()?;
        if self.eat(&Token::StarStar) {
            let right = self.parse_pow()?;
            Ok(Expr::Binary(BinOp::Pow, Box::new(left), Box::new(right)))
        } else {
            Ok(left)
        }
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Token::Minus => {
                self.advance();
                Ok(Expr::Unary(UnaryOp::Neg, Box::new(self.parse_unary()?)))
            }
            Token::Plus => {
                self.advance();
                Ok(Expr::Unary(UnaryOp::Pos, Box::new(self.parse_unary()?)))
            }
            Token::Bang => {
                self.advance();
                Ok(Expr::Unary(UnaryOp::Not, Box::new(self.parse_unary()?)))
            }
            Token::Tilde => {
                self.advance();
                Ok(Expr::Unary(UnaryOp::BitNot, Box::new(self.parse_unary()?)))
            }
            Token::Typeof => {
                self.advance();
                Ok(Expr::Unary(UnaryOp::Typeof, Box::new(self.parse_unary()?)))
            }
            Token::PlusPlus => {
                self.advance();
                Ok(Expr::Update {
                    op: UpdateOp::Inc,
                    prefix: true,
                    target: Box::new(self.parse_unary()?),
                })
            }
            Token::MinusMinus => {
                self.advance();
                Ok(Expr::Update {
                    op: UpdateOp::Dec,
                    prefix: true,
                    target: Box::new(self.parse_unary()?),
                })
            }
            Token::New => {
                self.advance();
                let callee = self.parse_primary()?;
                let args = if matches!(self.peek(), Token::LParen) {
                    self.parse_arg_list()?
                } else {
                    Vec::new()
                };
                let mut expr = Expr::New {
                    callee: Box::new(callee),
                    args,
                };
                expr = self.parse_postfix_chain(expr)?;
                Ok(expr)
            }
            _ => {
                let expr = self.parse_primary()?;
                self.parse_postfix_chain(expr)
            }
        }
    }

    fn parse_postfix_chain(&mut self, mut expr: Expr) -> Result<Expr, String> {
        loop {
            match self.peek() {
                Token::Dot => {
                    self.advance();
                    let prop = self.parse_prop_name()?;
                    expr = Expr::Member {
                        object: Box::new(expr),
                        property: prop,
                        optional: false,
                    };
                }
                Token::QDot => {
                    self.advance();
                    if self.eat(&Token::LBracket) {
                        let idx = self.parse_expr()?;
                        self.expect(&Token::RBracket)?;
                        expr = Expr::Index {
                            object: Box::new(expr),
                            index: Box::new(idx),
                            optional: true,
                        };
                    } else if matches!(self.peek(), Token::LParen) {
                        let args = self.parse_arg_list()?;
                        expr = Expr::Call {
                            callee: Box::new(expr),
                            args,
                            optional: true,
                        };
                    } else {
                        let prop = self.parse_prop_name()?;
                        expr = Expr::Member {
                            object: Box::new(expr),
                            property: prop,
                            optional: true,
                        };
                    }
                }
                Token::LBracket => {
                    self.advance();
                    let idx = self.parse_expr()?;
                    self.expect(&Token::RBracket)?;
                    expr = Expr::Index {
                        object: Box::new(expr),
                        index: Box::new(idx),
                        optional: false,
                    };
                }
                Token::LParen => {
                    let args = self.parse_arg_list()?;
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args,
                        optional: false,
                    };
                }
                Token::PlusPlus => {
                    self.advance();
                    expr = Expr::Update {
                        op: UpdateOp::Inc,
                        prefix: false,
                        target: Box::new(expr),
                    };
                }
                Token::MinusMinus => {
                    self.advance();
                    expr = Expr::Update {
                        op: UpdateOp::Dec,
                        prefix: false,
                        target: Box::new(expr),
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_arg_list(&mut self) -> Result<Vec<ArrElem>, String> {
        self.expect(&Token::LParen)?;
        let mut args = Vec::new();
        while !matches!(self.peek(), Token::RParen | Token::Eof) {
            if self.eat(&Token::DotDotDot) {
                args.push(ArrElem::Spread(self.parse_expr()?));
            } else {
                args.push(ArrElem::Item(self.parse_expr()?));
            }
            if !self.eat(&Token::Comma) {
                break;
            }
        }
        self.expect(&Token::RParen)?;
        Ok(args)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.advance() {
            Token::Undefined => Ok(Expr::Undefined),
            Token::Null => Ok(Expr::Null),
            Token::True => Ok(Expr::Bool(true)),
            Token::False => Ok(Expr::Bool(false)),
            Token::Number(n) => Ok(Expr::Number(n)),
            Token::Str(s) => Ok(Expr::Str(s)),
            Token::Regex(p, f) => Ok(Expr::Regex(p, f)),
            Token::Ident(name) => Ok(Expr::Ident(name)),
            Token::Template(parts) => {
                let mut out = Vec::new();
                for part in parts {
                    match part {
                        TemplatePart::Literal(l) => out.push(TemplateExprPart::Lit(l)),
                        TemplatePart::Expr(src) => {
                            let sub_tokens = tokenize(&src)?;
                            let mut sub_p = Parser {
                                tokens: sub_tokens,
                                pos: 0,
                                depth: self.depth + 1,
                            };
                            let e = sub_p.parse_expr()?;
                            out.push(TemplateExprPart::Expr(e));
                        }
                    }
                }
                Ok(Expr::Template(out))
            }
            Token::LParen => {
                let e = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                Ok(e)
            }
            Token::LBracket => {
                let mut elems = Vec::new();
                while !matches!(self.peek(), Token::RBracket | Token::Eof) {
                    if self.eat(&Token::DotDotDot) {
                        elems.push(ArrElem::Spread(self.parse_expr()?));
                    } else {
                        elems.push(ArrElem::Item(self.parse_expr()?));
                    }
                    if !self.eat(&Token::Comma) {
                        break;
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(Expr::Array(elems))
            }
            Token::LBrace => {
                let mut entries = Vec::new();
                while !matches!(self.peek(), Token::RBrace | Token::Eof) {
                    if self.eat(&Token::DotDotDot) {
                        entries.push(ObjEntry::Spread(self.parse_expr()?));
                    } else if self.eat(&Token::LBracket) {
                        let key_expr = self.parse_expr()?;
                        self.expect(&Token::RBracket)?;
                        self.expect(&Token::Colon)?;
                        let val_expr = self.parse_expr()?;
                        entries.push(ObjEntry::Prop(key_expr, val_expr));
                    } else {
                        let key_name = self.parse_prop_name()?;
                        if self.eat(&Token::Colon) {
                            let val_expr = self.parse_expr()?;
                            entries.push(ObjEntry::Prop(Expr::Str(key_name), val_expr));
                        } else {
                            // Shorthand `{ a }`
                            entries.push(ObjEntry::Prop(
                                Expr::Str(key_name.clone()),
                                Expr::Ident(key_name),
                            ));
                        }
                    }
                    if !self.eat(&Token::Comma) {
                        break;
                    }
                }
                self.expect(&Token::RBrace)?;
                Ok(Expr::Object(entries))
            }
            Token::Function => {
                // Optional function expression name
                if matches!(self.peek(), Token::Ident(_)) {
                    self.advance();
                }
                let params = self.parse_param_list()?;
                let body = self.parse_block_stmts()?;
                Ok(Expr::Func { params, body })
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }
}

// ============================================================================
// Runtime Values & Sandbox Execution
// ============================================================================

#[derive(Debug, Clone)]
struct JsFunc {
    params: Vec<ParamSpec>,
    body: Vec<Stmt>,
    captured: BTreeMap<String, JsVal>,
}

#[derive(Debug, Clone)]
enum JsVal {
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<JsVal>),
    Object(BTreeMap<String, JsVal>),
    Func(JsFunc),
    Regex(String, String),
    Date(i64),
    Native(String),
}

impl JsVal {
    fn from_json(v: &Value) -> Self {
        match v {
            Value::Null => JsVal::Null,
            Value::Bool(b) => JsVal::Bool(*b),
            Value::Number(n) => JsVal::Number(n.as_f64().unwrap_or(0.0)),
            Value::String(s) => JsVal::Str(s.clone()),
            Value::Array(arr) => JsVal::Array(arr.iter().map(JsVal::from_json).collect()),
            Value::Object(map) => {
                let mut m = BTreeMap::new();
                for (k, val) in map {
                    m.insert(k.clone(), JsVal::from_json(val));
                }
                JsVal::Object(m)
            }
        }
    }

    fn to_json(&self) -> Value {
        match self {
            JsVal::Undefined | JsVal::Null | JsVal::Func(_) | JsVal::Native(_) => Value::Null,
            JsVal::Bool(b) => Value::Bool(*b),
            JsVal::Number(n) => js_num_to_json(*n),
            JsVal::Str(s) => Value::String(s.clone()),
            JsVal::Regex(p, f) => Value::String(format!("/{p}/{f}")),
            JsVal::Date(ms) => Value::String(ms_to_iso(*ms)),
            JsVal::Array(arr) => Value::Array(arr.iter().map(JsVal::to_json).collect()),
            JsVal::Object(map) => {
                let mut out = Map::new();
                for (k, v) in map {
                    if !matches!(v, JsVal::Undefined | JsVal::Func(_)) {
                        out.insert(k.clone(), v.to_json());
                    }
                }
                Value::Object(out)
            }
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            JsVal::Undefined | JsVal::Null => false,
            JsVal::Bool(b) => *b,
            JsVal::Number(n) => *n != 0.0 && !n.is_nan(),
            JsVal::Str(s) => !s.is_empty(),
            _ => true,
        }
    }

    fn to_f64(&self) -> f64 {
        match self {
            JsVal::Undefined => f64::NAN,
            JsVal::Null => 0.0,
            JsVal::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            JsVal::Number(n) => *n,
            JsVal::Date(ms) => *ms as f64,
            JsVal::Str(s) => {
                let t = s.trim();
                if t.is_empty() {
                    0.0
                } else {
                    t.parse::<f64>().unwrap_or(f64::NAN)
                }
            }
            _ => f64::NAN,
        }
    }

    fn to_js_string(&self) -> String {
        match self {
            JsVal::Undefined => "undefined".into(),
            JsVal::Null => "null".into(),
            JsVal::Bool(b) => b.to_string(),
            JsVal::Number(n) => format_js_number(*n),
            JsVal::Str(s) => s.clone(),
            JsVal::Date(ms) => ms_to_iso(*ms),
            JsVal::Regex(p, f) => format!("/{p}/{f}"),
            JsVal::Array(arr) => arr
                .iter()
                .map(JsVal::to_js_string)
                .collect::<Vec<_>>()
                .join(","),
            JsVal::Object(_) => "[object Object]".into(),
            JsVal::Func(_) | JsVal::Native(_) => "[Function]".into(),
        }
    }

    fn type_of(&self) -> &'static str {
        match self {
            JsVal::Undefined => "undefined",
            JsVal::Null
            | JsVal::Array(_)
            | JsVal::Object(_)
            | JsVal::Date(_)
            | JsVal::Regex(_, _) => "object",
            JsVal::Bool(_) => "boolean",
            JsVal::Number(_) => "number",
            JsVal::Str(_) => "string",
            JsVal::Func(_) | JsVal::Native(_) => "function",
        }
    }
}

fn format_js_number(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n.is_sign_positive() {
            "Infinity".into()
        } else {
            "-Infinity".into()
        };
    }
    if n == 0.0 {
        return "0".into();
    }
    if n.fract() == 0.0 && n.abs() < (i64::MAX as f64) {
        format!("{}", n as i64)
    } else {
        n.to_string()
    }
}

fn js_num_to_json(n: f64) -> Value {
    if !n.is_finite() {
        return Value::Null;
    }
    if n == 0.0 {
        return Value::from(0);
    }
    if n.fract() == 0.0 && n >= (i64::MIN as f64) && n <= (i64::MAX as f64) {
        Value::from(n as i64)
    } else {
        Number::from_f64(n)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

fn ms_to_iso(ms: i64) -> String {
    let dt = Utc.timestamp_millis_opt(ms).single().unwrap_or_else(|| {
        Utc.timestamp_millis_opt(0)
            .single()
            .unwrap_or_else(Utc::now)
    });
    dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn parse_date_ms(s: &str) -> Option<i64> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(nd) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
            return Some(Utc.from_utc_datetime(&ndt).timestamp_millis());
        }
    }
    None
}

enum Flow {
    None,
    Return(JsVal),
    Break,
    Continue,
    Throw(JsVal),
}

struct Runtime<'a> {
    node_name: &'a str,
    all_items: &'a [Value],
    current_item: Option<(usize, &'a Value)>,
    node_outputs: &'a BTreeMap<String, Vec<Vec<Value>>>,
    scopes: Vec<BTreeMap<String, JsVal>>,
    budget: usize,
    max_instructions: usize,
    alloc_bytes: usize,
    max_alloc_bytes: usize,
    call_depth: usize,
}

impl<'a> Runtime<'a> {
    fn new(
        node_name: &'a str,
        all_items: &'a [Value],
        current_item: Option<(usize, &'a Value)>,
        node_outputs: &'a BTreeMap<String, Vec<Vec<Value>>>,
        budget: usize,
        max_instructions: usize,
    ) -> Self {
        let mut globals = BTreeMap::new();
        globals.insert("Math".into(), JsVal::Native("Math".into()));
        globals.insert("JSON".into(), JsVal::Native("JSON".into()));
        globals.insert("Object".into(), JsVal::Native("Object".into()));
        globals.insert("Array".into(), JsVal::Native("Array".into()));
        globals.insert("Number".into(), JsVal::Native("Number".into()));
        globals.insert("String".into(), JsVal::Native("String".into()));
        globals.insert("Boolean".into(), JsVal::Native("Boolean".into()));
        globals.insert("Date".into(), JsVal::Native("Date".into()));
        globals.insert("RegExp".into(), JsVal::Native("RegExp".into()));
        globals.insert("Error".into(), JsVal::Native("Error".into()));
        globals.insert("console".into(), JsVal::Native("console".into()));
        globals.insert("parseInt".into(), JsVal::Native("parseInt".into()));
        globals.insert("parseFloat".into(), JsVal::Native("parseFloat".into()));
        globals.insert("isNaN".into(), JsVal::Native("isNaN".into()));
        globals.insert("isFinite".into(), JsVal::Native("isFinite".into()));
        globals.insert(
            "encodeURIComponent".into(),
            JsVal::Native("encodeURIComponent".into()),
        );
        globals.insert(
            "decodeURIComponent".into(),
            JsVal::Native("decodeURIComponent".into()),
        );
        globals.insert("Infinity".into(), JsVal::Number(f64::INFINITY));
        globals.insert("NaN".into(), JsVal::Number(f64::NAN));

        // n8n built-in variables
        globals.insert("$input".into(), JsVal::Native("$input".into()));
        globals.insert("$".into(), JsVal::Native("$".into()));

        let wrapped_items: Vec<JsVal> = all_items
            .iter()
            .map(|it| {
                let mut obj = BTreeMap::new();
                obj.insert("json".into(), JsVal::from_json(it));
                JsVal::Object(obj)
            })
            .collect();
        globals.insert("items".into(), JsVal::Array(wrapped_items));

        if let Some((idx, item)) = current_item {
            globals.insert("$json".into(), JsVal::from_json(item));
            globals.insert("$itemIndex".into(), JsVal::Number(idx as f64));
        } else {
            globals.insert("$json".into(), JsVal::Object(BTreeMap::new()));
            globals.insert("$itemIndex".into(), JsVal::Number(0.0));
        }

        let mut node_map = BTreeMap::new();
        for (k, branches) in node_outputs {
            if let Some(first_item) = branches.first().and_then(|b| b.first()) {
                let mut entry = BTreeMap::new();
                entry.insert("json".into(), JsVal::from_json(first_item));
                node_map.insert(k.clone(), JsVal::Object(entry));
            }
        }
        globals.insert("$node".into(), JsVal::Object(node_map));

        Self {
            node_name,
            all_items,
            current_item,
            node_outputs,
            scopes: vec![globals],
            budget,
            max_instructions,
            alloc_bytes: 0,
            max_alloc_bytes: DEFAULT_CODE_MAX_ALLOC_BYTES,
            call_depth: 0,
        }
    }

    fn tick(&mut self) -> Result<(), EngineError> {
        if self.budget == 0 {
            return Err(EngineError::CodeSandboxBudgetExceeded {
                node: self.node_name.to_string(),
                max_instructions: self.max_instructions,
            });
        }
        self.budget -= 1;
        Ok(())
    }

    fn reserve_bytes(&mut self, bytes: usize) -> Result<(), EngineError> {
        if bytes > DEFAULT_CODE_MAX_STRING_BYTES {
            return Err(EngineError::CodeSandboxMemoryExceeded {
                node: self.node_name.to_string(),
                max_bytes: DEFAULT_CODE_MAX_STRING_BYTES,
            });
        }
        let next = self.alloc_bytes.saturating_add(bytes);
        if next > self.max_alloc_bytes {
            return Err(EngineError::CodeSandboxMemoryExceeded {
                node: self.node_name.to_string(),
                max_bytes: self.max_alloc_bytes,
            });
        }
        self.alloc_bytes = next;
        Ok(())
    }

    fn check_array_len(&self, len: usize) -> Result<(), EngineError> {
        if len > MAX_ARRAY_LEN {
            return Err(EngineError::CodeSandboxMemoryExceeded {
                node: self.node_name.to_string(),
                max_bytes: self.max_alloc_bytes,
            });
        }
        Ok(())
    }

    fn err(&self, msg: impl Into<String>) -> EngineError {
        EngineError::CodeSandbox {
            node: self.node_name.to_string(),
            message: msg.into(),
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(BTreeMap::new());
    }

    fn pop_scope(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    fn declare(&mut self, name: String, val: JsVal) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, val);
        }
    }

    fn get_var(&self, name: &str) -> JsVal {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return v.clone();
            }
        }
        JsVal::Undefined
    }

    fn set_var(&mut self, name: &str, val: JsVal) {
        for scope in self.scopes.iter_mut().rev() {
            if scope.contains_key(name) {
                scope.insert(name.to_string(), val);
                return;
            }
        }
        self.declare(name.to_string(), val);
    }

    fn capture_env(&self) -> BTreeMap<String, JsVal> {
        let mut merged = BTreeMap::new();
        for scope in &self.scopes {
            for (k, v) in scope {
                merged.insert(k.clone(), v.clone());
            }
        }
        merged
    }

    fn bind_pattern(&mut self, pat: &Pattern, val: JsVal) {
        match pat {
            Pattern::Ident(name) => self.declare(name.clone(), val),
            Pattern::Object(entries) => {
                for (key, sub_pat) in entries {
                    let sub_val = match &val {
                        JsVal::Object(map) => map.get(key).cloned().unwrap_or(JsVal::Undefined),
                        _ => JsVal::Undefined,
                    };
                    self.bind_pattern(sub_pat, sub_val);
                }
            }
            Pattern::Array(pats) => {
                for (idx, sub_pat) in pats.iter().enumerate() {
                    let sub_val = match &val {
                        JsVal::Array(arr) => arr.get(idx).cloned().unwrap_or(JsVal::Undefined),
                        _ => JsVal::Undefined,
                    };
                    self.bind_pattern(sub_pat, sub_val);
                }
            }
        }
    }

    fn exec_program(&mut self, stmts: &[Stmt]) -> Result<JsVal, EngineError> {
        // Hoist function declarations
        for s in stmts {
            if let Stmt::FuncDecl { name, params, body } = s {
                let func = JsVal::Func(JsFunc {
                    params: params.clone(),
                    body: body.clone(),
                    captured: self.capture_env(),
                });
                self.declare(name.clone(), func);
            }
        }
        match self.exec_stmts(stmts)? {
            Flow::Return(v) => Ok(v),
            Flow::Throw(v) => Err(self.err(format!("uncaught exception: {}", v.to_js_string()))),
            _ => Ok(JsVal::Undefined),
        }
    }

    fn exec_stmts(&mut self, stmts: &[Stmt]) -> Result<Flow, EngineError> {
        for stmt in stmts {
            let flow = self.exec_stmt(stmt)?;
            if !matches!(flow, Flow::None) {
                return Ok(flow);
            }
        }
        Ok(Flow::None)
    }

    fn exec_stmt(&mut self, stmt: &Stmt) -> Result<Flow, EngineError> {
        self.tick()?;
        match stmt {
            Stmt::Empty => Ok(Flow::None),
            Stmt::Block(stmts) => {
                self.push_scope();
                let res = self.exec_stmts(stmts);
                self.pop_scope();
                res
            }
            Stmt::VarDecl(decls) => {
                for (pat, init) in decls {
                    let val = match init {
                        Some(e) => self.eval_expr(e)?,
                        None => JsVal::Undefined,
                    };
                    self.bind_pattern(pat, val);
                }
                Ok(Flow::None)
            }
            Stmt::FuncDecl { name, params, body } => {
                let func = JsVal::Func(JsFunc {
                    params: params.clone(),
                    body: body.clone(),
                    captured: self.capture_env(),
                });
                self.declare(name.clone(), func);
                Ok(Flow::None)
            }
            Stmt::Expr(e) => {
                let _ = self.eval_expr(e)?;
                Ok(Flow::None)
            }
            Stmt::Return(expr) => {
                let v = match expr {
                    Some(e) => self.eval_expr(e)?,
                    None => JsVal::Undefined,
                };
                Ok(Flow::Return(v))
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => {
                if self.eval_expr(cond)?.is_truthy() {
                    self.exec_stmt(then_branch)
                } else if let Some(eb) = else_branch {
                    self.exec_stmt(eb)
                } else {
                    Ok(Flow::None)
                }
            }
            Stmt::While { cond, body } => {
                while self.eval_expr(cond)?.is_truthy() {
                    self.tick()?;
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::DoWhile { body, cond } => {
                loop {
                    self.tick()?;
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                    if !self.eval_expr(cond)?.is_truthy() {
                        break;
                    }
                }
                Ok(Flow::None)
            }
            Stmt::For {
                init,
                cond,
                update,
                body,
            } => {
                self.push_scope();
                if let Some(init_stmt) = init {
                    let _ = self.exec_stmt(init_stmt)?;
                }
                loop {
                    self.tick()?;
                    if let Some(c) = cond {
                        if !self.eval_expr(c)?.is_truthy() {
                            break;
                        }
                    }
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => {
                            self.pop_scope();
                            return Ok(other);
                        }
                    }
                    if let Some(u) = update {
                        let _ = self.eval_expr(u)?;
                    }
                }
                self.pop_scope();
                Ok(Flow::None)
            }
            Stmt::ForOf { pat, iter, body } => {
                let iterable = self.eval_expr(iter)?;
                let elements = match iterable {
                    JsVal::Array(arr) => arr,
                    JsVal::Str(s) => s.chars().map(|c| JsVal::Str(c.to_string())).collect(),
                    _ => Vec::new(),
                };
                for el in elements {
                    self.tick()?;
                    self.push_scope();
                    self.bind_pattern(pat, el);
                    let flow = self.exec_stmt(body)?;
                    self.pop_scope();
                    match flow {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::ForIn { pat, obj, body } => {
                let val = self.eval_expr(obj)?;
                let keys: Vec<String> = match val {
                    JsVal::Object(map) => map.keys().cloned().collect(),
                    JsVal::Array(arr) => (0..arr.len()).map(|i| i.to_string()).collect(),
                    _ => Vec::new(),
                };
                for k in keys {
                    self.tick()?;
                    self.push_scope();
                    self.bind_pattern(pat, JsVal::Str(k));
                    let flow = self.exec_stmt(body)?;
                    self.pop_scope();
                    match flow {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::Switch {
                discriminant,
                cases,
            } => {
                let disc = self.eval_expr(discriminant)?;
                let mut matched = false;
                let mut default_idx = None;
                for (idx, (test, body)) in cases.iter().enumerate() {
                    if !matched {
                        match test {
                            Some(t) => {
                                let tv = self.eval_expr(t)?;
                                if strict_eq(&disc, &tv) {
                                    matched = true;
                                }
                            }
                            None => {
                                default_idx = Some(idx);
                            }
                        }
                    }
                    if matched {
                        match self.exec_stmts(body)? {
                            Flow::None => {}
                            Flow::Break => return Ok(Flow::None),
                            other => return Ok(other),
                        }
                    }
                }
                if !matched {
                    if let Some(d_idx) = default_idx {
                        for (_, body) in cases.iter().skip(d_idx) {
                            match self.exec_stmts(body)? {
                                Flow::None => {}
                                Flow::Break => return Ok(Flow::None),
                                other => return Ok(other),
                            }
                        }
                    }
                }
                Ok(Flow::None)
            }
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Throw(e) => Ok(Flow::Throw(self.eval_expr(e)?)),
            Stmt::TryCatch {
                try_body,
                catch_param,
                catch_body,
                finally_body,
            } => {
                self.push_scope();
                let try_res = self.exec_stmts(try_body);
                self.pop_scope();
                let flow = match try_res {
                    Ok(Flow::Throw(err_val)) => {
                        self.push_scope();
                        if let Some(p) = catch_param {
                            self.declare(p.clone(), err_val);
                        }
                        let cflow = self.exec_stmts(catch_body)?;
                        self.pop_scope();
                        cflow
                    }
                    Err(EngineError::CodeSandbox { message, .. }) => {
                        self.push_scope();
                        if let Some(p) = catch_param {
                            let mut err_obj = BTreeMap::new();
                            err_obj.insert("message".into(), JsVal::Str(message));
                            self.declare(p.clone(), JsVal::Object(err_obj));
                        }
                        let cflow = self.exec_stmts(catch_body)?;
                        self.pop_scope();
                        cflow
                    }
                    Err(e) => return Err(e),
                    Ok(other) => other,
                };
                if !finally_body.is_empty() {
                    self.push_scope();
                    let _ = self.exec_stmts(finally_body)?;
                    self.pop_scope();
                }
                Ok(flow)
            }
        }
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<JsVal, EngineError> {
        self.tick()?;
        match expr {
            Expr::Undefined => Ok(JsVal::Undefined),
            Expr::Null => Ok(JsVal::Null),
            Expr::Bool(b) => Ok(JsVal::Bool(*b)),
            Expr::Number(n) => Ok(JsVal::Number(*n)),
            Expr::Str(s) => Ok(JsVal::Str(s.clone())),
            Expr::Regex(p, f) => Ok(JsVal::Regex(p.clone(), f.clone())),
            Expr::Ident(name) => Ok(self.get_var(name)),
            Expr::Template(parts) => {
                let mut out = String::new();
                for p in parts {
                    match p {
                        TemplateExprPart::Lit(l) => {
                            self.reserve_bytes(l.len())?;
                            out.push_str(l);
                        }
                        TemplateExprPart::Expr(e) => {
                            let v = self.eval_expr(e)?;
                            let s = v.to_js_string();
                            self.reserve_bytes(out.len().saturating_add(s.len()))?;
                            out.push_str(&s);
                        }
                    }
                }
                Ok(JsVal::Str(out))
            }
            Expr::Array(elems) => {
                let mut out = Vec::new();
                for el in elems {
                    match el {
                        ArrElem::Item(e) => {
                            out.push(self.eval_expr(e)?);
                            self.check_array_len(out.len())?;
                        }
                        ArrElem::Spread(e) => {
                            if let JsVal::Array(arr) = self.eval_expr(e)? {
                                self.check_array_len(out.len().saturating_add(arr.len()))?;
                                out.extend(arr);
                            }
                        }
                    }
                }
                Ok(JsVal::Array(out))
            }
            Expr::Object(entries) => {
                let mut out = BTreeMap::new();
                for entry in entries {
                    match entry {
                        ObjEntry::Prop(k, v) => {
                            let ks = self.eval_expr(k)?.to_js_string();
                            let vv = self.eval_expr(v)?;
                            if !is_forbidden_proto_key(&ks) {
                                out.insert(ks, vv);
                            }
                        }
                        ObjEntry::Spread(e) => {
                            if let JsVal::Object(map) = self.eval_expr(e)? {
                                for (k, v) in map {
                                    if !is_forbidden_proto_key(&k) {
                                        out.insert(k, v);
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(JsVal::Object(out))
            }
            Expr::Func { params, body } => Ok(JsVal::Func(JsFunc {
                params: params.clone(),
                body: body.clone(),
                captured: self.capture_env(),
            })),
            Expr::Unary(op, inner) => {
                let v = self.eval_expr(inner)?;
                Ok(match op {
                    UnaryOp::Neg => JsVal::Number(-v.to_f64()),
                    UnaryOp::Pos => JsVal::Number(v.to_f64()),
                    UnaryOp::Not => JsVal::Bool(!v.is_truthy()),
                    UnaryOp::BitNot => JsVal::Number(!(v.to_f64() as i32) as f64),
                    UnaryOp::Typeof => JsVal::Str(v.type_of().to_string()),
                })
            }
            Expr::Update { op, prefix, target } => {
                let old = self.eval_expr(target)?;
                let old_n = old.to_f64();
                let new_n = match op {
                    UpdateOp::Inc => old_n + 1.0,
                    UpdateOp::Dec => old_n - 1.0,
                };
                self.assign_target(target, JsVal::Number(new_n))?;
                Ok(JsVal::Number(if *prefix { new_n } else { old_n }))
            }
            Expr::Binary(op, lhs, rhs) => self.eval_binary(*op, lhs, rhs),
            Expr::Assign(op, target, value_expr) => {
                let rhs = self.eval_expr(value_expr)?;
                let next_val = match op {
                    AssignOp::Set => rhs,
                    AssignOp::Add => {
                        let cur = self.eval_expr(target)?;
                        self.js_add_checked(&cur, &rhs)?
                    }
                    AssignOp::Sub => JsVal::Number(self.eval_expr(target)?.to_f64() - rhs.to_f64()),
                    AssignOp::Mul => JsVal::Number(self.eval_expr(target)?.to_f64() * rhs.to_f64()),
                    AssignOp::Div => JsVal::Number(self.eval_expr(target)?.to_f64() / rhs.to_f64()),
                    AssignOp::Mod => JsVal::Number(self.eval_expr(target)?.to_f64() % rhs.to_f64()),
                };
                self.assign_target(target, next_val.clone())?;
                Ok(next_val)
            }
            Expr::Ternary(cond, t, f) => {
                if self.eval_expr(cond)?.is_truthy() {
                    self.eval_expr(t)
                } else {
                    self.eval_expr(f)
                }
            }
            Expr::Member {
                object,
                property,
                optional,
            } => {
                let obj = self.eval_expr(object)?;
                if *optional && matches!(obj, JsVal::Null | JsVal::Undefined) {
                    return Ok(JsVal::Undefined);
                }
                Ok(self.get_property(&obj, property))
            }
            Expr::Index {
                object,
                index,
                optional,
            } => {
                let obj = self.eval_expr(object)?;
                if *optional && matches!(obj, JsVal::Null | JsVal::Undefined) {
                    return Ok(JsVal::Undefined);
                }
                let idx = self.eval_expr(index)?;
                Ok(self.get_index(&obj, &idx))
            }
            Expr::Call {
                callee,
                args,
                optional,
            } => self.eval_call(callee, args, *optional),
            Expr::New { callee, args } => {
                let eval_args = self.eval_args(args)?;
                let target = self.eval_expr(callee)?;
                match target {
                    JsVal::Native(ref name) if name == "Date" => {
                        let ms = match eval_args.first() {
                            None => Utc::now().timestamp_millis(),
                            Some(JsVal::Number(n)) => *n as i64,
                            Some(JsVal::Str(s)) => parse_date_ms(s).unwrap_or(0),
                            Some(JsVal::Date(m)) => *m,
                            _ => 0,
                        };
                        Ok(JsVal::Date(ms))
                    }
                    JsVal::Native(ref name) if name == "RegExp" => {
                        let pat = eval_args
                            .first()
                            .map(JsVal::to_js_string)
                            .unwrap_or_default();
                        let flags = eval_args
                            .get(1)
                            .map(JsVal::to_js_string)
                            .unwrap_or_default();
                        Ok(JsVal::Regex(pat, flags))
                    }
                    JsVal::Native(ref name) if name == "Error" => {
                        let mut m = BTreeMap::new();
                        let msg = eval_args
                            .first()
                            .map(JsVal::to_js_string)
                            .unwrap_or_default();
                        m.insert("message".into(), JsVal::Str(msg));
                        Ok(JsVal::Object(m))
                    }
                    _ => Err(self.err("unsupported constructor in `new`")),
                }
            }
        }
    }

    fn assign_target(&mut self, target: &Expr, val: JsVal) -> Result<(), EngineError> {
        match target {
            Expr::Ident(name) => {
                self.set_var(name, val);
                Ok(())
            }
            Expr::Member {
                object, property, ..
            } => self.mutate_path(object, &JsVal::Str(property.clone()), val),
            Expr::Index { object, index, .. } => {
                let idx = self.eval_expr(index)?;
                self.mutate_path(object, &idx, val)
            }
            _ => Err(self.err("invalid assignment target")),
        }
    }

    fn mutate_path(&mut self, object: &Expr, key: &JsVal, val: JsVal) -> Result<(), EngineError> {
        match object {
            Expr::Ident(root_name) => {
                let mut root = self.get_var(root_name);
                set_prop_on(&mut root, key, val);
                self.set_var(root_name, root);
                Ok(())
            }
            Expr::Member {
                object: parent,
                property,
                ..
            } => {
                let mut cur = self.eval_expr(object)?;
                set_prop_on(&mut cur, key, val);
                self.mutate_path(parent, &JsVal::Str(property.clone()), cur)
            }
            Expr::Index {
                object: parent,
                index,
                ..
            } => {
                let parent_key = self.eval_expr(index)?;
                let mut cur = self.eval_expr(object)?;
                set_prop_on(&mut cur, key, val);
                self.mutate_path(parent, &parent_key, cur)
            }
            _ => Err(self.err("unsupported nested assignment target")),
        }
    }

    fn eval_binary(&mut self, op: BinOp, lhs: &Expr, rhs: &Expr) -> Result<JsVal, EngineError> {
        // Short-circuiting operators
        match op {
            BinOp::And => {
                let l = self.eval_expr(lhs)?;
                return if l.is_truthy() {
                    self.eval_expr(rhs)
                } else {
                    Ok(l)
                };
            }
            BinOp::Or => {
                let l = self.eval_expr(lhs)?;
                return if l.is_truthy() {
                    Ok(l)
                } else {
                    self.eval_expr(rhs)
                };
            }
            BinOp::Nullish => {
                let l = self.eval_expr(lhs)?;
                return if matches!(l, JsVal::Null | JsVal::Undefined) {
                    self.eval_expr(rhs)
                } else {
                    Ok(l)
                };
            }
            _ => {}
        }

        let l = self.eval_expr(lhs)?;
        let r = self.eval_expr(rhs)?;
        Ok(match op {
            BinOp::Add => self.js_add_checked(&l, &r)?,
            BinOp::Sub => JsVal::Number(l.to_f64() - r.to_f64()),
            BinOp::Mul => JsVal::Number(l.to_f64() * r.to_f64()),
            BinOp::Div => JsVal::Number(l.to_f64() / r.to_f64()),
            BinOp::Mod => JsVal::Number(l.to_f64() % r.to_f64()),
            BinOp::Pow => JsVal::Number(l.to_f64().powf(r.to_f64())),
            BinOp::StrictEq => JsVal::Bool(strict_eq(&l, &r)),
            BinOp::StrictNe => JsVal::Bool(!strict_eq(&l, &r)),
            BinOp::Eq => JsVal::Bool(loose_eq(&l, &r)),
            BinOp::Ne => JsVal::Bool(!loose_eq(&l, &r)),
            BinOp::Lt => JsVal::Bool(js_cmp(&l, &r) == Some(std::cmp::Ordering::Less)),
            BinOp::Le => JsVal::Bool(matches!(
                js_cmp(&l, &r),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            )),
            BinOp::Gt => JsVal::Bool(js_cmp(&l, &r) == Some(std::cmp::Ordering::Greater)),
            BinOp::Ge => JsVal::Bool(matches!(
                js_cmp(&l, &r),
                Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
            )),
            BinOp::In => {
                let k = l.to_js_string();
                let found = match r {
                    JsVal::Object(ref m) => m.contains_key(&k),
                    JsVal::Array(ref a) => k.parse::<usize>().is_ok_and(|i| i < a.len()),
                    _ => false,
                };
                JsVal::Bool(found)
            }
            BinOp::BitAnd => JsVal::Number(((l.to_f64() as i32) & (r.to_f64() as i32)) as f64),
            BinOp::BitOr => JsVal::Number(((l.to_f64() as i32) | (r.to_f64() as i32)) as f64),
            BinOp::BitXor => JsVal::Number(((l.to_f64() as i32) ^ (r.to_f64() as i32)) as f64),
            BinOp::Shl => JsVal::Number(((l.to_f64() as i32) << ((r.to_f64() as u32) & 31)) as f64),
            BinOp::Shr => JsVal::Number(((l.to_f64() as i32) >> ((r.to_f64() as u32) & 31)) as f64),
            BinOp::And | BinOp::Or | BinOp::Nullish => JsVal::Undefined,
        })
    }

    fn get_property(&self, obj: &JsVal, prop: &str) -> JsVal {
        if is_forbidden_proto_key(prop) {
            return JsVal::Undefined;
        }
        match obj {
            JsVal::Object(map) => map.get(prop).cloned().unwrap_or(JsVal::Undefined),
            JsVal::Array(arr) if prop == "length" => JsVal::Number(arr.len() as f64),
            JsVal::Str(s) if prop == "length" => JsVal::Number(s.chars().count() as f64),
            JsVal::Native(name) if name == "Math" => match prop {
                "PI" => JsVal::Number(std::f64::consts::PI),
                "E" => JsVal::Number(std::f64::consts::E),
                _ => JsVal::Undefined,
            },
            JsVal::Native(name) if name == "$input" && prop == "item" => {
                let item_val = self
                    .current_item
                    .map(|(_, v)| v)
                    .or_else(|| self.all_items.first());
                match item_val {
                    Some(v) => wrap_n8n_js_item(v),
                    None => JsVal::Undefined,
                }
            }
            _ => JsVal::Undefined,
        }
    }

    fn get_index(&self, obj: &JsVal, idx: &JsVal) -> JsVal {
        match obj {
            JsVal::Array(arr) => {
                if let JsVal::Number(n) = idx {
                    let i = *n as isize;
                    if i >= 0 {
                        return arr.get(i as usize).cloned().unwrap_or(JsVal::Undefined);
                    }
                }
                let s = idx.to_js_string();
                if s == "length" {
                    JsVal::Number(arr.len() as f64)
                } else if let Ok(u) = s.parse::<usize>() {
                    arr.get(u).cloned().unwrap_or(JsVal::Undefined)
                } else {
                    JsVal::Undefined
                }
            }
            JsVal::Object(map) => {
                let k = idx.to_js_string();
                if is_forbidden_proto_key(&k) {
                    return JsVal::Undefined;
                }
                map.get(&k).cloned().unwrap_or(JsVal::Undefined)
            }
            JsVal::Str(s) => {
                let i = idx.to_f64() as isize;
                if i >= 0 {
                    s.chars()
                        .nth(i as usize)
                        .map(|c| JsVal::Str(c.to_string()))
                        .unwrap_or(JsVal::Undefined)
                } else {
                    JsVal::Undefined
                }
            }
            _ => JsVal::Undefined,
        }
    }

    fn eval_args(&mut self, args: &[ArrElem]) -> Result<Vec<JsVal>, EngineError> {
        let mut out = Vec::new();
        for a in args {
            match a {
                ArrElem::Item(e) => out.push(self.eval_expr(e)?),
                ArrElem::Spread(e) => {
                    if let JsVal::Array(arr) = self.eval_expr(e)? {
                        out.extend(arr);
                    }
                }
            }
        }
        Ok(out)
    }

    fn eval_call(
        &mut self,
        callee: &Expr,
        args: &[ArrElem],
        optional: bool,
    ) -> Result<JsVal, EngineError> {
        // Method call on an object: `receiver.method(args)`
        if let Expr::Member {
            object,
            property,
            optional: member_opt,
        } = callee
        {
            let receiver = self.eval_expr(object)?;
            if (*member_opt || optional) && matches!(receiver, JsVal::Null | JsVal::Undefined) {
                return Ok(JsVal::Undefined);
            }
            let eval_args = self.eval_args(args)?;
            return self.call_method(object, receiver, property, eval_args);
        }

        let target = self.eval_expr(callee)?;
        if optional && matches!(target, JsVal::Null | JsVal::Undefined) {
            return Ok(JsVal::Undefined);
        }
        let eval_args = self.eval_args(args)?;
        self.invoke_callable(&target, eval_args)
    }

    fn invoke_callable(&mut self, func: &JsVal, args: Vec<JsVal>) -> Result<JsVal, EngineError> {
        match func {
            JsVal::Func(f) => {
                if self.call_depth >= MAX_CALL_DEPTH {
                    return Err(self.err("maximum call stack size exceeded"));
                }
                self.call_depth += 1;
                let saved_scopes = std::mem::take(&mut self.scopes);
                // Global scope + captured closure scope + local call scope
                let mut global_scope = saved_scopes.first().cloned().unwrap_or_default();
                for (k, v) in &f.captured {
                    global_scope.insert(k.clone(), v.clone());
                }
                self.scopes.push(global_scope);
                self.push_scope();
                for (i, param) in f.params.iter().enumerate() {
                    let val = match args.get(i) {
                        Some(v) if !matches!(v, JsVal::Undefined) => v.clone(),
                        _ => match &param.default {
                            Some(def_e) => self.eval_expr(def_e)?,
                            None => JsVal::Undefined,
                        },
                    };
                    self.bind_pattern(&param.pattern, val);
                }
                let exec_res = self.exec_stmts(&f.body);
                self.scopes = saved_scopes;
                self.call_depth = self.call_depth.saturating_sub(1);
                match exec_res? {
                    Flow::Return(v) => Ok(v),
                    Flow::Throw(v) => {
                        Err(self.err(format!("uncaught exception: {}", v.to_js_string())))
                    }
                    _ => Ok(JsVal::Undefined),
                }
            }
            JsVal::Native(name) => self.call_native_fn(name, args),
            _ => Err(self.err("attempted to call a non-function value")),
        }
    }

    fn call_native_fn(&mut self, name: &str, args: Vec<JsVal>) -> Result<JsVal, EngineError> {
        match name {
            "$" => {
                let target_node = args.first().map(JsVal::to_js_string).unwrap_or_default();
                let mut obj = BTreeMap::new();
                obj.insert("__n8n_node_ref__".into(), JsVal::Str(target_node.clone()));
                let idx = self.current_item.map(|(i, _)| i).unwrap_or(0);
                if let Some(items) = self.node_outputs.get(&target_node).and_then(|b| b.first()) {
                    if let Some(it) = items.get(idx).or_else(|| items.first()) {
                        obj.insert("item".into(), wrap_n8n_js_item(it));
                    }
                }
                Ok(JsVal::Object(obj))
            }
            "Number" => Ok(JsVal::Number(
                args.first().map(JsVal::to_f64).unwrap_or(0.0),
            )),
            "String" => Ok(JsVal::Str(
                args.first().map(JsVal::to_js_string).unwrap_or_default(),
            )),
            "Boolean" => Ok(JsVal::Bool(args.first().is_some_and(JsVal::is_truthy))),
            "parseInt" => {
                let s = args.first().map(JsVal::to_js_string).unwrap_or_default();
                let radix = args
                    .get(1)
                    .map(|v| v.to_f64() as u32)
                    .filter(|&r| (2..=36).contains(&r))
                    .unwrap_or(10);
                let trimmed = s.trim();
                let stripped = if radix == 16 {
                    trimmed
                        .strip_prefix("0x")
                        .or_else(|| trimmed.strip_prefix("0X"))
                        .unwrap_or(trimmed)
                } else {
                    trimmed
                };
                let (neg, body) = if let Some(rest) = stripped.strip_prefix('-') {
                    (true, rest)
                } else if let Some(rest) = stripped.strip_prefix('+') {
                    (false, rest)
                } else {
                    (false, stripped)
                };
                let prefix: String = body.chars().take_while(|c| c.is_digit(radix)).collect();
                if prefix.is_empty() {
                    Ok(JsVal::Number(f64::NAN))
                } else {
                    let parsed = i64::from_str_radix(&prefix, radix).unwrap_or(0);
                    Ok(JsVal::Number(if neg {
                        -(parsed as f64)
                    } else {
                        parsed as f64
                    }))
                }
            }
            "parseFloat" => {
                let s = args.first().map(JsVal::to_js_string).unwrap_or_default();
                Ok(JsVal::Number(s.trim().parse::<f64>().unwrap_or(f64::NAN)))
            }
            "isNaN" => Ok(JsVal::Bool(
                args.first().map(JsVal::to_f64).is_none_or(f64::is_nan),
            )),
            "isFinite" => Ok(JsVal::Bool(
                args.first().map(JsVal::to_f64).is_some_and(f64::is_finite),
            )),
            "encodeURIComponent" => {
                let s = args.first().map(JsVal::to_js_string).unwrap_or_default();
                Ok(JsVal::Str(crate::http_client::percent_encode(&s)))
            }
            "decodeURIComponent" => {
                let s = args.first().map(JsVal::to_js_string).unwrap_or_default();
                Ok(JsVal::Str(percent_decode(&s)))
            }
            _ => Err(self.err(format!("unknown native function '{name}'"))),
        }
    }

    fn call_method(
        &mut self,
        receiver_expr: &Expr,
        receiver: JsVal,
        method: &str,
        args: Vec<JsVal>,
    ) -> Result<JsVal, EngineError> {
        match receiver {
            JsVal::Native(ref name) => self.call_native_object_method(name, method, args),
            JsVal::Object(ref map) => {
                // Handle `$('NodeName').all()` / `.first()` / `.last()`
                if let Some(JsVal::Str(node_ref)) = map.get("__n8n_node_ref__") {
                    let node_items = self
                        .node_outputs
                        .get(node_ref)
                        .and_then(|b| b.first())
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    return Ok(match method {
                        "all" => JsVal::Array(node_items.iter().map(wrap_n8n_js_item).collect()),
                        "first" => node_items
                            .first()
                            .map(wrap_n8n_js_item)
                            .unwrap_or(JsVal::Undefined),
                        "last" => node_items
                            .last()
                            .map(wrap_n8n_js_item)
                            .unwrap_or(JsVal::Undefined),
                        _ => JsVal::Undefined,
                    });
                }
                if method == "hasOwnProperty" {
                    let key = args.first().map(JsVal::to_js_string).unwrap_or_default();
                    return Ok(JsVal::Bool(map.contains_key(&key)));
                }
                if let Some(prop_val) = map.get(method) {
                    return self.invoke_callable(prop_val, args);
                }
                Err(self.err(format!("object has no method '{method}'")))
            }
            JsVal::Array(mut arr) => self.call_array_method(receiver_expr, &mut arr, method, args),
            JsVal::Str(ref s) => self.call_string_method(s, method, args),
            JsVal::Number(n) => Ok(match method {
                "toFixed" => {
                    let digits = args
                        .first()
                        .map(|v| (v.to_f64() as usize).min(20))
                        .unwrap_or(0);
                    JsVal::Str(format!("{n:.digits$}"))
                }
                "toString" => JsVal::Str(format_js_number(n)),
                _ => JsVal::Undefined,
            }),
            JsVal::Date(ms) => Ok(self.call_date_method(ms, method)),
            JsVal::Regex(ref pat, ref flags) => {
                self.tick()?;
                let re = build_js_regex(pat, flags).map_err(|e| self.err(e))?;
                let target = args.first().map(JsVal::to_js_string).unwrap_or_default();
                Ok(match method {
                    "test" => JsVal::Bool(re.is_match(&target)),
                    "exec" => match re.captures(&target) {
                        Some(caps) => JsVal::Array(
                            caps.iter()
                                .map(|m| {
                                    m.map(|mm| JsVal::Str(mm.as_str().to_string()))
                                        .unwrap_or(JsVal::Undefined)
                                })
                                .collect(),
                        ),
                        None => JsVal::Null,
                    },
                    _ => JsVal::Undefined,
                })
            }
            _ => Err(self.err(format!(
                "cannot call method '{method}' on {:?}",
                receiver.type_of()
            ))),
        }
    }

    fn call_native_object_method(
        &mut self,
        name: &str,
        method: &str,
        args: Vec<JsVal>,
    ) -> Result<JsVal, EngineError> {
        match name {
            "$input" => Ok(match method {
                "all" => JsVal::Array(self.all_items.iter().map(wrap_n8n_js_item).collect()),
                "first" => self
                    .all_items
                    .first()
                    .map(wrap_n8n_js_item)
                    .unwrap_or(JsVal::Undefined),
                "last" => self
                    .all_items
                    .last()
                    .map(wrap_n8n_js_item)
                    .unwrap_or(JsVal::Undefined),
                _ => JsVal::Undefined,
            }),
            "JSON" => match method {
                "parse" => {
                    let s = args.first().map(JsVal::to_js_string).unwrap_or_default();
                    self.reserve_bytes(s.len())?;
                    let parsed: Value = serde_json::from_str(&s)
                        .map_err(|e| self.err(format!("JSON.parse error: {e}")))?;
                    Ok(strip_proto_keys_js(JsVal::from_json(&parsed)))
                }
                "stringify" => {
                    let v = args.first().cloned().unwrap_or(JsVal::Undefined);
                    let json_v = v.to_json();
                    let indent = args.get(2).map(|v| v.to_f64() as usize).unwrap_or(0);
                    let out = if indent > 0 {
                        serde_json::to_string_pretty(&json_v).unwrap_or_default()
                    } else {
                        serde_json::to_string(&json_v).unwrap_or_default()
                    };
                    self.reserve_bytes(out.len())?;
                    Ok(JsVal::Str(out))
                }
                _ => Err(self.err(format!("unknown JSON.{method}"))),
            },
            "Math" => {
                let n0 = args.first().map(JsVal::to_f64).unwrap_or(f64::NAN);
                let n1 = args.get(1).map(JsVal::to_f64).unwrap_or(f64::NAN);
                Ok(JsVal::Number(match method {
                    "abs" => n0.abs(),
                    "floor" => n0.floor(),
                    "ceil" => n0.ceil(),
                    "round" => n0.round(),
                    "trunc" => n0.trunc(),
                    "sqrt" => n0.sqrt(),
                    "log" => n0.ln(),
                    "log10" => n0.log10(),
                    "pow" => n0.powf(n1),
                    "sign" => {
                        if n0 > 0.0 {
                            1.0
                        } else if n0 < 0.0 {
                            -1.0
                        } else {
                            n0
                        }
                    }
                    "min" => args.iter().map(JsVal::to_f64).fold(f64::INFINITY, f64::min),
                    "max" => args
                        .iter()
                        .map(JsVal::to_f64)
                        .fold(f64::NEG_INFINITY, f64::max),
                    _ => f64::NAN,
                }))
            }
            "Object" => Ok(match method {
                "keys" => match args.first() {
                    Some(JsVal::Object(m)) => {
                        JsVal::Array(m.keys().cloned().map(JsVal::Str).collect())
                    }
                    _ => JsVal::Array(Vec::new()),
                },
                "values" => match args.first() {
                    Some(JsVal::Object(m)) => JsVal::Array(m.values().cloned().collect()),
                    _ => JsVal::Array(Vec::new()),
                },
                "entries" => match args.first() {
                    Some(JsVal::Object(m)) => JsVal::Array(
                        m.iter()
                            .map(|(k, v)| JsVal::Array(vec![JsVal::Str(k.clone()), v.clone()]))
                            .collect(),
                    ),
                    _ => JsVal::Array(Vec::new()),
                },
                "fromEntries" => {
                    let mut out = BTreeMap::new();
                    if let Some(JsVal::Array(entries)) = args.first() {
                        for entry in entries {
                            if let JsVal::Array(pair) = entry {
                                if let (Some(k), Some(v)) = (pair.first(), pair.get(1)) {
                                    let ks = k.to_js_string();
                                    if !is_forbidden_proto_key(&ks) {
                                        out.insert(ks, v.clone());
                                    }
                                }
                            }
                        }
                    }
                    JsVal::Object(out)
                }
                "assign" => {
                    let mut out = match args.first() {
                        Some(JsVal::Object(m)) => m.clone(),
                        _ => BTreeMap::new(),
                    };
                    for src in args.iter().skip(1) {
                        if let JsVal::Object(m) = src {
                            for (k, v) in m {
                                if !is_forbidden_proto_key(k) {
                                    out.insert(k.clone(), v.clone());
                                }
                            }
                        }
                    }
                    JsVal::Object(out)
                }
                "freeze" => args.first().cloned().unwrap_or(JsVal::Undefined),
                "hasOwn" => {
                    let key = args.get(1).map(JsVal::to_js_string).unwrap_or_default();
                    let has = match args.first() {
                        Some(JsVal::Object(m)) => m.contains_key(&key),
                        _ => false,
                    };
                    JsVal::Bool(has)
                }
                _ => JsVal::Undefined,
            }),
            "Array" => Ok(match method {
                "isArray" => JsVal::Bool(matches!(args.first(), Some(JsVal::Array(_)))),
                "from" => match args.first() {
                    Some(JsVal::Array(a)) => JsVal::Array(a.clone()),
                    Some(JsVal::Str(s)) => {
                        JsVal::Array(s.chars().map(|c| JsVal::Str(c.to_string())).collect())
                    }
                    _ => JsVal::Array(Vec::new()),
                },
                _ => JsVal::Undefined,
            }),
            "Number" => {
                let n = args.first().map(JsVal::to_f64).unwrap_or(f64::NAN);
                Ok(JsVal::Bool(match method {
                    "isNaN" => matches!(args.first(), Some(JsVal::Number(x)) if x.is_nan()),
                    "isFinite" => matches!(args.first(), Some(JsVal::Number(x)) if x.is_finite()),
                    "isInteger" => {
                        matches!(args.first(), Some(JsVal::Number(x)) if x.is_finite() && x.fract() == 0.0)
                    }
                    _ => n.is_finite(),
                }))
            }
            "Date" => Ok(match method {
                "now" => JsVal::Number(Utc::now().timestamp_millis() as f64),
                "parse" => {
                    let s = args.first().map(JsVal::to_js_string).unwrap_or_default();
                    match parse_date_ms(&s) {
                        Some(ms) => JsVal::Number(ms as f64),
                        None => JsVal::Number(f64::NAN),
                    }
                }
                _ => JsVal::Undefined,
            }),
            "console" => Ok(JsVal::Undefined),
            _ => Err(self.err(format!("unknown method {name}.{method}"))),
        }
    }

    fn call_array_method(
        &mut self,
        receiver_expr: &Expr,
        arr: &mut Vec<JsVal>,
        method: &str,
        args: Vec<JsVal>,
    ) -> Result<JsVal, EngineError> {
        match method {
            "map" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                let mut out = Vec::with_capacity(arr.len());
                for (i, el) in arr.iter().enumerate() {
                    self.tick()?;
                    let v = self.invoke_callable(&cb, vec![el.clone(), JsVal::Number(i as f64)])?;
                    out.push(v);
                }
                Ok(JsVal::Array(out))
            }
            "filter" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                let mut out = Vec::new();
                for (i, el) in arr.iter().enumerate() {
                    self.tick()?;
                    let keep =
                        self.invoke_callable(&cb, vec![el.clone(), JsVal::Number(i as f64)])?;
                    if keep.is_truthy() {
                        out.push(el.clone());
                    }
                }
                Ok(JsVal::Array(out))
            }
            "reduce" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                let (mut acc, start_idx) = if let Some(init) = args.get(1) {
                    (init.clone(), 0usize)
                } else if let Some(first) = arr.first() {
                    (first.clone(), 1usize)
                } else {
                    return Err(self.err("Reduce of empty array with no initial value"));
                };
                let arr_snap = JsVal::Array(arr.clone());
                for (i, el) in arr.iter().enumerate().skip(start_idx) {
                    self.tick()?;
                    acc = self.invoke_callable(
                        &cb,
                        vec![acc, el.clone(), JsVal::Number(i as f64), arr_snap.clone()],
                    )?;
                }
                Ok(acc)
            }
            "reduceRight" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                if arr.is_empty() && args.get(1).is_none() {
                    return Err(self.err("Reduce of empty array with no initial value"));
                }
                let arr_snap = JsVal::Array(arr.clone());
                let (mut acc, end_skip) = if let Some(init) = args.get(1) {
                    (init.clone(), 0usize)
                } else if let Some(last) = arr.last() {
                    (last.clone(), 1usize)
                } else {
                    return Err(self.err("Reduce of empty array with no initial value"));
                };
                for (i, el) in arr.iter().enumerate().rev().skip(end_skip) {
                    self.tick()?;
                    acc = self.invoke_callable(
                        &cb,
                        vec![acc, el.clone(), JsVal::Number(i as f64), arr_snap.clone()],
                    )?;
                }
                Ok(acc)
            }
            "forEach" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                for (i, el) in arr.iter().enumerate() {
                    self.tick()?;
                    let _ = self.invoke_callable(&cb, vec![el.clone(), JsVal::Number(i as f64)])?;
                }
                Ok(JsVal::Undefined)
            }
            "find" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                for (i, el) in arr.iter().enumerate() {
                    self.tick()?;
                    if self
                        .invoke_callable(&cb, vec![el.clone(), JsVal::Number(i as f64)])?
                        .is_truthy()
                    {
                        return Ok(el.clone());
                    }
                }
                Ok(JsVal::Undefined)
            }
            "findIndex" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                for (i, el) in arr.iter().enumerate() {
                    self.tick()?;
                    if self
                        .invoke_callable(&cb, vec![el.clone(), JsVal::Number(i as f64)])?
                        .is_truthy()
                    {
                        return Ok(JsVal::Number(i as f64));
                    }
                }
                Ok(JsVal::Number(-1.0))
            }
            "some" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                for (i, el) in arr.iter().enumerate() {
                    self.tick()?;
                    if self
                        .invoke_callable(&cb, vec![el.clone(), JsVal::Number(i as f64)])?
                        .is_truthy()
                    {
                        return Ok(JsVal::Bool(true));
                    }
                }
                Ok(JsVal::Bool(false))
            }
            "every" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                for (i, el) in arr.iter().enumerate() {
                    self.tick()?;
                    if !self
                        .invoke_callable(&cb, vec![el.clone(), JsVal::Number(i as f64)])?
                        .is_truthy()
                    {
                        return Ok(JsVal::Bool(false));
                    }
                }
                Ok(JsVal::Bool(true))
            }
            "flatMap" => {
                let cb = args.first().cloned().unwrap_or(JsVal::Undefined);
                let mut out = Vec::new();
                for (i, el) in arr.iter().enumerate() {
                    self.tick()?;
                    let mapped =
                        self.invoke_callable(&cb, vec![el.clone(), JsVal::Number(i as f64)])?;
                    match mapped {
                        JsVal::Array(sub) => {
                            self.check_array_len(out.len().saturating_add(sub.len()))?;
                            out.extend(sub);
                        }
                        other => {
                            out.push(other);
                            self.check_array_len(out.len())?;
                        }
                    }
                }
                Ok(JsVal::Array(out))
            }
            "flat" => {
                let mut out = Vec::new();
                for el in arr.iter() {
                    match el {
                        JsVal::Array(sub) => {
                            self.check_array_len(out.len().saturating_add(sub.len()))?;
                            out.extend(sub.iter().cloned());
                        }
                        other => {
                            out.push(other.clone());
                            self.check_array_len(out.len())?;
                        }
                    }
                }
                Ok(JsVal::Array(out))
            }
            "includes" => {
                let needle = args.first().cloned().unwrap_or(JsVal::Undefined);
                Ok(JsVal::Bool(arr.iter().any(|x| strict_eq(x, &needle))))
            }
            "indexOf" => {
                let needle = args.first().cloned().unwrap_or(JsVal::Undefined);
                let pos = arr
                    .iter()
                    .position(|x| strict_eq(x, &needle))
                    .map(|i| i as f64)
                    .unwrap_or(-1.0);
                Ok(JsVal::Number(pos))
            }
            "join" => {
                let sep = args
                    .first()
                    .filter(|v| !matches!(v, JsVal::Undefined))
                    .map(JsVal::to_js_string)
                    .unwrap_or_else(|| ",".to_string());
                let parts: Vec<String> = arr
                    .iter()
                    .map(|el| match el {
                        JsVal::Null | JsVal::Undefined => String::new(),
                        other => other.to_js_string(),
                    })
                    .collect();
                let sep_bytes = sep.len().saturating_mul(parts.len().saturating_sub(1));
                let content_bytes: usize = parts
                    .iter()
                    .fold(0usize, |acc, p| acc.saturating_add(p.len()));
                self.reserve_bytes(content_bytes.saturating_add(sep_bytes))?;
                Ok(JsVal::Str(parts.join(&sep)))
            }
            "slice" => {
                let len = arr.len() as isize;
                let start = normalize_slice_idx(
                    args.first().map(|v| v.to_f64() as isize).unwrap_or(0),
                    len,
                );
                let end = normalize_slice_idx(
                    args.get(1).map(|v| v.to_f64() as isize).unwrap_or(len),
                    len,
                );
                if start >= end {
                    Ok(JsVal::Array(Vec::new()))
                } else {
                    Ok(JsVal::Array(arr.get(start..end).unwrap_or(&[]).to_vec()))
                }
            }
            "concat" => {
                let mut out = arr.clone();
                for a in args {
                    match a {
                        JsVal::Array(sub) => {
                            self.check_array_len(out.len().saturating_add(sub.len()))?;
                            out.extend(sub);
                        }
                        other => {
                            out.push(other);
                            self.check_array_len(out.len())?;
                        }
                    }
                }
                Ok(JsVal::Array(out))
            }
            "push" => {
                self.check_array_len(arr.len().saturating_add(args.len()))?;
                for a in args {
                    arr.push(a);
                }
                let new_len = arr.len() as f64;
                let _ = self.assign_target(receiver_expr, JsVal::Array(std::mem::take(arr)));
                Ok(JsVal::Number(new_len))
            }
            "pop" => {
                let popped = arr.pop().unwrap_or(JsVal::Undefined);
                let _ = self.assign_target(receiver_expr, JsVal::Array(std::mem::take(arr)));
                Ok(popped)
            }
            "shift" => {
                let shifted = if arr.is_empty() {
                    JsVal::Undefined
                } else {
                    arr.remove(0)
                };
                let _ = self.assign_target(receiver_expr, JsVal::Array(std::mem::take(arr)));
                Ok(shifted)
            }
            "unshift" => {
                self.check_array_len(arr.len().saturating_add(args.len()))?;
                let mut next = args;
                next.append(arr);
                let new_len = next.len() as f64;
                let _ = self.assign_target(receiver_expr, JsVal::Array(next));
                Ok(JsVal::Number(new_len))
            }
            "reverse" => {
                arr.reverse();
                let cloned = JsVal::Array(arr.clone());
                let _ = self.assign_target(receiver_expr, cloned.clone());
                Ok(cloned)
            }
            "sort" => {
                if let Some(cmp_fn) = args.first().filter(|v| matches!(v, JsVal::Func(_))) {
                    // Insertion sort to allow fallible JS comparator with budget tracking
                    let mut sorted = arr.clone();
                    for i in 1..sorted.len() {
                        let mut j = i;
                        while j > 0 {
                            self.tick()?;
                            let left = sorted.get(j - 1).cloned().unwrap_or(JsVal::Undefined);
                            let right = sorted.get(j).cloned().unwrap_or(JsVal::Undefined);
                            let ord = self.invoke_callable(cmp_fn, vec![left, right])?.to_f64();
                            if ord > 0.0 {
                                sorted.swap(j - 1, j);
                                j -= 1;
                            } else {
                                break;
                            }
                        }
                    }
                    let res = JsVal::Array(sorted);
                    let _ = self.assign_target(receiver_expr, res.clone());
                    Ok(res)
                } else {
                    arr.sort_by_key(JsVal::to_js_string);
                    let res = JsVal::Array(arr.clone());
                    let _ = self.assign_target(receiver_expr, res.clone());
                    Ok(res)
                }
            }
            _ => Err(self.err(format!("unsupported Array method '{method}'"))),
        }
    }

    fn call_string_method(
        &mut self,
        s: &str,
        method: &str,
        args: Vec<JsVal>,
    ) -> Result<JsVal, EngineError> {
        self.tick()?;
        let chars: Vec<char> = s.chars().collect();
        let len = chars.len() as isize;
        Ok(match method {
            "trim" => JsVal::Str(s.trim().to_string()),
            "trimStart" => JsVal::Str(s.trim_start().to_string()),
            "trimEnd" => JsVal::Str(s.trim_end().to_string()),
            "toUpperCase" => JsVal::Str(s.to_uppercase()),
            "toLowerCase" => JsVal::Str(s.to_lowercase()),
            "includes" => {
                let needle = args.first().map(JsVal::to_js_string).unwrap_or_default();
                JsVal::Bool(s.contains(&needle))
            }
            "startsWith" => {
                let needle = args.first().map(JsVal::to_js_string).unwrap_or_default();
                JsVal::Bool(s.starts_with(&needle))
            }
            "endsWith" => {
                let needle = args.first().map(JsVal::to_js_string).unwrap_or_default();
                JsVal::Bool(s.ends_with(&needle))
            }
            "indexOf" => {
                let needle = args.first().map(JsVal::to_js_string).unwrap_or_default();
                let pos = s
                    .find(&needle)
                    .map(|byte_idx| s.get(..byte_idx).map_or(0, |p| p.chars().count()) as f64)
                    .unwrap_or(-1.0);
                JsVal::Number(pos)
            }
            "lastIndexOf" => {
                let needle = args.first().map(JsVal::to_js_string).unwrap_or_default();
                let pos = s
                    .rfind(&needle)
                    .map(|byte_idx| s.get(..byte_idx).map_or(0, |p| p.chars().count()) as f64)
                    .unwrap_or(-1.0);
                JsVal::Number(pos)
            }
            "split" => {
                let sep = args.first().map(JsVal::to_js_string).unwrap_or_default();
                let parts = if sep.is_empty() {
                    s.chars().map(|c| JsVal::Str(c.to_string())).collect()
                } else {
                    s.split(&sep).map(|p| JsVal::Str(p.to_string())).collect()
                };
                JsVal::Array(parts)
            }
            "slice" => {
                let start = normalize_slice_idx(
                    args.first().map(|v| v.to_f64() as isize).unwrap_or(0),
                    len,
                );
                let end = normalize_slice_idx(
                    args.get(1).map(|v| v.to_f64() as isize).unwrap_or(len),
                    len,
                );
                if start >= end {
                    JsVal::Str(String::new())
                } else {
                    JsVal::Str(chars.get(start..end).unwrap_or(&[]).iter().collect())
                }
            }
            "substring" => {
                let a =
                    (args.first().map(|v| v.to_f64() as isize).unwrap_or(0)).clamp(0, len) as usize;
                let b = (args.get(1).map(|v| v.to_f64() as isize).unwrap_or(len)).clamp(0, len)
                    as usize;
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                JsVal::Str(chars.get(lo..hi).unwrap_or(&[]).iter().collect())
            }
            "replace" => {
                let rep = args.get(1).map(JsVal::to_js_string).unwrap_or_default();
                match args.first() {
                    Some(JsVal::Regex(pat, flags)) => {
                        let re = build_js_regex(pat, flags).map_err(|e| self.err(e))?;
                        let replaced = if flags.contains('g') {
                            re.replace_all(s, rep.as_str()).to_string()
                        } else {
                            re.replace(s, rep.as_str()).to_string()
                        };
                        JsVal::Str(replaced)
                    }
                    other => {
                        let pat = other.map(JsVal::to_js_string).unwrap_or_default();
                        JsVal::Str(s.replacen(&pat, &rep, 1))
                    }
                }
            }
            "replaceAll" => {
                let pat = args.first().map(JsVal::to_js_string).unwrap_or_default();
                let rep = args.get(1).map(JsVal::to_js_string).unwrap_or_default();
                let est = if pat.is_empty() {
                    s.len()
                        .saturating_add(rep.len().saturating_mul(chars.len().saturating_add(1)))
                } else {
                    let matches = s.matches(&pat).count();
                    s.len()
                        .saturating_sub(matches.saturating_mul(pat.len()))
                        .saturating_add(matches.saturating_mul(rep.len()))
                };
                self.reserve_bytes(est)?;
                JsVal::Str(s.replace(&pat, &rep))
            }
            "repeat" => {
                let raw_count = args.first().map(JsVal::to_f64).unwrap_or(0.0);
                if !raw_count.is_finite() || raw_count < 0.0 {
                    return Err(self.err("Invalid count value for String.prototype.repeat"));
                }
                let count = raw_count as usize;
                let total_bytes =
                    s.len()
                        .checked_mul(count)
                        .ok_or(EngineError::CodeSandboxMemoryExceeded {
                            node: self.node_name.to_string(),
                            max_bytes: DEFAULT_CODE_MAX_STRING_BYTES,
                        })?;
                self.reserve_bytes(total_bytes)?;
                JsVal::Str(s.repeat(count))
            }
            "padStart" => {
                let raw_target = args.first().map(JsVal::to_f64).unwrap_or(0.0);
                if !raw_target.is_finite() || raw_target > (DEFAULT_CODE_MAX_STRING_BYTES as f64) {
                    return Err(EngineError::CodeSandboxMemoryExceeded {
                        node: self.node_name.to_string(),
                        max_bytes: DEFAULT_CODE_MAX_STRING_BYTES,
                    });
                }
                let target_len = raw_target.max(0.0) as usize;
                let pad = args
                    .get(1)
                    .map(JsVal::to_js_string)
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| " ".to_string());
                let cur = chars.len();
                if cur >= target_len {
                    JsVal::Str(s.to_string())
                } else {
                    let needed = target_len - cur;
                    self.reserve_bytes(s.len().saturating_add(needed.saturating_mul(4)))?;
                    let prefix: String = pad.chars().cycle().take(needed).collect();
                    JsVal::Str(format!("{prefix}{s}"))
                }
            }
            "padEnd" => {
                let raw_target = args.first().map(JsVal::to_f64).unwrap_or(0.0);
                if !raw_target.is_finite() || raw_target > (DEFAULT_CODE_MAX_STRING_BYTES as f64) {
                    return Err(EngineError::CodeSandboxMemoryExceeded {
                        node: self.node_name.to_string(),
                        max_bytes: DEFAULT_CODE_MAX_STRING_BYTES,
                    });
                }
                let target_len = raw_target.max(0.0) as usize;
                let pad = args
                    .get(1)
                    .map(JsVal::to_js_string)
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| " ".to_string());
                let cur = chars.len();
                if cur >= target_len {
                    JsVal::Str(s.to_string())
                } else {
                    let needed = target_len - cur;
                    self.reserve_bytes(s.len().saturating_add(needed.saturating_mul(4)))?;
                    let suffix: String = pad.chars().cycle().take(needed).collect();
                    JsVal::Str(format!("{s}{suffix}"))
                }
            }
            "charAt" => {
                let idx = args.first().map(|v| v.to_f64() as usize).unwrap_or(0);
                JsVal::Str(chars.get(idx).map(|c| c.to_string()).unwrap_or_default())
            }
            "match" => match args.first() {
                Some(JsVal::Regex(pat, flags)) => {
                    let re = build_js_regex(pat, flags).map_err(|e| self.err(e))?;
                    if flags.contains('g') {
                        let matches: Vec<JsVal> = re
                            .find_iter(s)
                            .map(|m| JsVal::Str(m.as_str().to_string()))
                            .collect();
                        if matches.is_empty() {
                            JsVal::Null
                        } else {
                            JsVal::Array(matches)
                        }
                    } else {
                        match re.captures(s) {
                            Some(caps) => JsVal::Array(
                                caps.iter()
                                    .map(|m| {
                                        m.map(|mm| JsVal::Str(mm.as_str().to_string()))
                                            .unwrap_or(JsVal::Undefined)
                                    })
                                    .collect(),
                            ),
                            None => JsVal::Null,
                        }
                    }
                }
                _ => JsVal::Null,
            },
            _ => return Err(self.err(format!("unsupported String method '{method}'"))),
        })
    }

    fn call_date_method(&self, ms: i64, method: &str) -> JsVal {
        let dt = Utc.timestamp_millis_opt(ms).single().unwrap_or_else(|| {
            Utc.timestamp_millis_opt(0)
                .single()
                .unwrap_or_else(Utc::now)
        });
        match method {
            "toISOString" => JsVal::Str(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            "getTime" => JsVal::Number(ms as f64),
            "getUTCFullYear" | "getFullYear" => JsVal::Number(dt.year() as f64),
            "getUTCMonth" | "getMonth" => JsVal::Number(dt.month0() as f64),
            "getUTCDate" | "getDate" => JsVal::Number(dt.day() as f64),
            "getUTCDay" | "getDay" => JsVal::Number(dt.weekday().num_days_from_sunday() as f64),
            "getUTCHours" | "getHours" => JsVal::Number(dt.hour() as f64),
            "getUTCMinutes" | "getMinutes" => JsVal::Number(dt.minute() as f64),
            "getUTCSeconds" | "getSeconds" => JsVal::Number(dt.second() as f64),
            _ => JsVal::Undefined,
        }
    }
    fn js_add_checked(&mut self, l: &JsVal, r: &JsVal) -> Result<JsVal, EngineError> {
        if matches!(l, JsVal::Str(_)) || matches!(r, JsVal::Str(_)) {
            let ls = l.to_js_string();
            let rs = r.to_js_string();
            let total = ls.len().saturating_add(rs.len());
            self.reserve_bytes(total)?;
            let mut out = String::with_capacity(total);
            out.push_str(&ls);
            out.push_str(&rs);
            Ok(JsVal::Str(out))
        } else {
            Ok(JsVal::Number(l.to_f64() + r.to_f64()))
        }
    }
}

fn strip_proto_keys_js(val: JsVal) -> JsVal {
    match val {
        JsVal::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                if !is_forbidden_proto_key(&k) {
                    out.insert(k, strip_proto_keys_js(v));
                }
            }
            JsVal::Object(out)
        }
        JsVal::Array(arr) => JsVal::Array(arr.into_iter().map(strip_proto_keys_js).collect()),
        other => other,
    }
}

fn wrap_n8n_js_item(v: &Value) -> JsVal {
    let mut obj = BTreeMap::new();
    obj.insert("json".into(), JsVal::from_json(v));
    JsVal::Object(obj)
}

fn set_prop_on(target: &mut JsVal, key: &JsVal, val: JsVal) {
    match target {
        JsVal::Object(map) => {
            let ks = key.to_js_string();
            if !is_forbidden_proto_key(&ks) {
                map.insert(ks, val);
            }
        }
        JsVal::Array(arr) => {
            let idx = key.to_f64();
            if idx.is_finite() && idx >= 0.0 {
                let u = idx as usize;
                if u < arr.len() {
                    if let Some(slot) = arr.get_mut(u) {
                        *slot = val;
                    }
                } else if u == arr.len() && u < MAX_ARRAY_LEN {
                    arr.push(val);
                }
            }
        }
        _ => {}
    }
}

fn normalize_slice_idx(idx: isize, len: isize) -> usize {
    let adjusted = if idx < 0 { len + idx } else { idx };
    adjusted.clamp(0, len) as usize
}

fn strict_eq(l: &JsVal, r: &JsVal) -> bool {
    match (l, r) {
        (JsVal::Undefined, JsVal::Undefined) | (JsVal::Null, JsVal::Null) => true,
        (JsVal::Bool(a), JsVal::Bool(b)) => a == b,
        (JsVal::Number(a), JsVal::Number(b)) => a == b,
        (JsVal::Str(a), JsVal::Str(b)) => a == b,
        (JsVal::Date(a), JsVal::Date(b)) => a == b,
        _ => false,
    }
}

fn loose_eq(l: &JsVal, r: &JsVal) -> bool {
    match (l, r) {
        (JsVal::Null, JsVal::Undefined) | (JsVal::Undefined, JsVal::Null) => true,
        (JsVal::Number(_), JsVal::Str(_))
        | (JsVal::Str(_), JsVal::Number(_))
        | (JsVal::Bool(_), _)
        | (_, JsVal::Bool(_)) => l.to_f64() == r.to_f64(),
        _ => strict_eq(l, r),
    }
}

fn js_cmp(l: &JsVal, r: &JsVal) -> Option<std::cmp::Ordering> {
    match (l, r) {
        (JsVal::Str(a), JsVal::Str(b)) => Some(a.cmp(b)),
        _ => l.to_f64().partial_cmp(&r.to_f64()),
    }
}

fn build_js_regex(pat: &str, flags: &str) -> Result<Regex, String> {
    RegexBuilder::new(pat)
        .case_insensitive(flags.contains('i'))
        .multi_line(flags.contains('m'))
        .dot_matches_new_line(flags.contains('s'))
        .size_limit(MAX_REGEX_SIZE_BYTES)
        .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
        .build()
        .map_err(|e| format!("invalid regex '/{pat}/{flags}': {e}"))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%') && i + 2 < bytes.len() {
            let h1 = bytes.get(i + 1).copied().unwrap_or(0);
            let h2 = bytes.get(i + 2).copied().unwrap_or(0);
            if let Ok(hex_str) = std::str::from_utf8(&[h1, h2]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}
