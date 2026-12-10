use crate::error::EngineError;
use crate::expr::{get_dot_path, value_to_string};
use crate::nodes::NodeExecOutcome;
use crate::workflow::{OnErrorMode, WorkflowNode};
use serde_json::{json, Map, Number, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Hard cap on structured format input/output byte size (2 MiB).
pub const MAX_FORMAT_BYTES: usize = 2 * 1024 * 1024;
/// Hard cap on structured format nesting depth (prevents stack overflow / recursion bombs).
pub const MAX_FORMAT_DEPTH: usize = 64;
/// Hard cap on total parsed/emitted JSON nodes per document (prevents expansion bombs).
pub const MAX_FORMAT_NODES: usize = 100_000;

struct FormatBudget {
    max_depth: usize,
    remaining_nodes: usize,
    max_bytes: usize,
}

impl FormatBudget {
    fn new(max_bytes: usize, max_depth: usize, max_nodes: usize) -> Self {
        Self {
            max_depth,
            remaining_nodes: max_nodes,
            max_bytes,
        }
    }

    fn check_depth(&self, depth: usize, format: &str) -> Result<(), EngineError> {
        if depth > self.max_depth {
            return Err(EngineError::InvalidInput(format!(
                "{format} nesting depth exceeded maximum allowed ({})",
                self.max_depth
            )));
        }
        Ok(())
    }

    fn consume_node(&mut self, format: &str) -> Result<(), EngineError> {
        if self.remaining_nodes == 0 {
            return Err(EngineError::InvalidInput(format!(
                "{format} node budget exceeded maximum allowed"
            )));
        }
        self.remaining_nodes -= 1;
        Ok(())
    }

    fn check_output_len(&self, len: usize, format: &str) -> Result<(), EngineError> {
        if len > self.max_bytes {
            return Err(EngineError::InvalidInput(format!(
                "{format} serialized output exceeded maximum size ({} bytes)",
                self.max_bytes
            )));
        }
        Ok(())
    }
}

// ============================================================================
// 1. YAML Parser & Serializer (Pure Rust, Deterministic, Depth/Size Capped)
// ============================================================================

/// Parses a YAML string into a deterministic [`Value`] enforcing default size/depth/node caps.
pub fn parse_yaml_strict(input: &str) -> Result<Value, EngineError> {
    parse_yaml_with_limits(input, MAX_FORMAT_BYTES, MAX_FORMAT_DEPTH, MAX_FORMAT_NODES)
}

/// Parses a YAML string with explicit size, depth, and node-count caps.
pub fn parse_yaml_with_limits(
    input: &str,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Value, EngineError> {
    if input.len() > max_bytes {
        return Err(EngineError::InvalidInput(format!(
            "YAML input exceeded maximum size ({max_bytes} bytes)"
        )));
    }
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let raw_lines: Vec<&str> = normalized.lines().collect();
    let mut lines: Vec<YamlLine> = Vec::with_capacity(raw_lines.len());
    for (idx, line) in raw_lines.iter().enumerate() {
        let mut indent = 0usize;
        for ch in line.chars() {
            match ch {
                ' ' => indent += 1,
                '\t' => {
                    return Err(EngineError::InvalidInput(format!(
                        "YAML line {}: tab characters are not allowed for indentation",
                        idx + 1
                    )));
                }
                _ => break,
            }
        }
        let rest = line.get(indent..).unwrap_or("");
        lines.push(YamlLine {
            line_no: idx + 1,
            indent,
            raw: (*line).to_string(),
            text: rest.to_string(),
        });
    }

    let mut parser = YamlParser {
        lines,
        pos: 0,
        budget: FormatBudget::new(max_bytes, max_depth, max_nodes),
    };
    parser.skip_ignored_and_doc_start();
    if parser.is_eof() {
        return Ok(Value::Null);
    }
    let val = parser.parse_node(0, 0)?;
    parser.skip_ignored_and_doc_end();
    if !parser.is_eof() {
        if let Some(cur) = parser.current() {
            return Err(EngineError::InvalidInput(format!(
                "YAML line {}: unexpected trailing content '{}'",
                cur.line_no, cur.text
            )));
        }
    }
    Ok(val)
}

#[derive(Debug, Clone)]
struct YamlLine {
    line_no: usize,
    indent: usize,
    raw: String,
    text: String,
}

struct YamlParser {
    lines: Vec<YamlLine>,
    pos: usize,
    budget: FormatBudget,
}

impl YamlParser {
    fn is_eof(&self) -> bool {
        self.pos >= self.lines.len()
    }

    fn current(&self) -> Option<&YamlLine> {
        self.lines.get(self.pos)
    }

    fn skip_ignored(&mut self) {
        while let Some(line) = self.current() {
            let t = line.text.trim();
            if t.is_empty() || t.starts_with('#') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_ignored_and_doc_start(&mut self) {
        self.skip_ignored();
        if let Some(line) = self.current() {
            if line.indent == 0
                && (line.text.trim() == "---" || line.text.trim().starts_with("--- "))
            {
                let rest = line.text.trim().strip_prefix("---").unwrap_or("").trim();
                if rest.is_empty() || rest.starts_with('#') {
                    self.pos += 1;
                    self.skip_ignored();
                }
            }
        }
    }

    fn skip_ignored_and_doc_end(&mut self) {
        self.skip_ignored();
        if let Some(line) = self.current() {
            if line.indent == 0 && line.text.trim() == "..." {
                self.pos += 1;
                self.skip_ignored();
            }
        }
    }

    fn parse_node(&mut self, min_indent: usize, depth: usize) -> Result<Value, EngineError> {
        self.budget.check_depth(depth, "YAML")?;
        self.budget.consume_node("YAML")?;
        self.skip_ignored();
        let Some(line) = self.current().cloned() else {
            return Ok(Value::Null);
        };
        if line.indent < min_indent {
            return Ok(Value::Null);
        }
        if line.indent == 0 && line.text.trim() == "..." {
            return Ok(Value::Null);
        }

        let trimmed = strip_yaml_comment(&line.text).trim();
        if trimmed.starts_with('&') || trimmed.starts_with('*') {
            return Err(EngineError::InvalidInput(format!(
                "YAML line {}: anchors/aliases are disabled for alias-bomb protection",
                line.line_no
            )));
        }

        // Flow collection starting on this line
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            let combined = self.collect_flow_block(line.line_no)?;
            return parse_yaml_flow_value(&combined, depth, &mut self.budget);
        }

        // Block sequence item (`- ` or bare `-`)
        if is_yaml_seq_item(&line.text) {
            return self.parse_block_sequence(line.indent, depth);
        }

        // Block mapping (`key: ...`)
        if find_yaml_mapping_colon(&line.text).is_some() {
            return self.parse_block_mapping(line.indent, depth);
        }

        // Single scalar line
        self.pos += 1;
        parse_yaml_scalar(trimmed, line.line_no)
    }

    fn collect_flow_block(&mut self, start_line: usize) -> Result<String, EngineError> {
        let mut combined = String::new();
        let mut depth_brace = 0i32;
        let mut depth_bracket = 0i32;
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;

        while let Some(line) = self.current().cloned() {
            let cleaned = strip_yaml_comment(&line.text);
            if !combined.is_empty() {
                combined.push(' ');
            }
            combined.push_str(cleaned.trim());
            self.pos += 1;

            for ch in cleaned.chars() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if in_double {
                    match ch {
                        '\\' => escaped = true,
                        '"' => in_double = false,
                        _ => {}
                    }
                    continue;
                }
                if in_single {
                    if ch == '\'' {
                        in_single = false;
                    }
                    continue;
                }
                match ch {
                    '"' => in_double = true,
                    '\'' => in_single = true,
                    '{' => depth_brace += 1,
                    '}' => depth_brace -= 1,
                    '[' => depth_bracket += 1,
                    ']' => depth_bracket -= 1,
                    _ => {}
                }
            }
            if depth_brace < 0 || depth_bracket < 0 {
                return Err(EngineError::InvalidInput(format!(
                    "YAML line {}: mismatched closing flow delimiter",
                    line.line_no
                )));
            }
            if depth_brace == 0 && depth_bracket == 0 && !in_single && !in_double {
                return Ok(combined);
            }
        }
        Err(EngineError::InvalidInput(format!(
            "YAML line {start_line}: unterminated flow collection"
        )))
    }

    fn parse_block_sequence(
        &mut self,
        seq_indent: usize,
        depth: usize,
    ) -> Result<Value, EngineError> {
        self.budget.check_depth(depth, "YAML")?;
        let mut items = Vec::new();
        loop {
            self.skip_ignored();
            let Some(line) = self.current().cloned() else {
                break;
            };
            if line.indent < seq_indent {
                break;
            }
            if line.indent > seq_indent {
                return Err(EngineError::InvalidInput(format!(
                    "YAML line {}: unexpected indentation in sequence",
                    line.line_no
                )));
            }
            if !is_yaml_seq_item(&line.text) {
                break;
            }
            self.budget.consume_node("YAML")?;
            let after_dash = line.text.get(1..).unwrap_or("");
            let leading_spaces = after_dash.chars().take_while(|c| *c == ' ').count();
            let content = after_dash.get(leading_spaces..).unwrap_or("");
            let content_indent = seq_indent + 1 + leading_spaces;
            let trimmed = strip_yaml_comment(content).trim();

            if trimmed.is_empty() {
                self.pos += 1;
                self.skip_ignored();
                if let Some(next) = self.current() {
                    if next.indent > seq_indent {
                        items.push(self.parse_node(next.indent, depth + 1)?);
                    } else {
                        items.push(Value::Null);
                    }
                } else {
                    items.push(Value::Null);
                }
                continue;
            }

            if trimmed.starts_with('&') || trimmed.starts_with('*') {
                return Err(EngineError::InvalidInput(format!(
                    "YAML line {}: anchors/aliases are disabled for alias-bomb protection",
                    line.line_no
                )));
            }

            // Block scalar inside sequence (`- |` or `- >`)
            if is_yaml_block_scalar_header(trimmed) {
                self.pos += 1;
                let s = self.parse_block_scalar(trimmed, seq_indent)?;
                items.push(Value::String(s));
                continue;
            }

            // Nested sequence on same line (`- - a`)
            if is_yaml_seq_item(content) {
                if let Some(slot) = self.lines.get_mut(self.pos) {
                    slot.indent = content_indent;
                    slot.text = content.to_string();
                }
                items.push(self.parse_block_sequence(content_indent, depth + 1)?);
                continue;
            }

            // Compact nested mapping on same line (`- key: value`)
            if find_yaml_mapping_colon(content).is_some() {
                if let Some(slot) = self.lines.get_mut(self.pos) {
                    slot.indent = content_indent;
                    slot.text = content.to_string();
                }
                items.push(self.parse_block_mapping(content_indent, depth + 1)?);
                continue;
            }

            // Flow collection on same line (`- {a: 1}` or `- [1, 2]`)
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if let Some(slot) = self.lines.get_mut(self.pos) {
                    slot.text = content.to_string();
                }
                let combined = self.collect_flow_block(line.line_no)?;
                items.push(parse_yaml_flow_value(
                    &combined,
                    depth + 1,
                    &mut self.budget,
                )?);
                continue;
            }

            self.pos += 1;
            items.push(parse_yaml_scalar(trimmed, line.line_no)?);
        }
        Ok(Value::Array(items))
    }

    fn parse_block_mapping(
        &mut self,
        map_indent: usize,
        depth: usize,
    ) -> Result<Value, EngineError> {
        self.budget.check_depth(depth, "YAML")?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ignored();
            let Some(line) = self.current().cloned() else {
                break;
            };
            if line.indent < map_indent {
                break;
            }
            if line.indent > map_indent {
                return Err(EngineError::InvalidInput(format!(
                    "YAML line {}: unexpected indentation in mapping",
                    line.line_no
                )));
            }
            if line.indent == 0 && (line.text.trim() == "..." || line.text.trim() == "---") {
                break;
            }
            if is_yaml_seq_item(&line.text) {
                break;
            }
            let Some(colon_pos) = find_yaml_mapping_colon(&line.text) else {
                return Err(EngineError::InvalidInput(format!(
                    "YAML line {}: expected 'key: value' mapping entry, got '{}'",
                    line.line_no, line.text
                )));
            };
            self.budget.consume_node("YAML")?;
            let raw_key = line.text.get(..colon_pos).unwrap_or("").trim();
            let key = parse_yaml_key(raw_key, line.line_no)?;
            let after_colon = line.text.get(colon_pos + 1..).unwrap_or("");
            let trimmed_val = strip_yaml_comment(after_colon).trim();

            if trimmed_val.starts_with('&') || trimmed_val.starts_with('*') {
                return Err(EngineError::InvalidInput(format!(
                    "YAML line {}: anchors/aliases are disabled for alias-bomb protection",
                    line.line_no
                )));
            }

            self.pos += 1;
            let val = if trimmed_val.is_empty() {
                self.skip_ignored();
                if let Some(next) = self.current() {
                    if next.indent > map_indent
                        || (next.indent == map_indent && is_yaml_seq_item(&next.text))
                    {
                        self.parse_node(next.indent, depth + 1)?
                    } else {
                        Value::Null
                    }
                } else {
                    Value::Null
                }
            } else if is_yaml_block_scalar_header(trimmed_val) {
                Value::String(self.parse_block_scalar(trimmed_val, map_indent)?)
            } else if trimmed_val.starts_with('{') || trimmed_val.starts_with('[') {
                // Step back with text set to flow portion so multi-line flow works seamlessly
                self.pos -= 1;
                if let Some(slot) = self.lines.get_mut(self.pos) {
                    slot.text = after_colon.trim().to_string();
                }
                let combined = self.collect_flow_block(line.line_no)?;
                parse_yaml_flow_value(&combined, depth + 1, &mut self.budget)?
            } else {
                parse_yaml_scalar(trimmed_val, line.line_no)?
            };

            map.insert(key, val);
        }
        let mut out = Map::new();
        for (k, v) in map {
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }

    fn parse_block_scalar(
        &mut self,
        header: &str,
        parent_indent: usize,
    ) -> Result<String, EngineError> {
        let folded = header.starts_with('>');
        let chomp = if header.contains('-') {
            BlockChomp::Strip
        } else if header.contains('+') {
            BlockChomp::Keep
        } else {
            BlockChomp::Clip
        };

        let mut block_indent: Option<usize> = None;
        let mut collected: Vec<String> = Vec::new();
        while let Some(line) = self.current() {
            if line.text.trim().is_empty() {
                collected.push(String::new());
                self.pos += 1;
                continue;
            }
            let base = match block_indent {
                Some(b) => b,
                None => {
                    if line.indent <= parent_indent {
                        break;
                    }
                    block_indent = Some(line.indent);
                    line.indent
                }
            };
            if line.indent < base {
                break;
            }
            let content = line.raw.get(base..).unwrap_or("");
            collected.push(content.to_string());
            self.pos += 1;
        }

        // Trim trailing blank lines according to chomp mode
        let mut trailing_blanks = 0usize;
        while collected.last().is_some_and(|l| l.is_empty()) {
            collected.pop();
            trailing_blanks += 1;
        }

        let mut out = if folded {
            let mut acc = String::new();
            for (i, line) in collected.iter().enumerate() {
                if i > 0 {
                    let prev_empty = collected.get(i - 1).is_some_and(|p| p.is_empty());
                    if line.is_empty() || prev_empty {
                        acc.push('\n');
                    } else {
                        acc.push(' ');
                    }
                }
                acc.push_str(line);
            }
            acc
        } else {
            collected.join("\n")
        };

        match chomp {
            BlockChomp::Strip => {}
            BlockChomp::Clip => {
                if !collected.is_empty() {
                    out.push('\n');
                }
            }
            BlockChomp::Keep => {
                if !collected.is_empty() {
                    out.push('\n');
                }
                for _ in 0..trailing_blanks {
                    out.push('\n');
                }
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Copy)]
enum BlockChomp {
    Strip,
    Clip,
    Keep,
}

fn is_yaml_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn is_yaml_block_scalar_header(s: &str) -> bool {
    matches!(s, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn strip_yaml_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match b {
                b'\\' => escaped = true,
                b'"' => in_double = false,
                _ => {}
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' if i == 0 || bytes.get(i - 1).is_some_and(|prev| *prev == b' ') => {
                return s.get(..i).unwrap_or("");
            }
            _ => {}
        }
    }
    s
}

fn find_yaml_mapping_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match b {
                b'\\' => escaped = true,
                b'"' => in_double = false,
                _ => {}
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'#' if i == 0 || bytes.get(i - 1).is_some_and(|p| *p == b' ') => return None,
            b':' if brace_depth == 0 && bracket_depth == 0 => {
                let next = bytes.get(i + 1).copied();
                if next.is_none() || matches!(next, Some(b' ' | b'\t')) {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_yaml_key(raw: &str, line_no: usize) -> Result<String, EngineError> {
    if raw.is_empty() {
        return Err(EngineError::InvalidInput(format!(
            "YAML line {line_no}: empty mapping key"
        )));
    }
    if raw.starts_with('"') || raw.starts_with('\'') {
        match parse_yaml_scalar(raw, line_no)? {
            Value::String(s) => Ok(s),
            other => Ok(value_to_string(&other)),
        }
    } else {
        Ok(raw.to_string())
    }
}

fn parse_yaml_scalar(raw: &str, line_no: usize) -> Result<Value, EngineError> {
    let s = raw.trim();
    if s.is_empty() || s == "null" || s == "Null" || s == "NULL" || s == "~" {
        return Ok(Value::Null);
    }
    if s.starts_with('"') {
        if s.len() < 2 || !s.ends_with('"') {
            return Err(EngineError::InvalidInput(format!(
                "YAML line {line_no}: unterminated double-quoted string"
            )));
        }
        return Ok(Value::String(unescape_double_quoted(
            s.get(1..s.len() - 1).unwrap_or(""),
            line_no,
            "YAML",
        )?));
    }
    if s.starts_with('\'') {
        if s.len() < 2 || !s.ends_with('\'') {
            return Err(EngineError::InvalidInput(format!(
                "YAML line {line_no}: unterminated single-quoted string"
            )));
        }
        let inner = s.get(1..s.len() - 1).unwrap_or("");
        return Ok(Value::String(inner.replace("''", "'")));
    }
    match s {
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        _ => {}
    }
    if let Some(hex_digits) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if let Ok(v) = i64::from_str_radix(hex_digits, 16) {
            return Ok(Value::Number(Number::from(v)));
        }
    }
    if let Ok(i) = s.parse::<i64>() {
        // Preserve leading-zero strings like "007" as strings
        if !(s.len() > 1 && s.starts_with('0')) && !(s.len() > 2 && s.starts_with("-0")) {
            return Ok(Value::Number(Number::from(i)));
        }
    }
    if s.contains('.') || s.contains('e') || s.contains('E') {
        if let Ok(f) = s.parse::<f64>() {
            if f.is_finite() {
                if let Some(num) = Number::from_f64(f) {
                    return Ok(Value::Number(num));
                }
            }
        }
    }
    Ok(Value::String(s.to_string()))
}

fn parse_yaml_flow_value(
    input: &str,
    depth: usize,
    budget: &mut FormatBudget,
) -> Result<Value, EngineError> {
    budget.check_depth(depth, "YAML")?;
    budget.consume_node("YAML")?;
    let s = input.trim();
    if s.starts_with('[') {
        if !s.ends_with(']') {
            return Err(EngineError::InvalidInput(
                "YAML: unterminated flow sequence".into(),
            ));
        }
        let inner = s.get(1..s.len() - 1).unwrap_or("").trim();
        if inner.is_empty() {
            return Ok(Value::Array(Vec::new()));
        }
        let parts = split_flow_items(inner, ',')?;
        let mut arr = Vec::with_capacity(parts.len());
        for p in parts {
            let pt = p.trim();
            if pt.is_empty() {
                continue;
            }
            arr.push(parse_yaml_flow_value(pt, depth + 1, budget)?);
        }
        return Ok(Value::Array(arr));
    }
    if s.starts_with('{') {
        if !s.ends_with('}') {
            return Err(EngineError::InvalidInput(
                "YAML: unterminated flow mapping".into(),
            ));
        }
        let inner = s.get(1..s.len() - 1).unwrap_or("").trim();
        if inner.is_empty() {
            return Ok(Value::Object(Map::new()));
        }
        let parts = split_flow_items(inner, ',')?;
        let mut bmap = BTreeMap::new();
        for p in parts {
            let pt = p.trim();
            if pt.is_empty() {
                continue;
            }
            let Some(colon) = find_flow_colon(pt) else {
                return Err(EngineError::InvalidInput(format!(
                    "YAML: expected 'key: value' inside flow mapping, got '{pt}'"
                )));
            };
            let k = parse_yaml_key(pt.get(..colon).unwrap_or("").trim(), 0)?;
            let v_raw = pt.get(colon + 1..).unwrap_or("").trim();
            let v = if v_raw.is_empty() {
                Value::Null
            } else {
                parse_yaml_flow_value(v_raw, depth + 1, budget)?
            };
            bmap.insert(k, v);
        }
        let mut out = Map::new();
        for (k, v) in bmap {
            out.insert(k, v);
        }
        return Ok(Value::Object(out));
    }
    parse_yaml_scalar(s, 0)
}

fn split_flow_items(s: &str, sep: char) -> Result<Vec<String>, EngineError> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth_brace = 0usize;
    let mut depth_bracket = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in s.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_double {
            cur.push(ch);
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '{' => {
                depth_brace += 1;
                cur.push(ch);
            }
            '}' => {
                if depth_brace == 0 {
                    return Err(EngineError::InvalidInput(
                        "unexpected '}' in flow collection".into(),
                    ));
                }
                depth_brace -= 1;
                cur.push(ch);
            }
            '[' => {
                depth_bracket += 1;
                cur.push(ch);
            }
            ']' => {
                if depth_bracket == 0 {
                    return Err(EngineError::InvalidInput(
                        "unexpected ']' in flow collection".into(),
                    ));
                }
                depth_bracket -= 1;
                cur.push(ch);
            }
            c if c == sep && depth_brace == 0 && depth_bracket == 0 => {
                parts.push(cur);
                cur = String::new();
            }
            other => cur.push(other),
        }
    }
    if in_single || in_double || depth_brace != 0 || depth_bracket != 0 {
        return Err(EngineError::InvalidInput(
            "unterminated string or delimiter in flow collection".into(),
        ));
    }
    parts.push(cur);
    Ok(parts)
}

fn find_flow_colon(s: &str) -> Option<usize> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '{' | '[' => depth += 1,
            '}' | ']' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

/// Serializes a JSON [`Value`] into deterministic canonical YAML enforcing size/depth/node caps.
pub fn serialize_yaml_strict(val: &Value) -> Result<String, EngineError> {
    serialize_yaml_with_limits(val, MAX_FORMAT_BYTES, MAX_FORMAT_DEPTH, MAX_FORMAT_NODES)
}

/// Serializes a JSON [`Value`] into deterministic YAML with explicit size, depth, and node caps.
pub fn serialize_yaml_with_limits(
    val: &Value,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
) -> Result<String, EngineError> {
    let mut out = String::new();
    let mut budget = FormatBudget::new(max_bytes, max_depth, max_nodes);
    write_yaml_value(&mut out, val, 0, 0, &mut budget)?;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    budget.check_output_len(out.len(), "YAML")?;
    Ok(out)
}

fn write_yaml_value(
    out: &mut String,
    val: &Value,
    indent: usize,
    depth: usize,
    budget: &mut FormatBudget,
) -> Result<(), EngineError> {
    budget.check_depth(depth, "YAML")?;
    budget.consume_node("YAML")?;
    budget.check_output_len(out.len(), "YAML")?;

    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&format_yaml_string(s)),
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                    for _ in 0..indent {
                        out.push(' ');
                    }
                }
                match item {
                    Value::Object(m) if !m.is_empty() => {
                        out.push_str("- ");
                        write_yaml_mapping_inline_first(out, m, indent + 2, depth + 1, budget)?;
                    }
                    Value::Array(sub) if !sub.is_empty() => {
                        out.push_str("-\n");
                        for _ in 0..(indent + 2) {
                            out.push(' ');
                        }
                        write_yaml_value(out, item, indent + 2, depth + 1, budget)?;
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value(out, item, indent + 2, depth + 1, budget)?;
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                    for _ in 0..indent {
                        out.push(' ');
                    }
                }
                write_yaml_key(out, k);
                out.push(':');
                match v {
                    Value::Object(m) if !m.is_empty() => {
                        out.push('\n');
                        for _ in 0..(indent + 2) {
                            out.push(' ');
                        }
                        write_yaml_value(out, v, indent + 2, depth + 1, budget)?;
                    }
                    Value::Array(a) if !a.is_empty() => {
                        out.push('\n');
                        for _ in 0..(indent + 2) {
                            out.push(' ');
                        }
                        write_yaml_value(out, v, indent + 2, depth + 1, budget)?;
                    }
                    _ => {
                        out.push(' ');
                        write_yaml_value(out, v, indent + 2, depth + 1, budget)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn write_yaml_mapping_inline_first(
    out: &mut String,
    map: &Map<String, Value>,
    indent: usize,
    depth: usize,
    budget: &mut FormatBudget,
) -> Result<(), EngineError> {
    let sorted: BTreeMap<&String, &Value> = map.iter().collect();
    for (i, (k, v)) in sorted.into_iter().enumerate() {
        if i > 0 {
            out.push('\n');
            for _ in 0..indent {
                out.push(' ');
            }
        }
        write_yaml_key(out, k);
        out.push(':');
        match v {
            Value::Object(m) if !m.is_empty() => {
                out.push('\n');
                for _ in 0..(indent + 2) {
                    out.push(' ');
                }
                write_yaml_value(out, v, indent + 2, depth + 1, budget)?;
            }
            Value::Array(a) if !a.is_empty() => {
                out.push('\n');
                for _ in 0..(indent + 2) {
                    out.push(' ');
                }
                write_yaml_value(out, v, indent + 2, depth + 1, budget)?;
            }
            _ => {
                out.push(' ');
                write_yaml_value(out, v, indent + 2, depth + 1, budget)?;
            }
        }
    }
    Ok(())
}

fn write_yaml_key(out: &mut String, key: &str) {
    let safe_bare = !key.is_empty()
        && !matches!(
            key,
            "true" | "false" | "null" | "~" | "True" | "False" | "Null" | "TRUE" | "FALSE" | "NULL"
        )
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && key.parse::<f64>().is_err();
    if safe_bare {
        out.push_str(key);
    } else {
        out.push_str(&escape_double_quoted(key));
    }
}

fn format_yaml_string(s: &str) -> String {
    if s.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quote = s.starts_with(' ')
        || s.ends_with(' ')
        || s.contains('\n')
        || s.contains('\r')
        || s.contains('\t')
        || s.contains(": ")
        || s.ends_with(':')
        || s.contains(" #")
        || s.starts_with('#')
        || s.starts_with('-')
        || s.starts_with('?')
        || s.starts_with('[')
        || s.starts_with(']')
        || s.starts_with('{')
        || s.starts_with('}')
        || s.starts_with(',')
        || s.starts_with('&')
        || s.starts_with('*')
        || s.starts_with('!')
        || s.starts_with('|')
        || s.starts_with('>')
        || s.starts_with('\'')
        || s.starts_with('"')
        || s.starts_with('%')
        || s.starts_with('@')
        || s.starts_with('`')
        || matches!(
            s,
            "null" | "Null" | "NULL" | "~" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
        )
        || s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok()
        || s.starts_with("0x")
        || s.starts_with("0X");
    if needs_quote {
        escape_double_quoted(s)
    } else {
        s.to_string()
    }
}

fn escape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unescape_double_quoted(s: &str, line_no: usize, format: &str) -> Result<String, EngineError> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(EngineError::InvalidInput(format!(
                "{format} line {line_no}: trailing backslash escape"
            )));
        };
        match esc {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000C}'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'u' => {
                let mut hex_buf = String::with_capacity(4);
                for _ in 0..4 {
                    if let Some(hc) = chars.next() {
                        hex_buf.push(hc);
                    }
                }
                let cp = u32::from_str_radix(&hex_buf, 16).map_err(|_| {
                    EngineError::InvalidInput(format!(
                        "{format} line {line_no}: invalid \\u escape '\\u{hex_buf}'"
                    ))
                })?;
                let c = char::from_u32(cp).ok_or_else(|| {
                    EngineError::InvalidInput(format!(
                        "{format} line {line_no}: invalid Unicode scalar U+{cp:04X}"
                    ))
                })?;
                out.push(c);
            }
            'U' => {
                let mut hex_buf = String::with_capacity(8);
                for _ in 0..8 {
                    if let Some(hc) = chars.next() {
                        hex_buf.push(hc);
                    }
                }
                let cp = u32::from_str_radix(&hex_buf, 16).map_err(|_| {
                    EngineError::InvalidInput(format!(
                        "{format} line {line_no}: invalid \\U escape '\\U{hex_buf}'"
                    ))
                })?;
                let c = char::from_u32(cp).ok_or_else(|| {
                    EngineError::InvalidInput(format!(
                        "{format} line {line_no}: invalid Unicode scalar U+{cp:08X}"
                    ))
                })?;
                out.push(c);
            }
            other => {
                return Err(EngineError::InvalidInput(format!(
                    "{format} line {line_no}: unsupported escape '\\{other}'"
                )));
            }
        }
    }
    Ok(out)
}

// ============================================================================
// 2. TOML v1.0 Parser & Serializer (Pure Rust, Deterministic, Depth/Size Capped)
// ============================================================================

/// Parses a TOML v1.0 document into a deterministic JSON [`Value`] enforcing size/depth/node caps.
pub fn parse_toml_strict(input: &str) -> Result<Value, EngineError> {
    parse_toml_with_limits(input, MAX_FORMAT_BYTES, MAX_FORMAT_DEPTH, MAX_FORMAT_NODES)
}

/// Parses a TOML document with explicit size, depth, and node-count caps.
pub fn parse_toml_with_limits(
    input: &str,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Value, EngineError> {
    if input.len() > max_bytes {
        return Err(EngineError::InvalidInput(format!(
            "TOML input exceeded maximum size ({max_bytes} bytes)"
        )));
    }
    let mut parser = TomlParser {
        src: input,
        pos: 0,
        budget: FormatBudget::new(max_bytes, max_depth, max_nodes),
        explicit_tables: BTreeSet::new(),
    };
    parser.parse_document()
}

struct TomlParser<'a> {
    src: &'a str,
    pos: usize,
    budget: FormatBudget,
    explicit_tables: BTreeSet<Vec<String>>,
}

impl<'a> TomlParser<'a> {
    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if ch == ' ' || ch == '\t' {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(ch) = self.peek() {
                if matches!(ch, ' ' | '\t' | '\n' | '\r') {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some('#') {
                while let Some(ch) = self.bump() {
                    if ch == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn expect_line_end(&mut self) -> Result<(), EngineError> {
        self.skip_ws();
        if self.peek() == Some('#') {
            while let Some(ch) = self.bump() {
                if ch == '\n' {
                    return Ok(());
                }
            }
            return Ok(());
        }
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.bump();
                Ok(())
            }
            Some('\r') => {
                self.bump();
                if self.peek() == Some('\n') {
                    self.bump();
                }
                Ok(())
            }
            Some(other) => Err(EngineError::InvalidInput(format!(
                "TOML: unexpected trailing character '{other}' at byte {}",
                self.pos
            ))),
        }
    }

    fn parse_document(&mut self) -> Result<Value, EngineError> {
        let mut root = Value::Object(Map::new());
        let mut current_table_path: Vec<String> = Vec::new();
        let mut current_is_array_elem = false;

        loop {
            self.skip_ws_and_comments();
            let Some(ch) = self.peek() else {
                break;
            };
            if ch == '[' {
                self.bump();
                let is_array_table = if self.peek() == Some('[') {
                    self.bump();
                    true
                } else {
                    false
                };
                self.skip_ws();
                let path = self.parse_dotted_key()?;
                self.budget.check_depth(path.len(), "TOML")?;
                self.skip_ws();
                if self.bump() != Some(']') {
                    return Err(EngineError::InvalidInput(
                        "TOML: expected closing ']' in table header".into(),
                    ));
                }
                if is_array_table && self.bump() != Some(']') {
                    return Err(EngineError::InvalidInput(
                        "TOML: expected closing ']]' in array-of-tables header".into(),
                    ));
                }
                self.expect_line_end()?;
                self.budget.consume_node("TOML")?;

                if is_array_table {
                    ensure_toml_array_table(&mut root, &path)?;
                } else {
                    if !self.explicit_tables.insert(path.clone()) {
                        return Err(EngineError::InvalidInput(format!(
                            "TOML: duplicate table definition '[{}]'",
                            path.join(".")
                        )));
                    }
                    ensure_toml_table(&mut root, &path)?;
                }
                current_table_path = path;
                current_is_array_elem = is_array_table;
            } else {
                let key_path = self.parse_dotted_key()?;
                self.budget.check_depth(
                    current_table_path.len().saturating_add(key_path.len()),
                    "TOML",
                )?;
                self.skip_ws();
                if self.bump() != Some('=') {
                    return Err(EngineError::InvalidInput(format!(
                        "TOML: expected '=' after key '{}'",
                        key_path.join(".")
                    )));
                }
                self.skip_ws();
                let val_depth = current_table_path.len().saturating_add(key_path.len());
                let val = self.parse_value(val_depth)?;
                self.expect_line_end()?;

                let target_map =
                    resolve_toml_target_mut(&mut root, &current_table_path, current_is_array_elem)?;
                insert_toml_dotted(target_map, &key_path, val)?;
            }
        }

        Ok(sort_value_keys(root))
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>, EngineError> {
        let mut parts = Vec::new();
        loop {
            self.skip_ws();
            let part = self.parse_single_key()?;
            parts.push(part);
            self.skip_ws();
            if self.peek() == Some('.') {
                self.bump();
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_single_key(&mut self) -> Result<String, EngineError> {
        match self.peek() {
            Some('"') => self.parse_basic_string(),
            Some('\'') => self.parse_literal_string(),
            Some(_) => {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        self.bump();
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(EngineError::InvalidInput(format!(
                        "TOML: expected key at byte {}",
                        self.pos
                    )));
                }
                Ok(self.src.get(start..self.pos).unwrap_or("").to_string())
            }
            None => Err(EngineError::InvalidInput(
                "TOML: unexpected EOF while parsing key".into(),
            )),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, EngineError> {
        self.budget.check_depth(depth, "TOML")?;
        self.budget.consume_node("TOML")?;
        let Some(ch) = self.peek() else {
            return Err(EngineError::InvalidInput(
                "TOML: unexpected EOF while parsing value".into(),
            ));
        };
        match ch {
            '"' => {
                if self.rest().starts_with("\"\"\"") {
                    Ok(Value::String(self.parse_multiline_basic_string()?))
                } else {
                    Ok(Value::String(self.parse_basic_string()?))
                }
            }
            '\'' => {
                if self.rest().starts_with("'''") {
                    Ok(Value::String(self.parse_multiline_literal_string()?))
                } else {
                    Ok(Value::String(self.parse_literal_string()?))
                }
            }
            '[' => self.parse_array(depth + 1),
            '{' => self.parse_inline_table(depth + 1),
            _ => self.parse_bare_value(),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, EngineError> {
        self.bump(); // opening '"'
        let mut raw = String::new();
        let mut escaped = false;
        while let Some(ch) = self.bump() {
            if escaped {
                raw.push('\\');
                raw.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => return unescape_double_quoted(&raw, 0, "TOML"),
                '\n' | '\r' => {
                    return Err(EngineError::InvalidInput(
                        "TOML: unescaped newline in single-line basic string".into(),
                    ));
                }
                other => raw.push(other),
            }
        }
        Err(EngineError::InvalidInput(
            "TOML: unterminated basic string".into(),
        ))
    }

    fn parse_multiline_basic_string(&mut self) -> Result<String, EngineError> {
        self.pos += 3; // opening """
        if self.rest().starts_with("\r\n") {
            self.pos += 2;
        } else if self.peek() == Some('\n') {
            self.bump();
        }
        let mut raw = String::new();
        while !self.rest().is_empty() {
            if self.rest().starts_with("\"\"\"") {
                self.pos += 3;
                return unescape_double_quoted(&raw, 0, "TOML");
            }
            let Some(ch) = self.bump() else { break };
            if ch == '\\' {
                // Line-ending backslash trims newline and whitespace
                let look = self.rest();
                let mut ws_len = 0usize;
                let mut saw_nl = false;
                for c in look.chars() {
                    if c == ' ' || c == '\t' || c == '\r' {
                        ws_len += c.len_utf8();
                    } else if c == '\n' {
                        ws_len += 1;
                        saw_nl = true;
                        break;
                    } else {
                        break;
                    }
                }
                if saw_nl {
                    self.pos += ws_len;
                    while let Some(c) = self.peek() {
                        if matches!(c, ' ' | '\t' | '\n' | '\r') {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    continue;
                }
                raw.push('\\');
                if let Some(esc) = self.bump() {
                    raw.push(esc);
                }
            } else {
                raw.push(ch);
            }
        }
        Err(EngineError::InvalidInput(
            "TOML: unterminated multiline basic string".into(),
        ))
    }

    fn parse_literal_string(&mut self) -> Result<String, EngineError> {
        self.bump(); // opening '\''
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '\'' => return Ok(out),
                '\n' | '\r' => {
                    return Err(EngineError::InvalidInput(
                        "TOML: newline not allowed in single-line literal string".into(),
                    ));
                }
                other => out.push(other),
            }
        }
        Err(EngineError::InvalidInput(
            "TOML: unterminated literal string".into(),
        ))
    }

    fn parse_multiline_literal_string(&mut self) -> Result<String, EngineError> {
        self.pos += 3; // opening '''
        if self.rest().starts_with("\r\n") {
            self.pos += 2;
        } else if self.peek() == Some('\n') {
            self.bump();
        }
        let mut out = String::new();
        while !self.rest().is_empty() {
            if self.rest().starts_with("'''") {
                self.pos += 3;
                return Ok(out);
            }
            if let Some(ch) = self.bump() {
                out.push(ch);
            }
        }
        Err(EngineError::InvalidInput(
            "TOML: unterminated multiline literal string".into(),
        ))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, EngineError> {
        self.budget.check_depth(depth, "TOML")?;
        self.bump(); // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(']') {
                self.bump();
                return Ok(Value::Array(items));
            }
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some(']') => {
                    self.bump();
                    return Ok(Value::Array(items));
                }
                _ => {
                    return Err(EngineError::InvalidInput(
                        "TOML: expected ',' or ']' in array".into(),
                    ));
                }
            }
        }
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<Value, EngineError> {
        self.budget.check_depth(depth, "TOML")?;
        self.bump(); // '{'
        let mut map = Map::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.bump();
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key_path = self.parse_dotted_key()?;
            self.skip_ws();
            if self.bump() != Some('=') {
                return Err(EngineError::InvalidInput(
                    "TOML: expected '=' in inline table".into(),
                ));
            }
            self.skip_ws();
            let val = self.parse_value(depth + key_path.len())?;
            insert_toml_dotted(&mut map, &key_path, val)?;
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some('}') => {
                    self.bump();
                    return Ok(sort_value_keys(Value::Object(map)));
                }
                _ => {
                    return Err(EngineError::InvalidInput(
                        "TOML: expected ',' or '}' in inline table".into(),
                    ));
                }
            }
        }
    }

    fn parse_bare_value(&mut self) -> Result<Value, EngineError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(c, ',' | ']' | '}' | '#' | '\n' | '\r') {
                break;
            }
            self.bump();
        }
        let token = self.src.get(start..self.pos).unwrap_or("").trim();
        if token.is_empty() {
            return Err(EngineError::InvalidInput(
                "TOML: missing value after '='".into(),
            ));
        }
        match token {
            "true" => return Ok(Value::Bool(true)),
            "false" => return Ok(Value::Bool(false)),
            _ => {}
        }

        // RFC 3339 date/datetime/time (e.g. 2026-12-10T04:00:00Z, 2026-12-10, 07:32:00)
        if looks_like_toml_datetime(token) {
            return Ok(Value::String(token.to_string()));
        }

        // Prefixed integers
        let cleaned = token.replace('_', "");
        if let Some(hex_s) = cleaned.strip_prefix("0x") {
            let v = i64::from_str_radix(hex_s, 16).map_err(|_| {
                EngineError::InvalidInput(format!("TOML: invalid hex integer '{token}'"))
            })?;
            return Ok(Value::Number(Number::from(v)));
        }
        if let Some(oct_s) = cleaned.strip_prefix("0o") {
            let v = i64::from_str_radix(oct_s, 8).map_err(|_| {
                EngineError::InvalidInput(format!("TOML: invalid octal integer '{token}'"))
            })?;
            return Ok(Value::Number(Number::from(v)));
        }
        if let Some(bin_s) = cleaned.strip_prefix("0b") {
            let v = i64::from_str_radix(bin_s, 2).map_err(|_| {
                EngineError::InvalidInput(format!("TOML: invalid binary integer '{token}'"))
            })?;
            return Ok(Value::Number(Number::from(v)));
        }

        if !cleaned.contains('.') && !cleaned.contains('e') && !cleaned.contains('E') {
            if let Ok(i) = cleaned.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
        }
        if let Ok(f) = cleaned.parse::<f64>() {
            if f.is_finite() {
                if let Some(n) = Number::from_f64(f) {
                    return Ok(Value::Number(n));
                }
            }
        }
        Err(EngineError::InvalidInput(format!(
            "TOML: invalid bare value '{token}'"
        )))
    }
}

fn looks_like_toml_datetime(s: &str) -> bool {
    let bytes = s.as_bytes();
    // YYYY-MM-DD...
    let is_date = bytes.len() >= 10
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes
            .get(0..4)
            .is_some_and(|y| y.iter().all(u8::is_ascii_digit))
        && bytes
            .get(5..7)
            .is_some_and(|m| m.iter().all(u8::is_ascii_digit))
        && bytes
            .get(8..10)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    // HH:MM:SS
    let is_time = bytes.len() >= 8
        && bytes.get(2) == Some(&b':')
        && bytes.get(5) == Some(&b':')
        && bytes
            .get(0..2)
            .is_some_and(|h| h.iter().all(u8::is_ascii_digit));
    is_date || is_time
}

fn ensure_toml_table(root: &mut Value, path: &[String]) -> Result<(), EngineError> {
    let mut cur = root;
    for seg in path {
        match cur {
            Value::Object(map) => {
                let entry = map
                    .entry(seg.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                match entry {
                    Value::Object(_) => {
                        cur = entry;
                    }
                    Value::Array(arr) => {
                        let Some(last) = arr.last_mut() else {
                            return Err(EngineError::InvalidInput(format!(
                                "TOML: empty array-of-tables at '{seg}'"
                            )));
                        };
                        cur = last;
                    }
                    _ => {
                        return Err(EngineError::InvalidInput(format!(
                            "TOML: cannot redefine scalar key '{seg}' as table"
                        )));
                    }
                }
            }
            _ => {
                return Err(EngineError::InvalidInput(format!(
                    "TOML: cannot traverse non-table at '{seg}'"
                )));
            }
        }
    }
    Ok(())
}

fn ensure_toml_array_table(root: &mut Value, path: &[String]) -> Result<(), EngineError> {
    if path.is_empty() {
        return Err(EngineError::InvalidInput(
            "TOML: empty array-of-tables path".into(),
        ));
    }
    let Some((last, parents)) = path.split_last() else {
        return Err(EngineError::InvalidInput(
            "TOML: empty array-of-tables path".into(),
        ));
    };
    let mut cur = root;
    for seg in parents {
        match cur {
            Value::Object(map) => {
                let entry = map
                    .entry(seg.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                match entry {
                    Value::Object(_) => cur = entry,
                    Value::Array(arr) => {
                        let Some(tail) = arr.last_mut() else {
                            return Err(EngineError::InvalidInput(format!(
                                "TOML: empty array-of-tables at '{seg}'"
                            )));
                        };
                        cur = tail;
                    }
                    _ => {
                        return Err(EngineError::InvalidInput(format!(
                            "TOML: cannot redefine key '{seg}' as table"
                        )));
                    }
                }
            }
            _ => {
                return Err(EngineError::InvalidInput(format!(
                    "TOML: cannot traverse non-table at '{seg}'"
                )));
            }
        }
    }
    let Value::Object(parent_map) = cur else {
        return Err(EngineError::InvalidInput(
            "TOML: array-of-tables parent is not a table".into(),
        ));
    };
    let entry = parent_map
        .entry(last.clone())
        .or_insert_with(|| Value::Array(Vec::new()));
    match entry {
        Value::Array(arr) => {
            arr.push(Value::Object(Map::new()));
            Ok(())
        }
        _ => Err(EngineError::InvalidInput(format!(
            "TOML: cannot redefine non-array '{last}' as array-of-tables"
        ))),
    }
}

fn resolve_toml_target_mut<'a>(
    root: &'a mut Value,
    path: &[String],
    is_array_elem: bool,
) -> Result<&'a mut Map<String, Value>, EngineError> {
    let mut cur = root;
    for (idx, seg) in path.iter().enumerate() {
        let is_last = idx + 1 == path.len();
        let Value::Object(map) = cur else {
            return Err(EngineError::InvalidInput(
                "TOML: internal target table is not an object".into(),
            ));
        };
        let Some(next) = map.get_mut(seg) else {
            return Err(EngineError::InvalidInput(format!(
                "TOML: table segment '{seg}' not initialized"
            )));
        };
        if let Value::Array(arr) = next {
            if is_last && !is_array_elem {
                return Err(EngineError::InvalidInput(format!(
                    "TOML: '{seg}' is an array-of-tables"
                )));
            }
            let Some(tail) = arr.last_mut() else {
                return Err(EngineError::InvalidInput(format!(
                    "TOML: array-of-tables '{seg}' is empty"
                )));
            };
            cur = tail;
        } else {
            cur = next;
        }
    }
    match cur {
        Value::Object(map) => Ok(map),
        _ => Err(EngineError::InvalidInput(
            "TOML: target table is not an object".into(),
        )),
    }
}

fn insert_toml_dotted(
    map: &mut Map<String, Value>,
    path: &[String],
    val: Value,
) -> Result<(), EngineError> {
    let Some((first, rest)) = path.split_first() else {
        return Err(EngineError::InvalidInput("TOML: empty key".into()));
    };
    if rest.is_empty() {
        if map.contains_key(first) {
            return Err(EngineError::InvalidInput(format!(
                "TOML: duplicate key '{first}'"
            )));
        }
        map.insert(first.clone(), val);
        return Ok(());
    }
    let child = map
        .entry(first.clone())
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(child_map) = child else {
        return Err(EngineError::InvalidInput(format!(
            "TOML: cannot assign dotted key under non-table '{first}'"
        )));
    };
    insert_toml_dotted(child_map, rest, val)
}

fn sort_value_keys(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut bmap = BTreeMap::new();
            for (k, v) in map {
                bmap.insert(k, sort_value_keys(v));
            }
            let mut out = Map::new();
            for (k, v) in bmap {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(sort_value_keys).collect()),
        other => other,
    }
}

/// Serializes a JSON object [`Value`] into deterministic TOML v1.0 enforcing depth/size caps.
pub fn serialize_toml_strict(val: &Value) -> Result<String, EngineError> {
    serialize_toml_with_limits(val, MAX_FORMAT_BYTES, MAX_FORMAT_DEPTH, MAX_FORMAT_NODES)
}

/// Serializes a JSON object [`Value`] into deterministic TOML with explicit size, depth, and node caps.
pub fn serialize_toml_with_limits(
    val: &Value,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
) -> Result<String, EngineError> {
    let Value::Object(root_map) = val else {
        return Err(EngineError::InvalidInput(
            "TOML root document must be a JSON object/table".into(),
        ));
    };
    let mut out = String::new();
    let mut budget = FormatBudget::new(max_bytes, max_depth, max_nodes);
    write_toml_table(&mut out, &[], root_map, 0, &mut budget)?;
    budget.check_output_len(out.len(), "TOML")?;
    Ok(out)
}

fn write_toml_table(
    out: &mut String,
    prefix: &[String],
    map: &Map<String, Value>,
    depth: usize,
    budget: &mut FormatBudget,
) -> Result<(), EngineError> {
    budget.check_depth(depth, "TOML")?;
    budget.consume_node("TOML")?;
    budget.check_output_len(out.len(), "TOML")?;

    let sorted: BTreeMap<&String, &Value> = map.iter().collect();
    let mut sub_tables: Vec<(&String, &Map<String, Value>)> = Vec::new();
    let mut array_tables: Vec<(&String, &Vec<Value>)> = Vec::new();

    for (k, v) in &sorted {
        match v {
            Value::Null => {
                return Err(EngineError::InvalidInput(format!(
                    "TOML does not support null value at key '{k}'"
                )));
            }
            Value::Object(sub) => {
                sub_tables.push((k, sub));
            }
            Value::Array(arr) if !arr.is_empty() && arr.iter().all(Value::is_object) => {
                array_tables.push((k, arr));
            }
            _ => {
                write_toml_key(out, k);
                out.push_str(" = ");
                write_toml_inline_value(out, v, depth + 1, budget)?;
                out.push('\n');
            }
        }
    }

    for (k, sub) in sub_tables {
        let mut next_path = prefix.to_vec();
        next_path.push((*k).clone());
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push('[');
        write_toml_dotted_path(out, &next_path);
        out.push_str("]\n");
        write_toml_table(out, &next_path, sub, depth + 1, budget)?;
    }

    for (k, arr) in array_tables {
        let mut next_path = prefix.to_vec();
        next_path.push((*k).clone());
        for elem in arr {
            if let Value::Object(elem_map) = elem {
                if !out.is_empty() && !out.ends_with("\n\n") {
                    out.push('\n');
                }
                out.push_str("[[");
                write_toml_dotted_path(out, &next_path);
                out.push_str("]]\n");
                write_toml_table(out, &next_path, elem_map, depth + 1, budget)?;
            }
        }
    }
    Ok(())
}

fn write_toml_dotted_path(out: &mut String, path: &[String]) {
    for (i, seg) in path.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        write_toml_key(out, seg);
    }
}

fn write_toml_key(out: &mut String, key: &str) {
    let bare = !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if bare {
        out.push_str(key);
    } else {
        out.push_str(&escape_double_quoted(key));
    }
}

fn write_toml_inline_value(
    out: &mut String,
    val: &Value,
    depth: usize,
    budget: &mut FormatBudget,
) -> Result<(), EngineError> {
    budget.check_depth(depth, "TOML")?;
    budget.consume_node("TOML")?;
    budget.check_output_len(out.len(), "TOML")?;

    match val {
        Value::Null => Err(EngineError::InvalidInput(
            "TOML does not support null values".into(),
        )),
        Value::Bool(b) => {
            out.push_str(if *b { "true" } else { "false" });
            Ok(())
        }
        Value::Number(n) => {
            out.push_str(&n.to_string());
            Ok(())
        }
        Value::String(s) => {
            out.push_str(&escape_double_quoted(s));
            Ok(())
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, el) in arr.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_toml_inline_value(out, el, depth + 1, budget)?;
            }
            out.push(']');
            Ok(())
        }
        Value::Object(map) => {
            out.push('{');
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_toml_key(out, k);
                out.push_str(" = ");
                write_toml_inline_value(out, v, depth + 1, budget)?;
            }
            out.push('}');
            Ok(())
        }
    }
}

// ============================================================================
// 3. Hardened Bidirectional XML (XXE/DTD Rejection, Depth & Size Caps)
// ============================================================================

/// Parses XML into a deterministic JSON [`Value`] with strict XXE/DTD rejection and size/depth/node caps.
pub fn parse_xml_strict(xml: &str) -> Result<Value, EngineError> {
    parse_xml_with_limits(xml, MAX_FORMAT_BYTES, MAX_FORMAT_DEPTH, MAX_FORMAT_NODES)
}

/// Parses XML with explicit byte-size, nesting-depth, and element-count caps.
pub fn parse_xml_with_limits(
    xml: &str,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Value, EngineError> {
    if xml.len() > max_bytes {
        return Err(EngineError::InvalidInput(format!(
            "XML input exceeded maximum size ({max_bytes} bytes)"
        )));
    }
    let upper_check = xml.to_ascii_uppercase();
    if upper_check.contains("<!DOCTYPE") || upper_check.contains("<!ENTITY") {
        return Err(EngineError::InvalidInput(
            "XML DOCTYPE/ENTITY declarations are forbidden (XXE/billion-laughs protection)".into(),
        ));
    }

    let mut budget = FormatBudget::new(max_bytes, max_depth, max_nodes);
    let mut pos = 0usize;
    let mut stack: Vec<HardenedXmlElem> = Vec::new();
    let mut roots: Vec<HardenedXmlElem> = Vec::new();

    while pos < xml.len() {
        let rest = xml.get(pos..).unwrap_or("");
        if let Some(lt) = rest.find('<') {
            if lt > 0 {
                let text = decode_xml_entities_full(rest.get(..lt).unwrap_or(""));
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&text);
                } else if !text.trim().is_empty() {
                    return Err(EngineError::InvalidInput(
                        "XML: unexpected character data outside root element".into(),
                    ));
                }
                pos += lt;
            }
            let tag_rest = xml.get(pos..).unwrap_or("");
            if tag_rest.starts_with("<![CDATA[") {
                let Some(end) = tag_rest.find("]]>") else {
                    return Err(EngineError::InvalidInput(
                        "XML: unterminated CDATA section".into(),
                    ));
                };
                let cdata = tag_rest.get(9..end).unwrap_or("");
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(cdata);
                }
                pos += end + 3;
                continue;
            }
            if tag_rest.starts_with("<!--") {
                let Some(end) = tag_rest.find("-->") else {
                    return Err(EngineError::InvalidInput(
                        "XML: unterminated comment".into(),
                    ));
                };
                pos += end + 3;
                continue;
            }
            if tag_rest.starts_with("<?") {
                let Some(end) = tag_rest.find("?>") else {
                    return Err(EngineError::InvalidInput(
                        "XML: unterminated processing instruction".into(),
                    ));
                };
                pos += end + 2;
                continue;
            }
            if tag_rest.starts_with("<!") {
                return Err(EngineError::InvalidInput(
                    "XML: unsupported or forbidden declaration '<!...'".into(),
                ));
            }
            let Some(gt) = find_xml_tag_end(tag_rest) else {
                return Err(EngineError::InvalidInput("XML: unterminated tag".into()));
            };
            let inside = tag_rest.get(1..gt).unwrap_or("").trim();
            pos += gt + 1;

            if let Some(close_name) = inside.strip_prefix('/') {
                let close_tag = close_name.trim();
                let popped = stack.pop().ok_or_else(|| {
                    EngineError::InvalidInput(format!("XML: unexpected closing tag </{close_tag}>"))
                })?;
                if popped.tag != close_tag {
                    return Err(EngineError::InvalidInput(format!(
                        "XML: mismatched closing tag: expected </{}>, got </{close_tag}>",
                        popped.tag
                    )));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(popped);
                } else {
                    roots.push(popped);
                }
            } else {
                let self_closing = inside.ends_with('/');
                let clean = inside.trim_end_matches('/').trim();
                let (tag, attrs) = parse_xml_tag_and_attrs(clean)?;
                budget.consume_node("XML")?;
                let next_depth = stack.len() + 1;
                budget.check_depth(next_depth, "XML")?;
                let elem = HardenedXmlElem {
                    tag,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if self_closing {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(elem);
                    } else {
                        roots.push(elem);
                    }
                } else {
                    stack.push(elem);
                }
            }
        } else {
            let trailing = rest.trim();
            if !trailing.is_empty() && stack.is_empty() {
                return Err(EngineError::InvalidInput(
                    "XML: unexpected trailing character data".into(),
                ));
            }
            break;
        }
    }

    if !stack.is_empty() {
        return Err(EngineError::InvalidInput("XML: unclosed element".into()));
    }

    let mut out = Map::new();
    for root in roots {
        out.insert(root.tag.clone(), root.to_json());
    }
    Ok(Value::Object(out))
}

#[derive(Debug)]
struct HardenedXmlElem {
    tag: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<HardenedXmlElem>,
}

impl HardenedXmlElem {
    fn to_json(&self) -> Value {
        let trimmed_text = self.text.trim();
        if self.children.is_empty() && self.attrs.is_empty() {
            return Value::String(trimmed_text.to_string());
        }
        let mut obj = Map::new();
        if !self.attrs.is_empty() {
            let mut amap = Map::new();
            for (k, v) in &self.attrs {
                amap.insert(k.clone(), Value::String(v.clone()));
            }
            obj.insert("$".into(), Value::Object(amap));
        }
        if !trimmed_text.is_empty() {
            obj.insert("_".into(), Value::String(trimmed_text.to_string()));
        }
        for child in &self.children {
            let child_val = child.to_json();
            match obj.get_mut(&child.tag) {
                Some(Value::Array(arr)) => arr.push(child_val),
                Some(existing) => {
                    let prev = existing.take();
                    *existing = Value::Array(vec![prev, child_val]);
                }
                None => {
                    obj.insert(child.tag.clone(), child_val);
                }
            }
        }
        Value::Object(obj)
    }
}

fn find_xml_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Some(idx),
            _ => {}
        }
    }
    None
}

fn parse_xml_tag_and_attrs(
    inside: &str,
) -> Result<(String, BTreeMap<String, String>), EngineError> {
    let mut attrs = BTreeMap::new();
    let trimmed = inside.trim();
    let mut iter = trimmed.char_indices().peekable();
    let mut tag_end = trimmed.len();
    while let Some(&(i, ch)) = iter.peek() {
        if ch.is_whitespace() {
            tag_end = i;
            break;
        }
        iter.next();
    }
    let tag = trimmed.get(..tag_end).unwrap_or("").to_string();
    if tag.is_empty()
        || !tag
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'))
    {
        return Err(EngineError::InvalidInput(format!(
            "XML: invalid element tag name '{tag}'"
        )));
    }
    let mut rest = trimmed.get(tag_end..).unwrap_or("").trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else {
            break;
        };
        let key = rest.get(..eq).unwrap_or("").trim();
        let after_eq = rest.get(eq + 1..).unwrap_or("").trim_start();
        let Some(q) = after_eq.chars().next() else {
            break;
        };
        if q == '"' || q == '\'' {
            let after_q = after_eq.get(1..).unwrap_or("");
            let Some(end_q) = after_q.find(q) else {
                return Err(EngineError::InvalidInput(format!(
                    "XML: unterminated attribute value for '{key}'"
                )));
            };
            let val = decode_xml_entities_full(after_q.get(..end_q).unwrap_or(""));
            if !key.is_empty() {
                attrs.insert(key.to_string(), val);
            }
            rest = after_q.get(end_q + 1..).unwrap_or("").trim_start();
        } else {
            break;
        }
    }
    Ok((tag, attrs))
}

fn decode_xml_entities_full(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while pos < s.len() {
        let rest = s.get(pos..).unwrap_or("");
        let Some(amp) = rest.find('&') else {
            out.push_str(rest);
            break;
        };
        out.push_str(rest.get(..amp).unwrap_or(""));
        let after_amp = rest.get(amp..).unwrap_or("");
        if let Some(semi) = after_amp.find(';') {
            let entity = after_amp.get(1..semi).unwrap_or("");
            let decoded = match entity {
                "lt" => Some("<".to_string()),
                "gt" => Some(">".to_string()),
                "quot" => Some("\"".to_string()),
                "apos" => Some("'".to_string()),
                "amp" => Some("&".to_string()),
                num if num.starts_with("#x") || num.starts_with("#X") => {
                    u32::from_str_radix(num.get(2..).unwrap_or(""), 16)
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                }
                num if num.starts_with('#') => num
                    .get(1..)
                    .unwrap_or("")
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string()),
                _ => None,
            };
            if let Some(d) = decoded {
                out.push_str(&d);
                pos += amp + semi + 1;
                continue;
            }
        }
        out.push('&');
        pos += amp + 1;
    }
    out
}

fn escape_xml_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Serializes a JSON [`Value`] into deterministic XML enforcing size/depth/node caps.
pub fn serialize_xml_strict(
    val: &Value,
    root_name: Option<&str>,
    headless: bool,
) -> Result<String, EngineError> {
    serialize_xml_with_limits(
        val,
        root_name,
        headless,
        MAX_FORMAT_BYTES,
        MAX_FORMAT_DEPTH,
        MAX_FORMAT_NODES,
    )
}

/// Serializes a JSON [`Value`] into deterministic XML with explicit size, depth, and node caps.
pub fn serialize_xml_with_limits(
    val: &Value,
    root_name: Option<&str>,
    headless: bool,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
) -> Result<String, EngineError> {
    let mut xml = String::new();
    let mut budget = FormatBudget::new(max_bytes, max_depth, max_nodes);
    if !headless {
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    }
    if let Some(rn) = root_name {
        write_xml_elem_strict(&mut xml, rn, val, 0, &mut budget)?;
    } else if let Some(obj) = val.as_object() {
        if obj.len() == 1 {
            if let Some((k, v)) = obj.iter().next() {
                write_xml_elem_strict(&mut xml, k, v, 0, &mut budget)?;
            }
        } else {
            write_xml_elem_strict(&mut xml, "root", val, 0, &mut budget)?;
        }
    } else {
        write_xml_elem_strict(&mut xml, "root", val, 0, &mut budget)?;
    }
    budget.check_output_len(xml.len(), "XML")?;
    Ok(xml)
}

fn write_xml_elem_strict(
    out: &mut String,
    tag: &str,
    val: &Value,
    depth: usize,
    budget: &mut FormatBudget,
) -> Result<(), EngineError> {
    budget.check_depth(depth, "XML")?;
    budget.consume_node("XML")?;
    budget.check_output_len(out.len(), "XML")?;

    match val {
        Value::Array(arr) => {
            for elem in arr {
                write_xml_elem_strict(out, tag, elem, depth + 1, budget)?;
            }
        }
        Value::Object(map) => {
            out.push('<');
            out.push_str(tag);
            if let Some(Value::Object(attrs)) = map.get("$") {
                let sorted_attrs: BTreeMap<&String, &Value> = attrs.iter().collect();
                for (ak, av) in sorted_attrs {
                    out.push(' ');
                    out.push_str(ak);
                    out.push_str("=\"");
                    out.push_str(&escape_xml_text(&value_to_string(av)));
                    out.push('"');
                }
            }
            out.push('>');
            if let Some(text) = map.get("_") {
                out.push_str(&escape_xml_text(&value_to_string(text)));
            }
            let sorted_children: BTreeMap<&String, &Value> = map.iter().collect();
            for (k, v) in sorted_children {
                if k == "$" || k == "_" {
                    continue;
                }
                write_xml_elem_strict(out, k, v, depth + 1, budget)?;
            }
            out.push_str("</");
            out.push_str(tag);
            out.push('>');
        }
        Value::Null => {
            out.push('<');
            out.push_str(tag);
            out.push_str("/>");
        }
        primitive => {
            out.push('<');
            out.push_str(tag);
            out.push('>');
            out.push_str(&escape_xml_text(&value_to_string(primitive)));
            out.push_str("</");
            out.push_str(tag);
            out.push('>');
        }
    }
    Ok(())
}

// ============================================================================
// 4. Built-in Node Executors (`yaml`, `toml`, hardened `xml`)
// ============================================================================

fn format_node_error(
    node: &WorkflowNode,
    idx: usize,
    err: EngineError,
    regular_out: &mut Vec<Value>,
    error_out: &mut Vec<Value>,
    captured_errors: &mut Vec<(Option<usize>, String)>,
) -> Result<(), EngineError> {
    let msg = err.to_string();
    match node.effective_on_error() {
        OnErrorMode::StopWorkflow => Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: msg,
        }),
        OnErrorMode::ContinueRegularOutput => {
            captured_errors.push((Some(idx), msg.clone()));
            regular_out.push(json!({"error": msg}));
            Ok(())
        }
        OnErrorMode::ContinueErrorOutput => {
            captured_errors.push((Some(idx), msg.clone()));
            error_out.push(json!({"error": msg}));
            Ok(())
        }
    }
}

fn finish_format_outcome(
    node: &WorkflowNode,
    regular_out: Vec<Value>,
    error_out: Vec<Value>,
    captured_errors: Vec<(Option<usize>, String)>,
) -> NodeExecOutcome {
    let outputs = if node.effective_on_error() == OnErrorMode::ContinueErrorOutput {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };
    NodeExecOutcome {
        outputs,
        errors: captured_errors,
        http_requests: Vec::new(),
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    }
}

pub(crate) fn exec_yaml_node(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .or_else(|| params.get("operation"))
        .and_then(Value::as_str)
        .unwrap_or("yamlToJson");
    let data_prop = params
        .get("dataPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let max_depth = params
        .get("options")
        .and_then(|o| o.get("maxDepth"))
        .and_then(Value::as_u64)
        .map(|v| (v as usize).min(MAX_FORMAT_DEPTH))
        .unwrap_or(MAX_FORMAT_DEPTH);
    let max_bytes = params
        .get("options")
        .and_then(|o| o.get("maxBytes"))
        .and_then(Value::as_u64)
        .map(|v| (v as usize).min(MAX_FORMAT_BYTES))
        .unwrap_or(MAX_FORMAT_BYTES);

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();

    let is_serialize = matches!(mode, "jsonToYaml" | "serialize" | "stringify" | "toYaml");

    for (idx, item) in items.iter().enumerate() {
        if is_serialize {
            let source_val = params
                .get("sourceProperty")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .and_then(|p| get_dot_path(item, p))
                .unwrap_or(item);
            match serialize_yaml_with_limits(source_val, max_bytes, max_depth, MAX_FORMAT_NODES) {
                Ok(yaml) => {
                    let mut m = Map::new();
                    m.insert(data_prop.to_string(), Value::String(yaml));
                    regular_out.push(Value::Object(m));
                }
                Err(e) => {
                    format_node_error(
                        node,
                        idx,
                        e,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
        } else {
            let yaml_str = get_dot_path(item, data_prop)
                .or_else(|| item.get("yaml"))
                .and_then(Value::as_str)
                .unwrap_or("");
            match parse_yaml_with_limits(yaml_str, max_bytes, max_depth, MAX_FORMAT_NODES) {
                Ok(parsed) => regular_out.push(parsed),
                Err(e) => {
                    format_node_error(
                        node,
                        idx,
                        e,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
        }
    }

    Ok(finish_format_outcome(
        node,
        regular_out,
        error_out,
        captured_errors,
    ))
}

pub(crate) fn exec_toml_node(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .or_else(|| params.get("operation"))
        .and_then(Value::as_str)
        .unwrap_or("tomlToJson");
    let data_prop = params
        .get("dataPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let max_depth = params
        .get("options")
        .and_then(|o| o.get("maxDepth"))
        .and_then(Value::as_u64)
        .map(|v| (v as usize).min(MAX_FORMAT_DEPTH))
        .unwrap_or(MAX_FORMAT_DEPTH);
    let max_bytes = params
        .get("options")
        .and_then(|o| o.get("maxBytes"))
        .and_then(Value::as_u64)
        .map(|v| (v as usize).min(MAX_FORMAT_BYTES))
        .unwrap_or(MAX_FORMAT_BYTES);

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();

    let is_serialize = matches!(mode, "jsonToToml" | "serialize" | "stringify" | "toToml");

    for (idx, item) in items.iter().enumerate() {
        if is_serialize {
            let source_val = params
                .get("sourceProperty")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .and_then(|p| get_dot_path(item, p))
                .unwrap_or(item);
            match serialize_toml_with_limits(source_val, max_bytes, max_depth, MAX_FORMAT_NODES) {
                Ok(toml_str) => {
                    let mut m = Map::new();
                    m.insert(data_prop.to_string(), Value::String(toml_str));
                    regular_out.push(Value::Object(m));
                }
                Err(e) => {
                    format_node_error(
                        node,
                        idx,
                        e,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
        } else {
            let toml_str = get_dot_path(item, data_prop)
                .or_else(|| item.get("toml"))
                .and_then(Value::as_str)
                .unwrap_or("");
            match parse_toml_with_limits(toml_str, max_bytes, max_depth, MAX_FORMAT_NODES) {
                Ok(parsed) => regular_out.push(parsed),
                Err(e) => {
                    format_node_error(
                        node,
                        idx,
                        e,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
        }
    }

    Ok(finish_format_outcome(
        node,
        regular_out,
        error_out,
        captured_errors,
    ))
}

pub(crate) fn exec_xml_hardened(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .or_else(|| params.get("operation"))
        .and_then(Value::as_str)
        .unwrap_or("xmlToJson");
    let data_prop = params
        .get("dataPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let max_depth = params
        .get("options")
        .and_then(|o| o.get("maxDepth"))
        .and_then(Value::as_u64)
        .map(|v| (v as usize).min(MAX_FORMAT_DEPTH))
        .unwrap_or(MAX_FORMAT_DEPTH);
    let max_bytes = params
        .get("options")
        .and_then(|o| o.get("maxBytes"))
        .and_then(Value::as_u64)
        .map(|v| (v as usize).min(MAX_FORMAT_BYTES))
        .unwrap_or(MAX_FORMAT_BYTES);

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut captured_errors = Vec::new();

    if matches!(mode, "jsonToXml" | "serialize" | "stringify" | "toXml") {
        let root_name = params
            .get("options")
            .and_then(|o| o.get("rootName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let headless = params
            .get("options")
            .and_then(|o| o.get("headless"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        for (idx, item) in items.iter().enumerate() {
            match serialize_xml_with_limits(
                item,
                root_name,
                headless,
                max_bytes,
                max_depth,
                MAX_FORMAT_NODES,
            ) {
                Ok(xml) => {
                    let mut m = Map::new();
                    m.insert(data_prop.to_string(), Value::String(xml));
                    regular_out.push(Value::Object(m));
                }
                Err(e) => {
                    format_node_error(
                        node,
                        idx,
                        e,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
        }
    } else {
        for (idx, item) in items.iter().enumerate() {
            let xml_str = get_dot_path(item, data_prop)
                .or_else(|| item.get("xml"))
                .and_then(Value::as_str)
                .unwrap_or("");
            match parse_xml_with_limits(xml_str, max_bytes, max_depth, MAX_FORMAT_NODES) {
                Ok(parsed) => regular_out.push(parsed),
                Err(e) => {
                    format_node_error(
                        node,
                        idx,
                        e,
                        &mut regular_out,
                        &mut error_out,
                        &mut captured_errors,
                    )?;
                }
            }
        }
    }

    Ok(finish_format_outcome(
        node,
        regular_out,
        error_out,
        captured_errors,
    ))
}
