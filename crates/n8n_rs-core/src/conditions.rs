use crate::error::EngineError;
use crate::expr::{
    compare_values, evaluate_value, get_dot_path, is_truthy, loose_eq, value_to_f64,
    value_to_string, ExprContext,
};
use regex::RegexBuilder;
use serde_json::Value;

/// Evaluates n8n condition block (v2, v1, or shorthand) against the current item context.
pub fn evaluate_node_conditions(
    params: &Value,
    ctx: &ExprContext<'_>,
) -> Result<bool, EngineError> {
    if let Some(cond_obj) = params.get("conditions").and_then(Value::as_object) {
        // v2 format: conditions.conditions is an array
        if let Some(cond_list) = cond_obj.get("conditions").and_then(Value::as_array) {
            let combinator = cond_obj
                .get("combinator")
                .and_then(Value::as_str)
                .or_else(|| params.get("combineOperation").and_then(Value::as_str))
                .unwrap_or("and");
            let case_sensitive = cond_obj
                .get("options")
                .and_then(|o| o.get("caseSensitive"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            return eval_v2_list(cond_list, combinator, case_sensitive, ctx);
        }

        // v1 format: conditions.{string, number, boolean, dateTime}
        let combinator = params
            .get("combineOperation")
            .and_then(Value::as_str)
            .unwrap_or("all");
        let case_sensitive = params
            .get("options")
            .and_then(|o| o.get("ignoreCase"))
            .and_then(Value::as_bool)
            .map(|ignore| !ignore)
            .unwrap_or(true);
        return eval_v1_buckets(cond_obj, combinator, case_sensitive, ctx);
    }

    // Shorthand format: { field: "...", equals/notEquals/gt/gte/lt/lte/contains/exists/regex: ... }
    if let Some(field) = params.get("field").and_then(Value::as_str) {
        let left = get_dot_path(ctx.item, field)
            .cloned()
            .unwrap_or(Value::Null);
        let ops = [
            ("equals", "equals"),
            ("notEquals", "notEquals"),
            ("gt", "gt"),
            ("gte", "gte"),
            ("lt", "lt"),
            ("lte", "lte"),
            ("contains", "contains"),
            ("regex", "regex"),
            ("exists", "exists"),
        ];
        for (key, op) in ops {
            if let Some(raw_right) = params.get(key) {
                let right = evaluate_value(raw_right, ctx)?;
                if op == "exists" {
                    let want = is_truthy(&right);
                    let does_exist = !left.is_null();
                    return Ok(does_exist == want);
                }
                return eval_single_op(&left, &right, "auto", op, true);
            }
        }
        return Ok(is_truthy(&left));
    }

    Ok(true)
}

/// Evaluates a standalone v2 condition block (used by Switch v3 rules).
pub fn evaluate_condition_block(block: &Value, ctx: &ExprContext<'_>) -> Result<bool, EngineError> {
    let Some(cond_obj) = block.as_object() else {
        return Ok(false);
    };
    let Some(cond_list) = cond_obj.get("conditions").and_then(Value::as_array) else {
        return Ok(false);
    };
    let combinator = cond_obj
        .get("combinator")
        .and_then(Value::as_str)
        .unwrap_or("and");
    let case_sensitive = cond_obj
        .get("options")
        .and_then(|o| o.get("caseSensitive"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    eval_v2_list(cond_list, combinator, case_sensitive, ctx)
}

fn eval_v2_list(
    cond_list: &[Value],
    combinator: &str,
    case_sensitive: bool,
    ctx: &ExprContext<'_>,
) -> Result<bool, EngineError> {
    if cond_list.is_empty() {
        return Ok(true);
    }
    let is_or = combinator.eq_ignore_ascii_case("or") || combinator.eq_ignore_ascii_case("any");
    for cond in cond_list {
        let raw_left = cond.get("leftValue").unwrap_or(&Value::Null);
        let raw_right = cond.get("rightValue").unwrap_or(&Value::Null);
        let left = evaluate_value(raw_left, ctx)?;
        let right = evaluate_value(raw_right, ctx)?;
        let data_type = cond
            .get("operator")
            .and_then(|o| o.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("auto");
        let operation = cond
            .get("operator")
            .and_then(|o| o.get("operation"))
            .and_then(Value::as_str)
            .unwrap_or("equals");
        let passed = eval_single_op(&left, &right, data_type, operation, case_sensitive)?;
        if is_or && passed {
            return Ok(true);
        }
        if !is_or && !passed {
            return Ok(false);
        }
    }
    Ok(!is_or)
}

fn eval_v1_buckets(
    cond_obj: &serde_json::Map<String, Value>,
    combinator: &str,
    case_sensitive: bool,
    ctx: &ExprContext<'_>,
) -> Result<bool, EngineError> {
    let is_or = combinator.eq_ignore_ascii_case("or") || combinator.eq_ignore_ascii_case("any");
    let mut evaluated_any = false;

    for (bucket_type, entries) in cond_obj {
        let Some(arr) = entries.as_array() else {
            continue;
        };
        for entry in arr {
            evaluated_any = true;
            let raw_v1 = entry.get("value1").unwrap_or(&Value::Null);
            let raw_v2 = entry.get("value2").unwrap_or(&Value::Null);
            let v1 = evaluate_value(raw_v1, ctx)?;
            let v2 = evaluate_value(raw_v2, ctx)?;
            let op = entry
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("equal");
            let passed = eval_single_op(&v1, &v2, bucket_type, op, case_sensitive)?;
            if is_or && passed {
                return Ok(true);
            }
            if !is_or && !passed {
                return Ok(false);
            }
        }
    }

    if !evaluated_any {
        return Ok(true);
    }
    Ok(!is_or)
}

/// Evaluates a single comparison operation between `left` and `right`.
pub fn eval_single_op(
    left: &Value,
    right: &Value,
    data_type: &str,
    operation: &str,
    case_sensitive: bool,
) -> Result<bool, EngineError> {
    match operation {
        "exists" => Ok(!left.is_null()),
        "notExists" => Ok(left.is_null()),
        "empty" | "isEmpty" => Ok(is_empty_value(left)),
        "notEmpty" | "isNotEmpty" => Ok(!is_empty_value(left)),
        "true" => Ok(is_truthy(left)),
        "false" => Ok(!is_truthy(left)),
        "equals" | "equal" => Ok(match data_type {
            "string" => {
                let l = value_to_string(left);
                let r = value_to_string(right);
                if case_sensitive {
                    l == r
                } else {
                    l.eq_ignore_ascii_case(&r)
                }
            }
            "number" => value_to_f64(left) == value_to_f64(right),
            "boolean" => is_truthy(left) == is_truthy(right),
            _ => {
                if !case_sensitive && left.is_string() && right.is_string() {
                    value_to_string(left).eq_ignore_ascii_case(&value_to_string(right))
                } else {
                    loose_eq(left, right)
                }
            }
        }),
        "notEquals" | "notEqual" => Ok(!eval_single_op(
            left,
            right,
            data_type,
            "equals",
            case_sensitive,
        )?),
        "gt" | "larger" => {
            Ok(numeric_or_value_cmp(left, right, data_type) == Some(std::cmp::Ordering::Greater))
        }
        "gte" | "largerEqual" => Ok(matches!(
            numeric_or_value_cmp(left, right, data_type),
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
        )),
        "lt" | "smaller" => {
            Ok(numeric_or_value_cmp(left, right, data_type) == Some(std::cmp::Ordering::Less))
        }
        "lte" | "smallerEqual" => Ok(matches!(
            numeric_or_value_cmp(left, right, data_type),
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
        )),
        "contains" => {
            if let Some(arr) = left.as_array() {
                Ok(arr.iter().any(|el| loose_eq(el, right)))
            } else {
                let l = value_to_string(left);
                let r = value_to_string(right);
                if case_sensitive {
                    Ok(l.contains(&r))
                } else {
                    Ok(l.to_lowercase().contains(&r.to_lowercase()))
                }
            }
        }
        "notContains" => Ok(!eval_single_op(
            left,
            right,
            data_type,
            "contains",
            case_sensitive,
        )?),
        "startsWith" => {
            let l = value_to_string(left);
            let r = value_to_string(right);
            if case_sensitive {
                Ok(l.starts_with(&r))
            } else {
                Ok(l.to_lowercase().starts_with(&r.to_lowercase()))
            }
        }
        "notStartsWith" => Ok(!eval_single_op(
            left,
            right,
            data_type,
            "startsWith",
            case_sensitive,
        )?),
        "endsWith" => {
            let l = value_to_string(left);
            let r = value_to_string(right);
            if case_sensitive {
                Ok(l.ends_with(&r))
            } else {
                Ok(l.to_lowercase().ends_with(&r.to_lowercase()))
            }
        }
        "notEndsWith" => Ok(!eval_single_op(
            left,
            right,
            data_type,
            "endsWith",
            case_sensitive,
        )?),
        "regex" => eval_regex(left, right, case_sensitive),
        "notRegex" => Ok(!eval_regex(left, right, case_sensitive)?),
        "lengthEquals" => Ok(value_len(left) == value_to_f64(right) as usize),
        "lengthGt" => Ok(value_len(left) > value_to_f64(right) as usize),
        "lengthGte" => Ok(value_len(left) >= value_to_f64(right) as usize),
        "lengthLt" => Ok(value_len(left) < value_to_f64(right) as usize),
        "lengthLte" => Ok(value_len(left) <= value_to_f64(right) as usize),
        other => Err(EngineError::InvalidWorkflow(format!(
            "unsupported condition operation '{other}'"
        ))),
    }
}

fn eval_regex(left: &Value, right: &Value, case_sensitive: bool) -> Result<bool, EngineError> {
    let haystack = value_to_string(left);
    let raw_pattern = value_to_string(right);
    // Support JS-style `/pattern/flags` as well as plain regex patterns
    let (pattern, extra_icase) = parse_js_regex(&raw_pattern);
    let re = RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive || extra_icase)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| EngineError::Expression(format!("invalid regex '{raw_pattern}': {e}")))?;
    Ok(re.is_match(&haystack))
}

fn parse_js_regex(raw: &str) -> (&str, bool) {
    if let Some(rest) = raw.strip_prefix('/') {
        if let Some(last_slash) = rest.rfind('/') {
            let pattern = rest.get(..last_slash).unwrap_or(raw);
            let flags = rest.get(last_slash + 1..).unwrap_or("");
            if flags
                .chars()
                .all(|c| matches!(c, 'i' | 'm' | 's' | 'g' | 'u'))
            {
                return (pattern, flags.contains('i'));
            }
        }
    }
    (raw, false)
}

fn numeric_or_value_cmp(
    left: &Value,
    right: &Value,
    data_type: &str,
) -> Option<std::cmp::Ordering> {
    if data_type == "number" {
        value_to_f64(left).partial_cmp(&value_to_f64(right))
    } else {
        compare_values(left, right)
    }
}

fn is_empty_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

fn value_len(v: &Value) -> usize {
    match v {
        Value::String(s) => s.chars().count(),
        Value::Array(a) => a.len(),
        Value::Object(m) => m.len(),
        _ => 0,
    }
}
