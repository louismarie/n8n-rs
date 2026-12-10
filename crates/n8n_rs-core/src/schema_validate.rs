use crate::error::EngineError;
use crate::expr::{evaluate_string, evaluate_value, get_dot_path, ExprContext, ExprRuntimeMeta};
use crate::nodes::NodeExecOutcome;
use crate::workflow::WorkflowNode;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Default maximum schema / `$ref` recursion depth.
pub const DEFAULT_SCHEMA_MAX_DEPTH: usize = 64;
/// Default maximum validation errors collected per item.
pub const DEFAULT_SCHEMA_MAX_ERRORS: usize = 128;
/// Maximum regex compilation size in bytes to guard against ReDoS bombs.
const MAX_SCHEMA_REGEX_BYTES: usize = 1024 * 1024;

/// Configuration options for JSON Schema Draft-2020-12 validation.
#[derive(Debug, Clone)]
pub struct SchemaValidateOptions {
    pub max_depth: usize,
    pub max_errors: usize,
    pub validate_format: bool,
}

impl Default for SchemaValidateOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_SCHEMA_MAX_DEPTH,
            max_errors: DEFAULT_SCHEMA_MAX_ERRORS,
            validate_format: false,
        }
    }
}

/// Structured RFC 6901 JSON-Pointer validation failure emitted for invalid payloads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaValidationError {
    #[serde(rename = "instancePath")]
    pub instance_path: String,
    #[serde(rename = "schemaPath")]
    pub schema_path: String,
    pub keyword: String,
    pub message: String,
}

/// Complete JSON Schema validation outcome for a single JSON instance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaValidationResult {
    pub valid: bool,
    pub errors: Vec<SchemaValidationError>,
}

/// Escapes a single RFC 6901 JSON Pointer reference token (`~` -> `~0`, `/` -> `~1`).
pub fn escape_json_pointer_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for ch in segment.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            other => out.push(other),
        }
    }
    out
}

/// Appends an RFC 6901 escaped segment to an existing JSON Pointer path.
pub fn join_json_pointer(base: &str, segment: &str) -> String {
    format!("{base}/{}", escape_json_pointer_segment(segment))
}

fn unescape_json_pointer_segment(segment: &str) -> String {
    let decoded = percent_decode_pointer(segment);
    let mut out = String::with_capacity(decoded.len());
    let mut chars = decoded.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.peek().copied() {
                Some('1') => {
                    let _ = chars.next();
                    out.push('/');
                }
                Some('0') => {
                    let _ = chars.next();
                    out.push('~');
                }
                _ => out.push('~'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn percent_decode_pointer(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%') && i + 2 < bytes.len() {
            if let (Some(h1), Some(h2)) = (bytes.get(i + 1), bytes.get(i + 2)) {
                if let (Some(v1), Some(v2)) = (hex_nibble(*h1), hex_nibble(*h2)) {
                    out.push((v1 << 4) | v2);
                    i += 3;
                    continue;
                }
            }
        }
        if let Some(b) = bytes.get(i).copied() {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn resolve_local_ref<'a>(
    root_schema: &'a Value,
    reference: &str,
) -> Result<&'a Value, EngineError> {
    if reference == "#" {
        return Ok(root_schema);
    }
    let Some(pointer) = reference.strip_prefix("#/") else {
        return Err(EngineError::InvalidInput(format!(
            "unsupported external or non-pointer JSON Schema $ref '{reference}': only local '#/' refs are allowed"
        )));
    };
    let mut cur = root_schema;
    for raw_seg in pointer.split('/') {
        let seg = unescape_json_pointer_segment(raw_seg);
        match cur {
            Value::Object(map) => {
                cur = map.get(&seg).ok_or_else(|| {
                    EngineError::InvalidInput(format!(
                        "unresolved JSON Schema $ref '{reference}' (missing segment '{seg}')"
                    ))
                })?;
            }
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().map_err(|_| {
                    EngineError::InvalidInput(format!(
                        "unresolved JSON Schema $ref '{reference}' (invalid array index '{seg}')"
                    ))
                })?;
                cur = arr.get(idx).ok_or_else(|| {
                    EngineError::InvalidInput(format!(
                        "unresolved JSON Schema $ref '{reference}' (index {idx} out of bounds)"
                    ))
                })?;
            }
            _ => {
                return Err(EngineError::InvalidInput(format!(
                    "unresolved JSON Schema $ref '{reference}' at segment '{seg}'"
                )));
            }
        }
    }
    Ok(cur)
}

/// Validates a JSON `instance` against a JSON Schema Draft-2020-12 `schema` with default options.
pub fn validate_json_schema(
    instance: &Value,
    schema: &Value,
) -> Result<SchemaValidationResult, EngineError> {
    validate_json_schema_with_options(instance, schema, &SchemaValidateOptions::default())
}

/// Validates a JSON `instance` against a JSON Schema Draft-2020-12 `schema` with explicit options.
pub fn validate_json_schema_with_options(
    instance: &Value,
    schema: &Value,
    options: &SchemaValidateOptions,
) -> Result<SchemaValidationResult, EngineError> {
    if !schema.is_object() && !schema.is_boolean() {
        return Err(EngineError::InvalidInput(
            "JSON Schema must be a JSON object or boolean".into(),
        ));
    }
    let mut errors = Vec::new();
    validate_rec(instance, schema, schema, "", "#", 0, options, &mut errors)?;
    Ok(SchemaValidationResult {
        valid: errors.is_empty(),
        errors,
    })
}

fn push_err(
    errors: &mut Vec<SchemaValidationError>,
    max_errors: usize,
    instance_path: String,
    schema_path: String,
    keyword: &str,
    message: String,
) {
    if errors.len() < max_errors {
        errors.push(SchemaValidationError {
            instance_path,
            schema_path,
            keyword: keyword.to_string(),
            message,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_rec(
    instance: &Value,
    schema: &Value,
    root_schema: &Value,
    instance_path: &str,
    schema_path: &str,
    depth: usize,
    options: &SchemaValidateOptions,
    errors: &mut Vec<SchemaValidationError>,
) -> Result<(), EngineError> {
    if errors.len() >= options.max_errors {
        return Ok(());
    }
    if depth > options.max_depth {
        return Err(EngineError::InvalidInput(format!(
            "JSON Schema validation exceeded maximum recursion depth ({})",
            options.max_depth
        )));
    }

    match schema {
        Value::Bool(true) => Ok(()),
        Value::Bool(false) => {
            push_err(
                errors,
                options.max_errors,
                instance_path.to_string(),
                schema_path.to_string(),
                "false",
                "value is disallowed by boolean schema `false`".to_string(),
            );
            Ok(())
        }
        Value::Object(obj) => {
            // 1. `$ref` (Draft-2020-12 evaluates sibling keywords alongside `$ref`)
            if let Some(ref_val) = obj.get("$ref") {
                let ref_str = ref_val.as_str().ok_or_else(|| {
                    EngineError::InvalidInput("JSON Schema '$ref' must be a string".into())
                })?;
                let target = resolve_local_ref(root_schema, ref_str)?;
                validate_rec(
                    instance,
                    target,
                    root_schema,
                    instance_path,
                    ref_str,
                    depth + 1,
                    options,
                    errors,
                )?;
            }

            // 2. `type`
            if let Some(type_val) = obj.get("type") {
                let allowed: Vec<&str> = match type_val {
                    Value::String(s) => vec![s.as_str()],
                    Value::Array(arr) => {
                        let mut list = Vec::with_capacity(arr.len());
                        for t in arr {
                            let s = t.as_str().ok_or_else(|| {
                                EngineError::InvalidInput(
                                    "JSON Schema 'type' array elements must be strings".into(),
                                )
                            })?;
                            list.push(s);
                        }
                        list
                    }
                    _ => {
                        return Err(EngineError::InvalidInput(
                            "JSON Schema 'type' must be a string or array of strings".into(),
                        ));
                    }
                };
                if !allowed
                    .iter()
                    .any(|t| matches_json_schema_type(instance, t))
                {
                    let actual = json_type_name(instance);
                    push_err(
                        errors,
                        options.max_errors,
                        instance_path.to_string(),
                        join_json_pointer(schema_path, "type"),
                        "type",
                        format!("expected type {}, got '{actual}'", allowed.join(" | ")),
                    );
                }
            }

            // 3. `const`
            if let Some(const_val) = obj.get("const") {
                if !json_schema_equal(instance, const_val) {
                    push_err(
                        errors,
                        options.max_errors,
                        instance_path.to_string(),
                        join_json_pointer(schema_path, "const"),
                        "const",
                        format!("value must equal constant {const_val}"),
                    );
                }
            }

            // 4. `enum`
            if let Some(enum_val) = obj.get("enum") {
                let arr = enum_val.as_array().ok_or_else(|| {
                    EngineError::InvalidInput("JSON Schema 'enum' must be an array".into())
                })?;
                if !arr.iter().any(|cand| json_schema_equal(instance, cand)) {
                    push_err(
                        errors,
                        options.max_errors,
                        instance_path.to_string(),
                        join_json_pointer(schema_path, "enum"),
                        "enum",
                        format!("value {instance} is not one of the allowed enum values"),
                    );
                }
            }

            // 5. Numeric keywords
            if let Some(num) = instance.as_f64() {
                if let Some(min_val) = obj.get("minimum") {
                    let min = min_val.as_f64().ok_or_else(|| {
                        EngineError::InvalidInput("JSON Schema 'minimum' must be a number".into())
                    })?;
                    if num < min {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "minimum"),
                            "minimum",
                            format!("value {instance} is less than minimum {min_val}"),
                        );
                    }
                }
                if let Some(max_val) = obj.get("maximum") {
                    let max = max_val.as_f64().ok_or_else(|| {
                        EngineError::InvalidInput("JSON Schema 'maximum' must be a number".into())
                    })?;
                    if num > max {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "maximum"),
                            "maximum",
                            format!("value {instance} is greater than maximum {max_val}"),
                        );
                    }
                }
                if let Some(ex_min_val) = obj.get("exclusiveMinimum") {
                    let ex_min = ex_min_val.as_f64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'exclusiveMinimum' must be a number".into(),
                        )
                    })?;
                    if num <= ex_min {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "exclusiveMinimum"),
                            "exclusiveMinimum",
                            format!("value {instance} must be strictly greater than {ex_min_val}"),
                        );
                    }
                }
                if let Some(ex_max_val) = obj.get("exclusiveMaximum") {
                    let ex_max = ex_max_val.as_f64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'exclusiveMaximum' must be a number".into(),
                        )
                    })?;
                    if num >= ex_max {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "exclusiveMaximum"),
                            "exclusiveMaximum",
                            format!("value {instance} must be strictly less than {ex_max_val}"),
                        );
                    }
                }
                if let Some(mult_val) = obj.get("multipleOf") {
                    let m = mult_val.as_f64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'multipleOf' must be a positive number".into(),
                        )
                    })?;
                    if !m.is_finite() || m <= 0.0 {
                        return Err(EngineError::InvalidInput(
                            "JSON Schema 'multipleOf' must be strictly > 0".into(),
                        ));
                    }
                    let quotient = num / m;
                    let nearest = quotient.round();
                    if (quotient - nearest).abs() > 1e-9 * nearest.abs().max(1.0) {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "multipleOf"),
                            "multipleOf",
                            format!("value {instance} is not a multiple of {mult_val}"),
                        );
                    }
                }
            }

            // 6. String keywords
            if let Some(s) = instance.as_str() {
                let char_len = s.chars().count();
                if let Some(min_len_val) = obj.get("minLength") {
                    let min_len = min_len_val.as_u64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'minLength' must be a non-negative integer".into(),
                        )
                    })? as usize;
                    if char_len < min_len {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "minLength"),
                            "minLength",
                            format!("string length {char_len} is less than minLength {min_len}"),
                        );
                    }
                }
                if let Some(max_len_val) = obj.get("maxLength") {
                    let max_len = max_len_val.as_u64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'maxLength' must be a non-negative integer".into(),
                        )
                    })? as usize;
                    if char_len > max_len {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "maxLength"),
                            "maxLength",
                            format!("string length {char_len} exceeds maxLength {max_len}"),
                        );
                    }
                }
                if let Some(pat_val) = obj.get("pattern") {
                    let pat = pat_val.as_str().ok_or_else(|| {
                        EngineError::InvalidInput("JSON Schema 'pattern' must be a string".into())
                    })?;
                    let re = RegexBuilder::new(pat)
                        .size_limit(MAX_SCHEMA_REGEX_BYTES)
                        .dfa_size_limit(MAX_SCHEMA_REGEX_BYTES)
                        .build()
                        .map_err(|e| {
                            EngineError::InvalidInput(format!(
                                "invalid JSON Schema regex pattern '{pat}': {e}"
                            ))
                        })?;
                    if !re.is_match(s) {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "pattern"),
                            "pattern",
                            format!("string does not match pattern '{pat}'"),
                        );
                    }
                }
                if options.validate_format {
                    if let Some(fmt_name) = obj.get("format").and_then(Value::as_str) {
                        if !matches_string_format(s, fmt_name) {
                            push_err(
                                errors,
                                options.max_errors,
                                instance_path.to_string(),
                                join_json_pointer(schema_path, "format"),
                                "format",
                                format!("string does not satisfy format '{fmt_name}'"),
                            );
                        }
                    }
                }
            }

            // 7. Object keywords
            if let Some(inst_obj) = instance.as_object() {
                if let Some(min_p) = obj.get("minProperties") {
                    let min_props = min_p.as_u64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'minProperties' must be a non-negative integer".into(),
                        )
                    })? as usize;
                    if inst_obj.len() < min_props {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "minProperties"),
                            "minProperties",
                            format!(
                                "object has {} properties, fewer than minProperties {min_props}",
                                inst_obj.len()
                            ),
                        );
                    }
                }
                if let Some(max_p) = obj.get("maxProperties") {
                    let max_props = max_p.as_u64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'maxProperties' must be a non-negative integer".into(),
                        )
                    })? as usize;
                    if inst_obj.len() > max_props {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "maxProperties"),
                            "maxProperties",
                            format!(
                                "object has {} properties, exceeding maxProperties {max_props}",
                                inst_obj.len()
                            ),
                        );
                    }
                }

                if let Some(req_val) = obj.get("required") {
                    let req_arr = req_val.as_array().ok_or_else(|| {
                        EngineError::InvalidInput("JSON Schema 'required' must be an array".into())
                    })?;
                    let req_sp = join_json_pointer(schema_path, "required");
                    for req_entry in req_arr {
                        let key = req_entry.as_str().ok_or_else(|| {
                            EngineError::InvalidInput(
                                "JSON Schema 'required' entries must be strings".into(),
                            )
                        })?;
                        if !inst_obj.contains_key(key) {
                            push_err(
                                errors,
                                options.max_errors,
                                join_json_pointer(instance_path, key),
                                req_sp.clone(),
                                "required",
                                format!("missing required property '{key}'"),
                            );
                        }
                    }
                }

                if let Some(dep_req) = obj.get("dependentRequired").and_then(Value::as_object) {
                    let dep_sp = join_json_pointer(schema_path, "dependentRequired");
                    for (trigger_key, deps_val) in dep_req {
                        if inst_obj.contains_key(trigger_key) {
                            if let Some(deps) = deps_val.as_array() {
                                for d in deps {
                                    if let Some(dep_key) = d.as_str() {
                                        if !inst_obj.contains_key(dep_key) {
                                            push_err(
                                                errors,
                                                options.max_errors,
                                                join_json_pointer(instance_path, dep_key),
                                                join_json_pointer(&dep_sp, trigger_key),
                                                "dependentRequired",
                                                format!(
                                                    "property '{dep_key}' is required when '{trigger_key}' is present"
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                let mut matched_props: BTreeSet<String> = BTreeSet::new();

                if let Some(props_val) = obj.get("properties") {
                    let props_map = props_val.as_object().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'properties' must be an object".into(),
                        )
                    })?;
                    let props_sp = join_json_pointer(schema_path, "properties");
                    for (prop_name, prop_schema) in props_map {
                        if let Some(prop_inst) = inst_obj.get(prop_name) {
                            matched_props.insert(prop_name.clone());
                            validate_rec(
                                prop_inst,
                                prop_schema,
                                root_schema,
                                &join_json_pointer(instance_path, prop_name),
                                &join_json_pointer(&props_sp, prop_name),
                                depth + 1,
                                options,
                                errors,
                            )?;
                        }
                    }
                }

                if let Some(pat_props_val) = obj.get("patternProperties") {
                    let pat_map = pat_props_val.as_object().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'patternProperties' must be an object".into(),
                        )
                    })?;
                    let pat_sp = join_json_pointer(schema_path, "patternProperties");
                    for (pat, pat_schema) in pat_map {
                        let re = RegexBuilder::new(pat)
                            .size_limit(MAX_SCHEMA_REGEX_BYTES)
                            .dfa_size_limit(MAX_SCHEMA_REGEX_BYTES)
                            .build()
                            .map_err(|e| {
                                EngineError::InvalidInput(format!(
                                    "invalid patternProperties regex '{pat}': {e}"
                                ))
                            })?;
                        let sub_sp = join_json_pointer(&pat_sp, pat);
                        for (k, v) in inst_obj {
                            if re.is_match(k) {
                                matched_props.insert(k.clone());
                                validate_rec(
                                    v,
                                    pat_schema,
                                    root_schema,
                                    &join_json_pointer(instance_path, k),
                                    &sub_sp,
                                    depth + 1,
                                    options,
                                    errors,
                                )?;
                            }
                        }
                    }
                }

                if let Some(add_props_schema) = obj.get("additionalProperties") {
                    let add_sp = join_json_pointer(schema_path, "additionalProperties");
                    for (k, v) in inst_obj {
                        if matched_props.contains(k) {
                            continue;
                        }
                        match add_props_schema {
                            Value::Bool(true) => {}
                            Value::Bool(false) => {
                                push_err(
                                    errors,
                                    options.max_errors,
                                    join_json_pointer(instance_path, k),
                                    add_sp.clone(),
                                    "additionalProperties",
                                    format!("additional property '{k}' is not allowed"),
                                );
                            }
                            other => {
                                validate_rec(
                                    v,
                                    other,
                                    root_schema,
                                    &join_json_pointer(instance_path, k),
                                    &add_sp,
                                    depth + 1,
                                    options,
                                    errors,
                                )?;
                            }
                        }
                    }
                }

                if let Some(prop_names_schema) = obj.get("propertyNames") {
                    let pn_sp = join_json_pointer(schema_path, "propertyNames");
                    for k in inst_obj.keys() {
                        validate_rec(
                            &Value::String(k.clone()),
                            prop_names_schema,
                            root_schema,
                            &join_json_pointer(instance_path, k),
                            &pn_sp,
                            depth + 1,
                            options,
                            errors,
                        )?;
                    }
                }
            }

            // 8. Array keywords
            if let Some(inst_arr) = instance.as_array() {
                if let Some(min_i) = obj.get("minItems") {
                    let min_items = min_i.as_u64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'minItems' must be a non-negative integer".into(),
                        )
                    })? as usize;
                    if inst_arr.len() < min_items {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "minItems"),
                            "minItems",
                            format!(
                                "array length {} is less than minItems {min_items}",
                                inst_arr.len()
                            ),
                        );
                    }
                }
                if let Some(max_i) = obj.get("maxItems") {
                    let max_items = max_i.as_u64().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'maxItems' must be a non-negative integer".into(),
                        )
                    })? as usize;
                    if inst_arr.len() > max_items {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "maxItems"),
                            "maxItems",
                            format!(
                                "array length {} exceeds maxItems {max_items}",
                                inst_arr.len()
                            ),
                        );
                    }
                }
                if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                    'uniq: for i in 0..inst_arr.len() {
                        for j in (i + 1)..inst_arr.len() {
                            if let (Some(a), Some(b)) = (inst_arr.get(i), inst_arr.get(j)) {
                                if json_schema_equal(a, b) {
                                    push_err(
                                        errors,
                                        options.max_errors,
                                        join_json_pointer(instance_path, &j.to_string()),
                                        join_json_pointer(schema_path, "uniqueItems"),
                                        "uniqueItems",
                                        format!(
                                            "array item at index {j} duplicates item at index {i}"
                                        ),
                                    );
                                    break 'uniq;
                                }
                            }
                        }
                    }
                }

                let mut prefix_len = 0usize;
                if let Some(prefix_val) = obj.get("prefixItems") {
                    let prefix_arr = prefix_val.as_array().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "JSON Schema 'prefixItems' must be an array".into(),
                        )
                    })?;
                    prefix_len = prefix_arr.len();
                    let pref_sp = join_json_pointer(schema_path, "prefixItems");
                    for (idx, sub) in prefix_arr.iter().enumerate() {
                        if let Some(elem) = inst_arr.get(idx) {
                            let idx_str = idx.to_string();
                            validate_rec(
                                elem,
                                sub,
                                root_schema,
                                &join_json_pointer(instance_path, &idx_str),
                                &join_json_pointer(&pref_sp, &idx_str),
                                depth + 1,
                                options,
                                errors,
                            )?;
                        }
                    }
                }

                if let Some(items_schema) = obj.get("items") {
                    let items_sp = join_json_pointer(schema_path, "items");
                    for (idx, elem) in inst_arr.iter().enumerate().skip(prefix_len) {
                        let idx_str = idx.to_string();
                        validate_rec(
                            elem,
                            items_schema,
                            root_schema,
                            &join_json_pointer(instance_path, &idx_str),
                            &items_sp,
                            depth + 1,
                            options,
                            errors,
                        )?;
                    }
                }

                if let Some(contains_schema) = obj.get("contains") {
                    let mut matches = 0usize;
                    for elem in inst_arr {
                        let mut probe_errs = Vec::new();
                        validate_rec(
                            elem,
                            contains_schema,
                            root_schema,
                            instance_path,
                            &join_json_pointer(schema_path, "contains"),
                            depth + 1,
                            options,
                            &mut probe_errs,
                        )?;
                        if probe_errs.is_empty() {
                            matches += 1;
                        }
                    }
                    let min_contains = obj
                        .get("minContains")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                        .unwrap_or(1);
                    let max_contains = obj
                        .get("maxContains")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize);
                    if matches < min_contains {
                        push_err(
                            errors,
                            options.max_errors,
                            instance_path.to_string(),
                            join_json_pointer(schema_path, "contains"),
                            "contains",
                            format!(
                                "array matched 'contains' schema {matches} time(s), minimum required is {min_contains}"
                            ),
                        );
                    }
                    if let Some(max_c) = max_contains {
                        if matches > max_c {
                            push_err(
                                errors,
                                options.max_errors,
                                instance_path.to_string(),
                                join_json_pointer(schema_path, "maxContains"),
                                "maxContains",
                                format!(
                                    "array matched 'contains' schema {matches} time(s), maximum allowed is {max_c}"
                                ),
                            );
                        }
                    }
                }
            }

            // 9. Combinators: `allOf`, `anyOf`, `oneOf`, `not`, `if`/`then`/`else`
            if let Some(all_val) = obj.get("allOf") {
                let branches = all_val.as_array().ok_or_else(|| {
                    EngineError::InvalidInput("JSON Schema 'allOf' must be an array".into())
                })?;
                let sp = join_json_pointer(schema_path, "allOf");
                for (idx, sub) in branches.iter().enumerate() {
                    validate_rec(
                        instance,
                        sub,
                        root_schema,
                        instance_path,
                        &join_json_pointer(&sp, &idx.to_string()),
                        depth + 1,
                        options,
                        errors,
                    )?;
                }
            }

            if let Some(any_val) = obj.get("anyOf") {
                let branches = any_val.as_array().ok_or_else(|| {
                    EngineError::InvalidInput("JSON Schema 'anyOf' must be an array".into())
                })?;
                let sp = join_json_pointer(schema_path, "anyOf");
                let mut matched = false;
                for (idx, sub) in branches.iter().enumerate() {
                    let mut branch_errs = Vec::new();
                    validate_rec(
                        instance,
                        sub,
                        root_schema,
                        instance_path,
                        &join_json_pointer(&sp, &idx.to_string()),
                        depth + 1,
                        options,
                        &mut branch_errs,
                    )?;
                    if branch_errs.is_empty() {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    push_err(
                        errors,
                        options.max_errors,
                        instance_path.to_string(),
                        sp,
                        "anyOf",
                        format!(
                            "value did not match any of the {} 'anyOf' subschemas",
                            branches.len()
                        ),
                    );
                }
            }

            if let Some(one_val) = obj.get("oneOf") {
                let branches = one_val.as_array().ok_or_else(|| {
                    EngineError::InvalidInput("JSON Schema 'oneOf' must be an array".into())
                })?;
                let sp = join_json_pointer(schema_path, "oneOf");
                let mut matched_indices = Vec::new();
                for (idx, sub) in branches.iter().enumerate() {
                    let mut branch_errs = Vec::new();
                    validate_rec(
                        instance,
                        sub,
                        root_schema,
                        instance_path,
                        &join_json_pointer(&sp, &idx.to_string()),
                        depth + 1,
                        options,
                        &mut branch_errs,
                    )?;
                    if branch_errs.is_empty() {
                        matched_indices.push(idx);
                    }
                }
                if matched_indices.len() != 1 {
                    push_err(
                        errors,
                        options.max_errors,
                        instance_path.to_string(),
                        sp,
                        "oneOf",
                        format!(
                            "value must match exactly 1 'oneOf' subschema, matched {} (indices {:?})",
                            matched_indices.len(),
                            matched_indices
                        ),
                    );
                }
            }

            if let Some(not_schema) = obj.get("not") {
                let sp = join_json_pointer(schema_path, "not");
                let mut probe_errs = Vec::new();
                validate_rec(
                    instance,
                    not_schema,
                    root_schema,
                    instance_path,
                    &sp,
                    depth + 1,
                    options,
                    &mut probe_errs,
                )?;
                if probe_errs.is_empty() {
                    push_err(
                        errors,
                        options.max_errors,
                        instance_path.to_string(),
                        sp,
                        "not",
                        "value must not match the 'not' subschema".to_string(),
                    );
                }
            }

            if let Some(if_schema) = obj.get("if") {
                let mut if_errs = Vec::new();
                validate_rec(
                    instance,
                    if_schema,
                    root_schema,
                    instance_path,
                    &join_json_pointer(schema_path, "if"),
                    depth + 1,
                    options,
                    &mut if_errs,
                )?;
                if if_errs.is_empty() {
                    if let Some(then_schema) = obj.get("then") {
                        validate_rec(
                            instance,
                            then_schema,
                            root_schema,
                            instance_path,
                            &join_json_pointer(schema_path, "then"),
                            depth + 1,
                            options,
                            errors,
                        )?;
                    }
                } else if let Some(else_schema) = obj.get("else") {
                    validate_rec(
                        instance,
                        else_schema,
                        root_schema,
                        instance_path,
                        &join_json_pointer(schema_path, "else"),
                        depth + 1,
                        options,
                        errors,
                    )?;
                }
            }

            Ok(())
        }
        _ => Err(EngineError::InvalidInput(format!(
            "invalid JSON Schema at '{schema_path}': expected object or boolean"
        ))),
    }
}

fn matches_json_schema_type(v: &Value, expected: &str) -> bool {
    match expected {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => match v {
            Value::Number(n) => {
                n.is_i64()
                    || n.is_u64()
                    || n.as_f64()
                        .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
            }
            _ => false,
        },
        _ => false,
    }
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64()
                || n.is_u64()
                || n.as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
            {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// JSON Schema Draft-2020-12 structural equality (`1 == 1.0`, exact types otherwise).
pub fn json_schema_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => {
            if let (Some(xi), Some(yi)) = (x.as_i64(), y.as_i64()) {
                return xi == yi;
            }
            if let (Some(xu), Some(yu)) = (x.as_u64(), y.as_u64()) {
                return xu == yu;
            }
            match (x.as_f64(), y.as_f64()) {
                (Some(xf), Some(yf)) => xf == yf,
                _ => false,
            }
        }
        (Value::Array(xa), Value::Array(ya)) => {
            xa.len() == ya.len()
                && xa
                    .iter()
                    .zip(ya.iter())
                    .all(|(x, y)| json_schema_equal(x, y))
        }
        (Value::Object(xm), Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| json_schema_equal(xv, yv)))
        }
        _ => false,
    }
}

fn matches_string_format(s: &str, fmt: &str) -> bool {
    match fmt {
        "email" => {
            let mut parts = s.split('@');
            let local = parts.next().unwrap_or("");
            let domain = parts.next().unwrap_or("");
            parts.next().is_none()
                && !local.is_empty()
                && !domain.is_empty()
                && domain.contains('.')
                && !s.chars().any(char::is_whitespace)
        }
        "uuid" => {
            s.len() == 36
                && s.as_bytes().get(8) == Some(&b'-')
                && s.as_bytes().get(13) == Some(&b'-')
                && s.as_bytes().get(18) == Some(&b'-')
                && s.as_bytes().get(23) == Some(&b'-')
                && s.bytes()
                    .enumerate()
                    .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
        }
        "date-time" => chrono::DateTime::parse_from_rfc3339(s).is_ok(),
        "date" => chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok(),
        "ipv4" => s.parse::<std::net::Ipv4Addr>().is_ok(),
        "ipv6" => s.parse::<std::net::Ipv6Addr>().is_ok(),
        "uri" => {
            s.starts_with("http://")
                || s.starts_with("https://")
                || s.starts_with("urn:")
                || s.contains("://")
        }
        _ => true,
    }
}

/// Workflow node executor for `n8n-nodes-base.schemaValidate` (`SchemaValidate`).
/// Validates each incoming item against a JSON Schema Draft-2020-12 contract:
/// - **Output 0 (valid):** valid items forwarded unchanged.
/// - **Output 1 (invalid):** invalid items wrapped with structured RFC 6901 JSON-Pointer error diagnostics.
pub(crate) fn exec_schema_validate(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let raw_schema = params
        .get("schema")
        .or_else(|| params.get("jsonSchema"))
        .ok_or_else(|| EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: "SchemaValidate requires a 'schema' (or 'jsonSchema') parameter".into(),
        })?;

    let first_item = items
        .first()
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let ctx = ExprContext {
        item: &first_item,
        items,
        item_index: 0,
        node_outputs,
        meta,
    };

    let schema_val: Value = match raw_schema {
        Value::String(s) => {
            let evaluated =
                evaluate_string(s, &ctx).map_err(|e| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("failed evaluating SchemaValidate schema expression: {e}"),
                })?;
            match evaluated {
                Value::String(json_str) => {
                    serde_json::from_str::<Value>(&json_str).map_err(|e| {
                        EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: format!("invalid JSON Schema string: {e}"),
                        }
                    })?
                }
                other => other,
            }
        }
        other => evaluate_value(other, &ctx).map_err(|e| EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message: format!("failed evaluating SchemaValidate schema: {e}"),
        })?,
    };

    let target_field = params
        .get("field")
        .or_else(|| params.get("targetField"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let output_mode = params
        .get("outputMode")
        .or_else(|| params.get("options").and_then(|o| o.get("outputMode")))
        .and_then(Value::as_str)
        .unwrap_or("envelope");

    let fail_on_invalid = params
        .get("failOnInvalid")
        .or_else(|| params.get("options").and_then(|o| o.get("failOnInvalid")))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let validate_format = params
        .get("validateFormat")
        .or_else(|| params.get("options").and_then(|o| o.get("validateFormat")))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let max_errors = params
        .get("maxErrors")
        .or_else(|| params.get("options").and_then(|o| o.get("maxErrors")))
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1, 1024))
        .unwrap_or(DEFAULT_SCHEMA_MAX_ERRORS);

    let opts = SchemaValidateOptions {
        max_depth: DEFAULT_SCHEMA_MAX_DEPTH,
        max_errors,
        validate_format,
    };

    let mut valid_out = Vec::new();
    let mut invalid_out = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let subject = match target_field {
            Some(path) => get_dot_path(item, path).cloned().unwrap_or(Value::Null),
            None => item.clone(),
        };
        let res = validate_json_schema_with_options(&subject, &schema_val, &opts).map_err(|e| {
            EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: e.to_string(),
            }
        })?;
        if res.valid {
            valid_out.push(item.clone());
        } else {
            if fail_on_invalid {
                let summary = res
                    .errors
                    .iter()
                    .map(|e| format!("{}: {} ({})", e.instance_path, e.message, e.keyword))
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("item {idx} failed JSON Schema validation: {summary}"),
                });
            }
            let errs_json =
                serde_json::to_value(&res.errors).unwrap_or_else(|_| Value::Array(Vec::new()));
            let out_item = if output_mode.eq_ignore_ascii_case("merge") {
                if let Some(mut obj) = item.as_object().cloned() {
                    obj.insert(
                        "_validation".to_string(),
                        json!({
                            "valid": false,
                            "errorCount": res.errors.len(),
                            "errors": errs_json,
                        }),
                    );
                    Value::Object(obj)
                } else {
                    json!({
                        "item": item,
                        "valid": false,
                        "errorCount": res.errors.len(),
                        "errors": errs_json,
                    })
                }
            } else {
                json!({
                    "item": item,
                    "valid": false,
                    "errorCount": res.errors.len(),
                    "errors": errs_json,
                })
            };
            invalid_out.push(out_item);
        }
    }

    Ok(NodeExecOutcome::branches(vec![valid_out, invalid_out]))
}
