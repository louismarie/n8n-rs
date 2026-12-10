use crate::error::EngineError;
use crate::expr::{get_dot_path, set_dot_path};
use crate::nodes::NodeExecOutcome;
use crate::nodes_pass3::{make_binary_entry, read_binary_entry};
use crate::workflow::{OnErrorMode, WorkflowNode};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;

/// Default hard cap on protobuf payload size (4 MiB).
pub const MAX_PROTOBUF_BYTES: usize = 4 * 1024 * 1024;
/// Default hard cap on nested protobuf message depth.
pub const MAX_PROTOBUF_DEPTH: usize = 64;
/// Default hard cap on total decoded fields/elements per message (bomb protection).
pub const MAX_PROTOBUF_FIELDS: usize = 100_000;
/// Maximum legal protobuf field number (`2^29 - 1`).
pub const MAX_PROTOBUF_FIELD_NUMBER: u32 = 536_870_911;

/// Safety limits enforced during protobuf encoding and decoding.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtobufLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_fields: usize,
}

impl Default for ProtobufLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_PROTOBUF_BYTES,
            max_depth: MAX_PROTOBUF_DEPTH,
            max_fields: MAX_PROTOBUF_FIELDS,
        }
    }
}

/// Protobuf v3 wire type identifiers.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtoWireType {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
}

impl ProtoWireType {
    pub fn from_u8(raw: u8) -> Result<Self, EngineError> {
        match raw {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            3 | 4 => Err(EngineError::InvalidInput(format!(
                "unsupported deprecated protobuf group wire type {raw}"
            ))),
            5 => Ok(Self::Fixed32),
            other => Err(EngineError::InvalidInput(format!(
                "invalid protobuf wire type {other}"
            ))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Varint => "varint",
            Self::Fixed64 => "fixed64",
            Self::LengthDelimited => "lengthDelimited",
            Self::Fixed32 => "fixed32",
        }
    }
}

/// Protobuf v3 field scalar/composite types.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProtoFieldType {
    Int32,
    Int64,
    Uint32,
    Uint64,
    Sint32,
    Sint64,
    Bool,
    Enum,
    Fixed64,
    Sfixed64,
    Double,
    String,
    Bytes,
    Message,
    Fixed32,
    Sfixed32,
    Float,
}

impl ProtoFieldType {
    pub fn expected_wire_type(self) -> ProtoWireType {
        match self {
            Self::Int32
            | Self::Int64
            | Self::Uint32
            | Self::Uint64
            | Self::Sint32
            | Self::Sint64
            | Self::Bool
            | Self::Enum => ProtoWireType::Varint,
            Self::Fixed64 | Self::Sfixed64 | Self::Double => ProtoWireType::Fixed64,
            Self::String | Self::Bytes | Self::Message => ProtoWireType::LengthDelimited,
            Self::Fixed32 | Self::Sfixed32 | Self::Float => ProtoWireType::Fixed32,
        }
    }

    pub fn is_packable(self) -> bool {
        matches!(
            self,
            Self::Int32
                | Self::Int64
                | Self::Uint32
                | Self::Uint64
                | Self::Sint32
                | Self::Sint64
                | Self::Bool
                | Self::Enum
                | Self::Fixed64
                | Self::Sfixed64
                | Self::Double
                | Self::Fixed32
                | Self::Sfixed32
                | Self::Float
        )
    }

    pub fn default_json_value(self) -> Value {
        match self {
            Self::Int32
            | Self::Int64
            | Self::Uint32
            | Self::Uint64
            | Self::Sint32
            | Self::Sint64
            | Self::Enum
            | Self::Fixed64
            | Self::Sfixed64
            | Self::Fixed32
            | Self::Sfixed32 => Value::from(0),
            Self::Double | Self::Float => Value::from(0.0),
            Self::Bool => Value::Bool(false),
            Self::String | Self::Bytes => Value::String(String::new()),
            Self::Message => Value::Null,
        }
    }
}

/// Descriptor for a single protobuf field inside a message schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProtoFieldDescriptor {
    pub number: u32,
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: ProtoFieldType,
    #[serde(default)]
    pub repeated: bool,
    /// If `None` for a packable repeated field, defaults to `true` (proto3 standard).
    #[serde(default)]
    pub packed: Option<bool>,
    /// Named nested message reference resolved from `ProtoSchema.messages`.
    #[serde(default)]
    pub message: Option<String>,
    /// Optional inline nested message field definitions.
    #[serde(default)]
    pub fields: Vec<ProtoFieldDescriptor>,
    /// Optional enum string <-> integer mapping.
    #[serde(rename = "enumValues", default)]
    pub enum_values: BTreeMap<String, i32>,
}

/// Descriptor for a protobuf message type.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ProtoMessageDescriptor {
    #[serde(default)]
    pub fields: Vec<ProtoFieldDescriptor>,
}

/// Top-level schema descriptor passed to `encode_protobuf_with_schema` / `decode_protobuf_with_schema`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ProtoSchema {
    #[serde(default)]
    pub fields: Vec<ProtoFieldDescriptor>,
    #[serde(default)]
    pub messages: BTreeMap<String, ProtoMessageDescriptor>,
}

/// Preserved unknown wire field captured during schema-driven decode and re-emitted on encode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProtoUnknownField {
    pub number: u32,
    #[serde(rename = "wireType")]
    pub wire_type: u8,
    pub value: Value,
}

/// Options controlling protobuf encoding behavior.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProtoEncodeOptions {
    pub limits: ProtobufLimits,
    /// When `true`, suppress proto3 zero/empty scalar defaults for singular fields.
    pub omit_defaults: bool,
}

/// Options controlling protobuf decoding behavior.
#[derive(Debug, Clone, Copy)]
pub struct ProtoDecodeOptions {
    pub limits: ProtobufLimits,
    /// When `true`, retain unknown fields under `"_unknownFields"`.
    pub preserve_unknown_fields: bool,
    /// When `true`, populate missing schema fields with proto3 default values.
    pub include_defaults: bool,
}

impl Default for ProtoDecodeOptions {
    fn default() -> Self {
        Self {
            limits: ProtobufLimits::default(),
            preserve_unknown_fields: true,
            include_defaults: false,
        }
    }
}

/// Raw low-level protobuf wire field representation (used by schemaless decode & `inspect` mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawWireValue {
    Varint(u64),
    Fixed64(u64),
    LengthDelimited(Vec<u8>),
    Fixed32(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawWireField {
    pub number: u32,
    pub wire_type: ProtoWireType,
    pub value: RawWireValue,
}

// ============================================================================
// Pure-Rust ZigZag & LEB128 Varint Primitives (Zero unsafe, zero panics)
// ============================================================================

/// Protobuf zig-zag encoding for signed 32-bit integers (`sint32`).
pub fn encode_zigzag_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

/// Protobuf zig-zag decoding for signed 32-bit integers (`sint32`).
pub fn decode_zigzag_i32(u: u32) -> i32 {
    ((u >> 1) as i32) ^ -((u & 1) as i32)
}

/// Protobuf zig-zag encoding for signed 64-bit integers (`sint64`).
pub fn encode_zigzag_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

/// Protobuf zig-zag decoding for signed 64-bit integers (`sint64`).
pub fn decode_zigzag_i64(u: u64) -> i64 {
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}

/// Encodes an unsigned 64-bit integer as LEB128 protobuf varint into `out`.
pub fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

/// Decodes a LEB128 protobuf varint from `buf` starting at `*pos`, rejecting truncated or
/// overlong (>10 bytes / >64-bit overflow) encodings.
pub fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64, EngineError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for byte_idx in 0..10usize {
        let byte = *buf
            .get(*pos)
            .ok_or_else(|| EngineError::InvalidInput("truncated protobuf varint".into()))?;
        *pos = pos
            .checked_add(1)
            .ok_or_else(|| EngineError::InvalidInput("protobuf buffer cursor overflow".into()))?;
        if byte_idx == 9 && byte > 0x01 {
            return Err(EngineError::InvalidInput(
                "malformed protobuf varint: exceeds 64-bit integer range (overlong varint)".into(),
            ));
        }
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(EngineError::InvalidInput(
        "malformed protobuf varint: exceeds maximum 10-byte length".into(),
    ))
}

fn encode_tag(
    field_number: u32,
    wire_type: ProtoWireType,
    out: &mut Vec<u8>,
) -> Result<(), EngineError> {
    if field_number == 0 || field_number > MAX_PROTOBUF_FIELD_NUMBER {
        return Err(EngineError::InvalidInput(format!(
            "invalid protobuf field number {field_number}: must be in 1..={MAX_PROTOBUF_FIELD_NUMBER}"
        )));
    }
    let tag = (u64::from(field_number) << 3) | u64::from(wire_type as u8);
    encode_varint(tag, out);
    Ok(())
}

fn decode_tag(buf: &[u8], pos: &mut usize) -> Result<(u32, ProtoWireType), EngineError> {
    let tag = decode_varint(buf, pos)?;
    let wire_raw = (tag & 0x07) as u8;
    let field_num_u64 = tag >> 3;
    if field_num_u64 == 0 || field_num_u64 > u64::from(MAX_PROTOBUF_FIELD_NUMBER) {
        return Err(EngineError::InvalidInput(format!(
            "invalid protobuf field number {field_num_u64} in wire tag"
        )));
    }
    let wire_type = ProtoWireType::from_u8(wire_raw)?;
    Ok((field_num_u64 as u32, wire_type))
}

fn read_exact_slice<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    len: usize,
    ctx: &str,
) -> Result<&'a [u8], EngineError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| EngineError::InvalidInput(format!("protobuf {ctx}: length overflow")))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| EngineError::InvalidInput(format!("truncated protobuf {ctx}")))?;
    *pos = end;
    Ok(slice)
}

/// Decodes raw protobuf wire fields without requiring a schema, enforcing byte and field caps.
pub fn decode_raw_wire_fields(
    buf: &[u8],
    limits: ProtobufLimits,
) -> Result<Vec<RawWireField>, EngineError> {
    if buf.len() > limits.max_bytes {
        return Err(EngineError::InvalidInput(format!(
            "protobuf payload size {} exceeds limit of {} bytes",
            buf.len(),
            limits.max_bytes
        )));
    }
    let mut pos = 0usize;
    let mut fields = Vec::new();
    while pos < buf.len() {
        if fields.len() >= limits.max_fields {
            return Err(EngineError::InvalidInput(format!(
                "protobuf decoded field count exceeds limit ({})",
                limits.max_fields
            )));
        }
        let (number, wire_type) = decode_tag(buf, &mut pos)?;
        let value = match wire_type {
            ProtoWireType::Varint => RawWireValue::Varint(decode_varint(buf, &mut pos)?),
            ProtoWireType::Fixed64 => {
                let b = read_exact_slice(buf, &mut pos, 8, "64-bit fixed field")?;
                let arr: [u8; 8] = b.try_into().map_err(|_| {
                    EngineError::InvalidInput("truncated protobuf 64-bit fixed field".into())
                })?;
                RawWireValue::Fixed64(u64::from_le_bytes(arr))
            }
            ProtoWireType::LengthDelimited => {
                let len_u64 = decode_varint(buf, &mut pos)?;
                let len = usize::try_from(len_u64).map_err(|_| {
                    EngineError::InvalidInput("protobuf length-delimited size exceeds usize".into())
                })?;
                if len > limits.max_bytes {
                    return Err(EngineError::InvalidInput(format!(
                        "protobuf length-delimited field size {len} exceeds limit of {} bytes",
                        limits.max_bytes
                    )));
                }
                let data = read_exact_slice(buf, &mut pos, len, "length-delimited field")?;
                RawWireValue::LengthDelimited(data.to_vec())
            }
            ProtoWireType::Fixed32 => {
                let b = read_exact_slice(buf, &mut pos, 4, "32-bit fixed field")?;
                let arr: [u8; 4] = b.try_into().map_err(|_| {
                    EngineError::InvalidInput("truncated protobuf 32-bit fixed field".into())
                })?;
                RawWireValue::Fixed32(u32::from_le_bytes(arr))
            }
        };
        fields.push(RawWireField {
            number,
            wire_type,
            value,
        });
    }
    Ok(fields)
}

/// Encodes raw wire fields into canonical protobuf bytes.
pub fn encode_raw_wire_fields(
    fields: &[RawWireField],
    limits: ProtobufLimits,
) -> Result<Vec<u8>, EngineError> {
    let mut out = Vec::new();
    for f in fields {
        encode_tag(f.number, f.wire_type, &mut out)?;
        match (&f.wire_type, &f.value) {
            (ProtoWireType::Varint, RawWireValue::Varint(v)) => encode_varint(*v, &mut out),
            (ProtoWireType::Fixed64, RawWireValue::Fixed64(v)) => {
                out.extend_from_slice(&v.to_le_bytes());
            }
            (ProtoWireType::LengthDelimited, RawWireValue::LengthDelimited(bytes)) => {
                encode_varint(bytes.len() as u64, &mut out);
                out.extend_from_slice(bytes);
            }
            (ProtoWireType::Fixed32, RawWireValue::Fixed32(v)) => {
                out.extend_from_slice(&v.to_le_bytes());
            }
            _ => {
                return Err(EngineError::InvalidInput(format!(
                    "mismatched wire type {:?} for field {}",
                    f.wire_type, f.number
                )));
            }
        }
        if out.len() > limits.max_bytes {
            return Err(EngineError::InvalidInput(format!(
                "encoded protobuf payload size {} exceeds limit of {} bytes",
                out.len(),
                limits.max_bytes
            )));
        }
    }
    Ok(out)
}

// ============================================================================
// Schema-Driven Protobuf v3 Encoder / Decoder
// ============================================================================

/// Encodes a JSON object into deterministic protobuf v3 wire bytes according to `schema`.
pub fn encode_protobuf_with_schema(
    value: &Value,
    schema: &ProtoSchema,
    opts: ProtoEncodeOptions,
) -> Result<Vec<u8>, EngineError> {
    let mut field_budget = opts.limits.max_fields;
    encode_message_fields(
        value,
        &schema.fields,
        &schema.messages,
        opts,
        0,
        &mut field_budget,
    )
}

fn encode_message_fields(
    value: &Value,
    fields: &[ProtoFieldDescriptor],
    messages: &BTreeMap<String, ProtoMessageDescriptor>,
    opts: ProtoEncodeOptions,
    depth: usize,
    field_budget: &mut usize,
) -> Result<Vec<u8>, EngineError> {
    if depth > opts.limits.max_depth {
        return Err(EngineError::InvalidInput(format!(
            "protobuf nesting depth exceeds maximum limit ({})",
            opts.limits.max_depth
        )));
    }
    let obj = value.as_object().ok_or_else(|| {
        EngineError::InvalidInput("protobuf message encoding expects a JSON object".into())
    })?;

    // Index schema fields by field number (BTreeMap guarantees deterministic ascending tag order)
    let mut by_number: BTreeMap<u32, &ProtoFieldDescriptor> = BTreeMap::new();
    for fd in fields {
        if fd.number == 0 || fd.number > MAX_PROTOBUF_FIELD_NUMBER {
            return Err(EngineError::InvalidInput(format!(
                "schema field '{}' has invalid protobuf field number {}",
                fd.name, fd.number
            )));
        }
        by_number.insert(fd.number, fd);
    }

    let mut out = Vec::new();
    for fd in by_number.values() {
        let Some(field_val) = obj.get(&fd.name) else {
            continue;
        };
        if field_val.is_null() {
            continue;
        }
        if fd.repeated {
            let arr = field_val.as_array().ok_or_else(|| {
                EngineError::InvalidInput(format!(
                    "repeated protobuf field '{}' expects a JSON array",
                    fd.name
                ))
            })?;
            if arr.is_empty() {
                continue;
            }
            let use_packed = fd.field_type.is_packable() && fd.packed.unwrap_or(true);
            if use_packed {
                let mut packed_buf = Vec::new();
                for elem in arr {
                    consume_budget(field_budget, opts.limits.max_fields)?;
                    encode_scalar_payload(elem, fd, &mut packed_buf)?;
                    if packed_buf.len() > opts.limits.max_bytes {
                        return Err(EngineError::InvalidInput(format!(
                            "packed protobuf field '{}' exceeds byte limit ({})",
                            fd.name, opts.limits.max_bytes
                        )));
                    }
                }
                encode_tag(fd.number, ProtoWireType::LengthDelimited, &mut out)?;
                encode_varint(packed_buf.len() as u64, &mut out);
                out.extend_from_slice(&packed_buf);
            } else {
                for elem in arr {
                    consume_budget(field_budget, opts.limits.max_fields)?;
                    encode_single_field(elem, fd, messages, opts, depth, field_budget, &mut out)?;
                }
            }
        } else {
            if opts.omit_defaults && is_proto3_default(field_val, fd) {
                continue;
            }
            consume_budget(field_budget, opts.limits.max_fields)?;
            encode_single_field(field_val, fd, messages, opts, depth, field_budget, &mut out)?;
        }

        if out.len() > opts.limits.max_bytes {
            return Err(EngineError::InvalidInput(format!(
                "encoded protobuf payload size {} exceeds limit of {} bytes",
                out.len(),
                opts.limits.max_bytes
            )));
        }
    }

    // Re-emit preserved unknown fields deterministically if present
    if let Some(unknowns_val) = obj.get("_unknownFields") {
        let arr = unknowns_val
            .as_array()
            .ok_or_else(|| EngineError::InvalidInput("'_unknownFields' must be an array".into()))?;
        for uval in arr {
            consume_budget(field_budget, opts.limits.max_fields)?;
            let uf: ProtoUnknownField = serde_json::from_value(uval.clone()).map_err(|e| {
                EngineError::InvalidInput(format!("invalid entry in '_unknownFields': {e}"))
            })?;
            let wt = ProtoWireType::from_u8(uf.wire_type)?;
            encode_tag(uf.number, wt, &mut out)?;
            match wt {
                ProtoWireType::Varint => {
                    let v = value_to_u64(&uf.value, "_unknownFields.varint")?;
                    encode_varint(v, &mut out);
                }
                ProtoWireType::Fixed64 => {
                    let v = value_to_u64(&uf.value, "_unknownFields.fixed64")?;
                    out.extend_from_slice(&v.to_le_bytes());
                }
                ProtoWireType::LengthDelimited => {
                    let b64 = uf.value.as_str().ok_or_else(|| {
                        EngineError::InvalidInput(
                            "unknown length-delimited field value must be base64 string".into(),
                        )
                    })?;
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|e| {
                            EngineError::InvalidInput(format!(
                                "invalid base64 in unknown field {}: {e}",
                                uf.number
                            ))
                        })?;
                    encode_varint(raw.len() as u64, &mut out);
                    out.extend_from_slice(&raw);
                }
                ProtoWireType::Fixed32 => {
                    let v = value_to_u32(&uf.value, "_unknownFields.fixed32")?;
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            if out.len() > opts.limits.max_bytes {
                return Err(EngineError::InvalidInput(format!(
                    "encoded protobuf payload size {} exceeds limit of {} bytes",
                    out.len(),
                    opts.limits.max_bytes
                )));
            }
        }
    }

    Ok(out)
}

fn consume_budget(budget: &mut usize, max_fields: usize) -> Result<(), EngineError> {
    if *budget == 0 {
        return Err(EngineError::InvalidInput(format!(
            "protobuf field/element count exceeds limit ({max_fields})"
        )));
    }
    *budget -= 1;
    Ok(())
}

fn is_proto3_default(val: &Value, fd: &ProtoFieldDescriptor) -> bool {
    match fd.field_type {
        ProtoFieldType::Bool => val.as_bool() == Some(false),
        ProtoFieldType::String | ProtoFieldType::Bytes => val.as_str() == Some(""),
        ProtoFieldType::Int32
        | ProtoFieldType::Int64
        | ProtoFieldType::Uint32
        | ProtoFieldType::Uint64
        | ProtoFieldType::Sint32
        | ProtoFieldType::Sint64
        | ProtoFieldType::Fixed64
        | ProtoFieldType::Sfixed64
        | ProtoFieldType::Fixed32
        | ProtoFieldType::Sfixed32 => val.as_i64() == Some(0) || val.as_u64() == Some(0),
        ProtoFieldType::Enum => {
            if let Some(n) = val.as_i64() {
                n == 0
            } else if let Some(s) = val.as_str() {
                fd.enum_values.get(s).copied() == Some(0)
            } else {
                false
            }
        }
        ProtoFieldType::Double | ProtoFieldType::Float => val
            .as_f64()
            .is_some_and(|f| f == 0.0 && f.is_sign_positive()),
        ProtoFieldType::Message => false,
    }
}

fn encode_single_field(
    val: &Value,
    fd: &ProtoFieldDescriptor,
    messages: &BTreeMap<String, ProtoMessageDescriptor>,
    opts: ProtoEncodeOptions,
    depth: usize,
    field_budget: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), EngineError> {
    encode_tag(fd.number, fd.field_type.expected_wire_type(), out)?;
    match fd.field_type {
        ProtoFieldType::Message => {
            let nested_fields = resolve_nested_fields(fd, messages)?;
            let nested_bytes =
                encode_message_fields(val, nested_fields, messages, opts, depth + 1, field_budget)?;
            encode_varint(nested_bytes.len() as u64, out);
            out.extend_from_slice(&nested_bytes);
        }
        ProtoFieldType::String => {
            let s = val.as_str().ok_or_else(|| {
                EngineError::InvalidInput(format!("protobuf field '{}' expects a string", fd.name))
            })?;
            encode_varint(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        ProtoFieldType::Bytes => {
            let b64 = val.as_str().ok_or_else(|| {
                EngineError::InvalidInput(format!(
                    "protobuf bytes field '{}' expects a base64 string",
                    fd.name
                ))
            })?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| {
                    EngineError::InvalidInput(format!(
                        "protobuf bytes field '{}' has invalid base64: {e}",
                        fd.name
                    ))
                })?;
            encode_varint(bytes.len() as u64, out);
            out.extend_from_slice(&bytes);
        }
        _ => {
            encode_scalar_payload(val, fd, out)?;
        }
    }
    Ok(())
}

fn encode_scalar_payload(
    val: &Value,
    fd: &ProtoFieldDescriptor,
    out: &mut Vec<u8>,
) -> Result<(), EngineError> {
    match fd.field_type {
        ProtoFieldType::Int32 => {
            let v = value_to_i32(val, &fd.name)?;
            encode_varint((v as i64) as u64, out);
        }
        ProtoFieldType::Int64 => {
            let v = value_to_i64(val, &fd.name)?;
            encode_varint(v as u64, out);
        }
        ProtoFieldType::Uint32 => {
            let v = value_to_u32(val, &fd.name)?;
            encode_varint(u64::from(v), out);
        }
        ProtoFieldType::Uint64 => {
            let v = value_to_u64(val, &fd.name)?;
            encode_varint(v, out);
        }
        ProtoFieldType::Sint32 => {
            let v = value_to_i32(val, &fd.name)?;
            encode_varint(u64::from(encode_zigzag_i32(v)), out);
        }
        ProtoFieldType::Sint64 => {
            let v = value_to_i64(val, &fd.name)?;
            encode_varint(encode_zigzag_i64(v), out);
        }
        ProtoFieldType::Bool => {
            let b = val.as_bool().ok_or_else(|| {
                EngineError::InvalidInput(format!("protobuf field '{}' expects a boolean", fd.name))
            })?;
            encode_varint(u64::from(b), out);
        }
        ProtoFieldType::Enum => {
            let v = if let Some(s) = val.as_str() {
                if let Some(&mapped) = fd.enum_values.get(s) {
                    mapped
                } else {
                    s.parse::<i32>().map_err(|_| {
                        EngineError::InvalidInput(format!(
                            "unknown enum value '{s}' for protobuf field '{}'",
                            fd.name
                        ))
                    })?
                }
            } else {
                value_to_i32(val, &fd.name)?
            };
            encode_varint((v as i64) as u64, out);
        }
        ProtoFieldType::Fixed64 => {
            let v = value_to_u64(val, &fd.name)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        ProtoFieldType::Sfixed64 => {
            let v = value_to_i64(val, &fd.name)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        ProtoFieldType::Double => {
            let v = value_to_f64_proto(val, &fd.name)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        ProtoFieldType::Fixed32 => {
            let v = value_to_u32(val, &fd.name)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        ProtoFieldType::Sfixed32 => {
            let v = value_to_i32(val, &fd.name)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        ProtoFieldType::Float => {
            let v = value_to_f64_proto(val, &fd.name)? as f32;
            out.extend_from_slice(&v.to_le_bytes());
        }
        ProtoFieldType::String | ProtoFieldType::Bytes | ProtoFieldType::Message => {
            return Err(EngineError::InvalidInput(format!(
                "field '{}' is not a scalar protobuf type",
                fd.name
            )));
        }
    }
    Ok(())
}

/// Decodes protobuf v3 wire bytes into a deterministic JSON object according to `schema`.
pub fn decode_protobuf_with_schema(
    buf: &[u8],
    schema: &ProtoSchema,
    opts: ProtoDecodeOptions,
) -> Result<Value, EngineError> {
    if buf.len() > opts.limits.max_bytes {
        return Err(EngineError::InvalidInput(format!(
            "protobuf payload size {} exceeds limit of {} bytes",
            buf.len(),
            opts.limits.max_bytes
        )));
    }
    let mut field_budget = opts.limits.max_fields;
    decode_message_fields(
        buf,
        &schema.fields,
        &schema.messages,
        opts,
        0,
        &mut field_budget,
    )
}

fn decode_message_fields(
    buf: &[u8],
    fields: &[ProtoFieldDescriptor],
    messages: &BTreeMap<String, ProtoMessageDescriptor>,
    opts: ProtoDecodeOptions,
    depth: usize,
    field_budget: &mut usize,
) -> Result<Value, EngineError> {
    if depth > opts.limits.max_depth {
        return Err(EngineError::InvalidInput(format!(
            "protobuf nesting depth exceeds maximum limit ({})",
            opts.limits.max_depth
        )));
    }

    let mut by_number: BTreeMap<u32, &ProtoFieldDescriptor> = BTreeMap::new();
    for fd in fields {
        by_number.insert(fd.number, fd);
    }

    let mut decoded_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut repeated_map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut unknown_fields: Vec<ProtoUnknownField> = Vec::new();

    let mut pos = 0usize;
    while pos < buf.len() {
        consume_budget(field_budget, opts.limits.max_fields)?;
        let (number, wire_type) = decode_tag(buf, &mut pos)?;

        let Some(fd) = by_number.get(&number).copied() else {
            // Preserve unknown field verbatim
            let uf = read_unknown_field(buf, &mut pos, number, wire_type, opts.limits)?;
            if opts.preserve_unknown_fields {
                unknown_fields.push(uf);
            }
            continue;
        };

        // Handle packed repeated scalar field (`wire_type == LengthDelimited` on packable repeated)
        if fd.repeated && fd.field_type.is_packable() && wire_type == ProtoWireType::LengthDelimited
        {
            let len_u64 = decode_varint(buf, &mut pos)?;
            let len = usize::try_from(len_u64).map_err(|_| {
                EngineError::InvalidInput("protobuf packed field length exceeds usize".into())
            })?;
            if len > opts.limits.max_bytes {
                return Err(EngineError::InvalidInput(format!(
                    "protobuf packed field '{}' size {len} exceeds byte limit ({})",
                    fd.name, opts.limits.max_bytes
                )));
            }
            let sub = read_exact_slice(buf, &mut pos, len, "packed repeated field")?;
            let mut sub_pos = 0usize;
            let entry = repeated_map.entry(fd.name.clone()).or_default();
            while sub_pos < sub.len() {
                consume_budget(field_budget, opts.limits.max_fields)?;
                let elem = decode_scalar_from_wire(sub, &mut sub_pos, fd)?;
                entry.push(elem);
            }
            continue;
        }

        // If wire type doesn't match schema expectation, preserve as unknown field if enabled or fail
        if wire_type != fd.field_type.expected_wire_type() {
            if opts.preserve_unknown_fields {
                let uf = read_unknown_field(buf, &mut pos, number, wire_type, opts.limits)?;
                unknown_fields.push(uf);
                continue;
            } else {
                return Err(EngineError::InvalidInput(format!(
                    "protobuf field '{}' (#{number}) wire type mismatch: expected {:?}, got {:?}",
                    fd.name,
                    fd.field_type.expected_wire_type(),
                    wire_type
                )));
            }
        }

        let val = match fd.field_type {
            ProtoFieldType::Message => {
                let len_u64 = decode_varint(buf, &mut pos)?;
                let len = usize::try_from(len_u64).map_err(|_| {
                    EngineError::InvalidInput("protobuf nested message length exceeds usize".into())
                })?;
                if len > opts.limits.max_bytes {
                    return Err(EngineError::InvalidInput(format!(
                        "protobuf nested message '{}' size {len} exceeds byte limit ({})",
                        fd.name, opts.limits.max_bytes
                    )));
                }
                let sub = read_exact_slice(buf, &mut pos, len, "nested message")?;
                let nested_fields = resolve_nested_fields(fd, messages)?;
                decode_message_fields(sub, nested_fields, messages, opts, depth + 1, field_budget)?
            }
            ProtoFieldType::String => {
                let len_u64 = decode_varint(buf, &mut pos)?;
                let len = usize::try_from(len_u64).map_err(|_| {
                    EngineError::InvalidInput("protobuf string length exceeds usize".into())
                })?;
                if len > opts.limits.max_bytes {
                    return Err(EngineError::InvalidInput(format!(
                        "protobuf string '{}' size {len} exceeds byte limit ({})",
                        fd.name, opts.limits.max_bytes
                    )));
                }
                let sub = read_exact_slice(buf, &mut pos, len, "string field")?;
                let s = std::str::from_utf8(sub).map_err(|e| {
                    EngineError::InvalidInput(format!(
                        "protobuf string field '{}' contains invalid UTF-8: {e}",
                        fd.name
                    ))
                })?;
                Value::String(s.to_string())
            }
            ProtoFieldType::Bytes => {
                let len_u64 = decode_varint(buf, &mut pos)?;
                let len = usize::try_from(len_u64).map_err(|_| {
                    EngineError::InvalidInput("protobuf bytes length exceeds usize".into())
                })?;
                if len > opts.limits.max_bytes {
                    return Err(EngineError::InvalidInput(format!(
                        "protobuf bytes '{}' size {len} exceeds byte limit ({})",
                        fd.name, opts.limits.max_bytes
                    )));
                }
                let sub = read_exact_slice(buf, &mut pos, len, "bytes field")?;
                Value::String(base64::engine::general_purpose::STANDARD.encode(sub))
            }
            _ => decode_scalar_from_wire(buf, &mut pos, fd)?,
        };

        if fd.repeated {
            repeated_map.entry(fd.name.clone()).or_default().push(val);
        } else if fd.field_type == ProtoFieldType::Message {
            match (decoded_map.get_mut(&fd.name), val) {
                (Some(Value::Object(existing)), Value::Object(incoming)) => {
                    for (k, v) in incoming {
                        existing.insert(k, v);
                    }
                }
                (_, other) => {
                    decoded_map.insert(fd.name.clone(), other);
                }
            }
        } else {
            decoded_map.insert(fd.name.clone(), val);
        }
    }

    let mut out_obj = Map::new();
    for (k, v) in decoded_map {
        out_obj.insert(k, v);
    }
    for (k, arr) in repeated_map {
        out_obj.insert(k, Value::Array(arr));
    }

    if opts.include_defaults {
        for fd in fields {
            if !out_obj.contains_key(&fd.name) {
                if fd.repeated {
                    out_obj.insert(fd.name.clone(), Value::Array(Vec::new()));
                } else if fd.field_type != ProtoFieldType::Message {
                    out_obj.insert(fd.name.clone(), fd.field_type.default_json_value());
                }
            }
        }
    }

    if opts.preserve_unknown_fields && !unknown_fields.is_empty() {
        let uvals: Vec<Value> = unknown_fields
            .into_iter()
            .filter_map(|u| serde_json::to_value(u).ok())
            .collect();
        out_obj.insert("_unknownFields".to_string(), Value::Array(uvals));
    }

    Ok(Value::Object(out_obj))
}

fn read_unknown_field(
    buf: &[u8],
    pos: &mut usize,
    number: u32,
    wire_type: ProtoWireType,
    limits: ProtobufLimits,
) -> Result<ProtoUnknownField, EngineError> {
    let val = match wire_type {
        ProtoWireType::Varint => Value::from(decode_varint(buf, pos)?),
        ProtoWireType::Fixed64 => {
            let b = read_exact_slice(buf, pos, 8, "unknown 64-bit field")?;
            let arr: [u8; 8] = b.try_into().map_err(|_| {
                EngineError::InvalidInput("truncated protobuf unknown 64-bit field".into())
            })?;
            Value::from(u64::from_le_bytes(arr))
        }
        ProtoWireType::LengthDelimited => {
            let len_u64 = decode_varint(buf, pos)?;
            let len = usize::try_from(len_u64).map_err(|_| {
                EngineError::InvalidInput("protobuf unknown field length exceeds usize".into())
            })?;
            if len > limits.max_bytes {
                return Err(EngineError::InvalidInput(format!(
                    "protobuf unknown length-delimited field size {len} exceeds byte limit ({})",
                    limits.max_bytes
                )));
            }
            let sub = read_exact_slice(buf, pos, len, "unknown length-delimited field")?;
            Value::String(base64::engine::general_purpose::STANDARD.encode(sub))
        }
        ProtoWireType::Fixed32 => {
            let b = read_exact_slice(buf, pos, 4, "unknown 32-bit field")?;
            let arr: [u8; 4] = b.try_into().map_err(|_| {
                EngineError::InvalidInput("truncated protobuf unknown 32-bit field".into())
            })?;
            Value::from(u32::from_le_bytes(arr))
        }
    };
    Ok(ProtoUnknownField {
        number,
        wire_type: wire_type as u8,
        value: val,
    })
}

fn decode_scalar_from_wire(
    buf: &[u8],
    pos: &mut usize,
    fd: &ProtoFieldDescriptor,
) -> Result<Value, EngineError> {
    match fd.field_type {
        ProtoFieldType::Int32 => {
            let raw = decode_varint(buf, pos)?;
            Ok(Value::from(raw as i32))
        }
        ProtoFieldType::Int64 => {
            let raw = decode_varint(buf, pos)?;
            Ok(Value::from(raw as i64))
        }
        ProtoFieldType::Uint32 => {
            let raw = decode_varint(buf, pos)?;
            Ok(Value::from(raw as u32))
        }
        ProtoFieldType::Uint64 => {
            let raw = decode_varint(buf, pos)?;
            Ok(Value::from(raw))
        }
        ProtoFieldType::Sint32 => {
            let raw = decode_varint(buf, pos)?;
            Ok(Value::from(decode_zigzag_i32(raw as u32)))
        }
        ProtoFieldType::Sint64 => {
            let raw = decode_varint(buf, pos)?;
            Ok(Value::from(decode_zigzag_i64(raw)))
        }
        ProtoFieldType::Bool => {
            let raw = decode_varint(buf, pos)?;
            Ok(Value::Bool(raw != 0))
        }
        ProtoFieldType::Enum => {
            let raw = decode_varint(buf, pos)?;
            let code = raw as i32;
            if let Some((name, _)) = fd.enum_values.iter().find(|(_, &v)| v == code) {
                Ok(Value::String(name.clone()))
            } else {
                Ok(Value::from(code))
            }
        }
        ProtoFieldType::Fixed64 => {
            let b = read_exact_slice(buf, pos, 8, "fixed64 field")?;
            let arr: [u8; 8] = b.try_into().map_err(|_| {
                EngineError::InvalidInput("truncated protobuf fixed64 field".into())
            })?;
            Ok(Value::from(u64::from_le_bytes(arr)))
        }
        ProtoFieldType::Sfixed64 => {
            let b = read_exact_slice(buf, pos, 8, "sfixed64 field")?;
            let arr: [u8; 8] = b.try_into().map_err(|_| {
                EngineError::InvalidInput("truncated protobuf sfixed64 field".into())
            })?;
            Ok(Value::from(i64::from_le_bytes(arr)))
        }
        ProtoFieldType::Double => {
            let b = read_exact_slice(buf, pos, 8, "double field")?;
            let arr: [u8; 8] = b
                .try_into()
                .map_err(|_| EngineError::InvalidInput("truncated protobuf double field".into()))?;
            Ok(f64_to_proto_json(f64::from_le_bytes(arr)))
        }
        ProtoFieldType::Fixed32 => {
            let b = read_exact_slice(buf, pos, 4, "fixed32 field")?;
            let arr: [u8; 4] = b.try_into().map_err(|_| {
                EngineError::InvalidInput("truncated protobuf fixed32 field".into())
            })?;
            Ok(Value::from(u32::from_le_bytes(arr)))
        }
        ProtoFieldType::Sfixed32 => {
            let b = read_exact_slice(buf, pos, 4, "sfixed32 field")?;
            let arr: [u8; 4] = b.try_into().map_err(|_| {
                EngineError::InvalidInput("truncated protobuf sfixed32 field".into())
            })?;
            Ok(Value::from(i32::from_le_bytes(arr)))
        }
        ProtoFieldType::Float => {
            let b = read_exact_slice(buf, pos, 4, "float field")?;
            let arr: [u8; 4] = b
                .try_into()
                .map_err(|_| EngineError::InvalidInput("truncated protobuf float field".into()))?;
            Ok(f64_to_proto_json(f64::from(f32::from_le_bytes(arr))))
        }
        ProtoFieldType::String | ProtoFieldType::Bytes | ProtoFieldType::Message => Err(
            EngineError::InvalidInput(format!("field '{}' is not a scalar protobuf type", fd.name)),
        ),
    }
}

fn resolve_nested_fields<'a>(
    fd: &'a ProtoFieldDescriptor,
    messages: &'a BTreeMap<String, ProtoMessageDescriptor>,
) -> Result<&'a [ProtoFieldDescriptor], EngineError> {
    if !fd.fields.is_empty() {
        return Ok(fd.fields.as_slice());
    }
    if let Some(ref msg_name) = fd.message {
        let msg = messages.get(msg_name).ok_or_else(|| {
            EngineError::InvalidInput(format!(
                "protobuf field '{}' references undefined message type '{msg_name}'",
                fd.name
            ))
        })?;
        return Ok(msg.fields.as_slice());
    }
    Ok(&[])
}

fn f64_to_proto_json(v: f64) -> Value {
    if v.is_nan() {
        Value::String("NaN".to_string())
    } else if v.is_infinite() {
        if v.is_sign_positive() {
            Value::String("Infinity".to_string())
        } else {
            Value::String("-Infinity".to_string())
        }
    } else {
        Number::from_f64(v)
            .map(Value::Number)
            .unwrap_or_else(|| Value::from(0.0))
    }
}

fn value_to_i32(val: &Value, field: &str) -> Result<i32, EngineError> {
    if let Some(n) = val.as_i64() {
        i32::try_from(n).map_err(|_| {
            EngineError::InvalidInput(format!(
                "protobuf field '{field}' value {n} out of i32 range"
            ))
        })
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<i32>().map_err(|_| {
            EngineError::InvalidInput(format!("protobuf field '{field}' invalid i32 '{s}'"))
        })
    } else {
        Err(EngineError::InvalidInput(format!(
            "protobuf field '{field}' expects an i32 integer"
        )))
    }
}

fn value_to_i64(val: &Value, field: &str) -> Result<i64, EngineError> {
    if let Some(n) = val.as_i64() {
        Ok(n)
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<i64>().map_err(|_| {
            EngineError::InvalidInput(format!("protobuf field '{field}' invalid i64 '{s}'"))
        })
    } else {
        Err(EngineError::InvalidInput(format!(
            "protobuf field '{field}' expects an i64 integer"
        )))
    }
}

fn value_to_u32(val: &Value, field: &str) -> Result<u32, EngineError> {
    if let Some(n) = val.as_u64() {
        u32::try_from(n).map_err(|_| {
            EngineError::InvalidInput(format!(
                "protobuf field '{field}' value {n} out of u32 range"
            ))
        })
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<u32>().map_err(|_| {
            EngineError::InvalidInput(format!("protobuf field '{field}' invalid u32 '{s}'"))
        })
    } else {
        Err(EngineError::InvalidInput(format!(
            "protobuf field '{field}' expects a u32 integer"
        )))
    }
}

fn value_to_u64(val: &Value, field: &str) -> Result<u64, EngineError> {
    if let Some(n) = val.as_u64() {
        Ok(n)
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<u64>().map_err(|_| {
            EngineError::InvalidInput(format!("protobuf field '{field}' invalid u64 '{s}'"))
        })
    } else {
        Err(EngineError::InvalidInput(format!(
            "protobuf field '{field}' expects a u64 integer"
        )))
    }
}

fn value_to_f64_proto(val: &Value, field: &str) -> Result<f64, EngineError> {
    if let Some(f) = val.as_f64() {
        Ok(f)
    } else if let Some(s) = val.as_str() {
        match s.trim() {
            "NaN" => Ok(f64::NAN),
            "Infinity" => Ok(f64::INFINITY),
            "-Infinity" => Ok(f64::NEG_INFINITY),
            other => other.parse::<f64>().map_err(|_| {
                EngineError::InvalidInput(format!(
                    "protobuf field '{field}' invalid float '{other}'"
                ))
            }),
        }
    } else {
        Err(EngineError::InvalidInput(format!(
            "protobuf field '{field}' expects a floating-point number"
        )))
    }
}

// ============================================================================
// Schemaless Raw Wire Helpers
// ============================================================================

/// Encodes a schemaless JSON object keyed by field numbers (`"1"`, `"2"`, ...) into protobuf bytes.
pub fn encode_protobuf_schemaless(
    value: &Value,
    limits: ProtobufLimits,
) -> Result<Vec<u8>, EngineError> {
    let obj = value.as_object().ok_or_else(|| {
        EngineError::InvalidInput("schemaless protobuf encode expects a JSON object".into())
    })?;
    let mut indexed: BTreeMap<u32, &Value> = BTreeMap::new();
    for (k, v) in obj {
        let num = k.parse::<u32>().map_err(|_| {
            EngineError::InvalidInput(format!(
                "schemaless protobuf key '{k}' must be a positive integer field number"
            ))
        })?;
        indexed.insert(num, v);
    }

    let mut raw_fields = Vec::new();
    for (num, v) in indexed {
        push_schemaless_value(num, v, &mut raw_fields, limits, 0)?;
    }
    encode_raw_wire_fields(&raw_fields, limits)
}

fn push_schemaless_value(
    number: u32,
    val: &Value,
    out: &mut Vec<RawWireField>,
    limits: ProtobufLimits,
    depth: usize,
) -> Result<(), EngineError> {
    if depth > limits.max_depth {
        return Err(EngineError::InvalidInput(format!(
            "protobuf nesting depth exceeds maximum limit ({})",
            limits.max_depth
        )));
    }
    match val {
        Value::Null => {}
        Value::Bool(b) => out.push(RawWireField {
            number,
            wire_type: ProtoWireType::Varint,
            value: RawWireValue::Varint(u64::from(*b)),
        }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.push(RawWireField {
                    number,
                    wire_type: ProtoWireType::Varint,
                    value: RawWireValue::Varint(u),
                });
            } else if let Some(i) = n.as_i64() {
                out.push(RawWireField {
                    number,
                    wire_type: ProtoWireType::Varint,
                    value: RawWireValue::Varint(i as u64),
                });
            } else if let Some(f) = n.as_f64() {
                out.push(RawWireField {
                    number,
                    wire_type: ProtoWireType::Fixed64,
                    value: RawWireValue::Fixed64(f.to_bits()),
                });
            }
        }
        Value::String(s) => out.push(RawWireField {
            number,
            wire_type: ProtoWireType::LengthDelimited,
            value: RawWireValue::LengthDelimited(s.as_bytes().to_vec()),
        }),
        Value::Array(arr) => {
            for elem in arr {
                push_schemaless_value(number, elem, out, limits, depth)?;
            }
        }
        Value::Object(map) => {
            if let Some(wt_str) = map.get("wireType").and_then(Value::as_str) {
                let inner_val = map.get("value").unwrap_or(&Value::Null);
                match wt_str {
                    "varint" => {
                        let v = if let Some(i) = inner_val.as_i64() {
                            i as u64
                        } else {
                            value_to_u64(inner_val, "varint")?
                        };
                        out.push(RawWireField {
                            number,
                            wire_type: ProtoWireType::Varint,
                            value: RawWireValue::Varint(v),
                        });
                    }
                    "fixed64" => {
                        let v = value_to_u64(inner_val, "fixed64")?;
                        out.push(RawWireField {
                            number,
                            wire_type: ProtoWireType::Fixed64,
                            value: RawWireValue::Fixed64(v),
                        });
                    }
                    "fixed32" => {
                        let v = value_to_u32(inner_val, "fixed32")?;
                        out.push(RawWireField {
                            number,
                            wire_type: ProtoWireType::Fixed32,
                            value: RawWireValue::Fixed32(v),
                        });
                    }
                    "bytes" | "lengthDelimited" => {
                        let b64 = inner_val.as_str().ok_or_else(|| {
                            EngineError::InvalidInput("bytes wireType expects base64 string".into())
                        })?;
                        let raw = base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|e| {
                                EngineError::InvalidInput(format!("invalid base64: {e}"))
                            })?;
                        out.push(RawWireField {
                            number,
                            wire_type: ProtoWireType::LengthDelimited,
                            value: RawWireValue::LengthDelimited(raw),
                        });
                    }
                    "string" => {
                        let s = inner_val.as_str().ok_or_else(|| {
                            EngineError::InvalidInput("string wireType expects string".into())
                        })?;
                        out.push(RawWireField {
                            number,
                            wire_type: ProtoWireType::LengthDelimited,
                            value: RawWireValue::LengthDelimited(s.as_bytes().to_vec()),
                        });
                    }
                    other => {
                        return Err(EngineError::InvalidInput(format!(
                            "unknown schemaless wireType '{other}'"
                        )));
                    }
                }
            } else {
                // Nested schemaless message
                let mut nested_indexed: BTreeMap<u32, &Value> = BTreeMap::new();
                for (k, v) in map {
                    let knum = k.parse::<u32>().map_err(|_| {
                        EngineError::InvalidInput(format!(
                            "nested schemaless protobuf key '{k}' must be a field number"
                        ))
                    })?;
                    nested_indexed.insert(knum, v);
                }
                let mut nested_fields = Vec::new();
                for (knum, v) in nested_indexed {
                    push_schemaless_value(knum, v, &mut nested_fields, limits, depth + 1)?;
                }
                let nested_bytes = encode_raw_wire_fields(&nested_fields, limits)?;
                out.push(RawWireField {
                    number,
                    wire_type: ProtoWireType::LengthDelimited,
                    value: RawWireValue::LengthDelimited(nested_bytes),
                });
            }
        }
    }
    Ok(())
}

/// Decodes raw protobuf wire bytes into a deterministic JSON map keyed by field number.
pub fn decode_protobuf_schemaless(
    buf: &[u8],
    limits: ProtobufLimits,
) -> Result<Value, EngineError> {
    let raw = decode_raw_wire_fields(buf, limits)?;
    let mut grouped: BTreeMap<u32, Vec<Value>> = BTreeMap::new();
    for f in raw {
        let jv = match f.value {
            RawWireValue::Varint(v) => Value::from(v),
            RawWireValue::Fixed64(v) => Value::from(v),
            RawWireValue::Fixed32(v) => Value::from(v),
            RawWireValue::LengthDelimited(bytes) => {
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    if !s
                        .chars()
                        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
                    {
                        Value::String(s.to_string())
                    } else {
                        serde_json::json!({
                            "bytesBase64": base64::engine::general_purpose::STANDARD.encode(&bytes)
                        })
                    }
                } else {
                    serde_json::json!({
                        "bytesBase64": base64::engine::general_purpose::STANDARD.encode(&bytes)
                    })
                }
            }
        };
        grouped.entry(f.number).or_default().push(jv);
    }

    let mut out = Map::new();
    for (num, mut vals) in grouped {
        let v = if vals.len() == 1 {
            vals.pop().unwrap_or(Value::Null)
        } else {
            Value::Array(vals)
        };
        out.insert(num.to_string(), v);
    }
    Ok(Value::Object(out))
}

/// Inspects raw protobuf wire bytes returning a detailed wire-level breakdown for debugging.
pub fn inspect_protobuf_wire(buf: &[u8], limits: ProtobufLimits) -> Result<Value, EngineError> {
    let raw = decode_raw_wire_fields(buf, limits)?;
    let mut entries = Vec::with_capacity(raw.len());
    for f in raw {
        let val = match f.value {
            RawWireValue::Varint(v) => Value::from(v),
            RawWireValue::Fixed64(v) => Value::from(v),
            RawWireValue::Fixed32(v) => Value::from(v),
            RawWireValue::LengthDelimited(bytes) => {
                let mut m = Map::new();
                m.insert("byteLength".to_string(), Value::from(bytes.len()));
                m.insert(
                    "base64".to_string(),
                    Value::String(base64::engine::general_purpose::STANDARD.encode(&bytes)),
                );
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    if !s
                        .chars()
                        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
                    {
                        m.insert("utf8".to_string(), Value::String(s.to_string()));
                    }
                }
                Value::Object(m)
            }
        };
        entries.push(serde_json::json!({
            "number": f.number,
            "wireType": f.wire_type as u8,
            "wireTypeName": f.wire_type.name(),
            "value": val,
        }));
    }
    Ok(serde_json::json!({
        "byteLength": buf.len(),
        "fieldCount": entries.len(),
        "fields": entries,
    }))
}

// ============================================================================
// Workflow Node Executor: `n8n-nodes-base.protobuf`
// ============================================================================

pub(crate) fn exec_protobuf_node(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let on_error = node.effective_on_error();
    let mode = params
        .get("mode")
        .or_else(|| params.get("operation"))
        .and_then(Value::as_str)
        .unwrap_or("encode")
        .trim();

    let limits = ProtobufLimits {
        max_bytes: params
            .get("maxBytes")
            .or_else(|| params.get("options").and_then(|o| o.get("maxBytes")))
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(1, 64 * 1024 * 1024))
            .unwrap_or(MAX_PROTOBUF_BYTES),
        max_depth: params
            .get("maxDepth")
            .or_else(|| params.get("options").and_then(|o| o.get("maxDepth")))
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(1, 256))
            .unwrap_or(MAX_PROTOBUF_DEPTH),
        max_fields: params
            .get("maxFields")
            .or_else(|| params.get("options").and_then(|o| o.get("maxFields")))
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(1, 1_000_000))
            .unwrap_or(MAX_PROTOBUF_FIELDS),
    };

    let schema_opt: Option<ProtoSchema> = match params.get("schema") {
        Some(v) if !v.is_null() => Some(serde_json::from_value(v.clone()).map_err(|e| {
            EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("invalid protobuf schema: {e}"),
            }
        })?),
        _ => None,
    };

    let data_prop = params
        .get("dataPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let output_format = params
        .get("outputFormat")
        .or_else(|| params.get("encoding"))
        .and_then(Value::as_str)
        .unwrap_or("base64");
    let input_format = params
        .get("inputFormat")
        .or_else(|| params.get("encoding"))
        .and_then(Value::as_str)
        .unwrap_or("base64");
    let binary_prop = params
        .get("binaryPropertyName")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let preserve_unknown_fields = params
        .get("preserveUnknownFields")
        .or_else(|| {
            params
                .get("options")
                .and_then(|o| o.get("preserveUnknownFields"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let include_defaults = params
        .get("includeDefaults")
        .or_else(|| params.get("options").and_then(|o| o.get("includeDefaults")))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let omit_defaults = params
        .get("omitDefaults")
        .or_else(|| params.get("options").and_then(|o| o.get("omitDefaults")))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut errors = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let step_res: Result<Value, EngineError> = (|| match mode {
            "encode" | "jsonToProtobuf" => {
                let source_val = if let Some(prop) = data_prop {
                    get_dot_path(item, prop).cloned().ok_or_else(|| {
                        EngineError::InvalidInput(format!(
                            "protobuf encode source field '{prop}' not found"
                        ))
                    })?
                } else {
                    item.clone()
                };
                let bytes = if let Some(ref schema) = schema_opt {
                    encode_protobuf_with_schema(
                        &source_val,
                        schema,
                        ProtoEncodeOptions {
                            limits,
                            omit_defaults,
                        },
                    )?
                } else {
                    encode_protobuf_schemaless(&source_val, limits)?
                };

                let mut out_obj = Map::new();
                if let Some(bin_name) = binary_prop {
                    let file_name = params
                        .get("fileName")
                        .and_then(Value::as_str)
                        .unwrap_or("payload.pb");
                    let bin_entry = make_binary_entry(&bytes, "application/x-protobuf", file_name);
                    let mut bin_map = Map::new();
                    bin_map.insert(bin_name.to_string(), bin_entry);
                    out_obj.insert("binary".to_string(), Value::Object(bin_map));
                    out_obj.insert("byteLength".to_string(), Value::from(bytes.len()));
                } else {
                    let encoded_str = match output_format {
                        "hex" => hex::encode(&bytes),
                        _ => base64::engine::general_purpose::STANDARD.encode(&bytes),
                    };
                    let dest_prop = params
                        .get("destinationPropertyName")
                        .or_else(|| params.get("outputPropertyName"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("protobuf");
                    set_dot_path(&mut out_obj, dest_prop, Value::String(encoded_str), true);
                    out_obj.insert("byteLength".to_string(), Value::from(bytes.len()));
                }
                Ok(Value::Object(out_obj))
            }
            "decode" | "protobufToJson" | "inspect" => {
                let raw_bytes = if let Some(bin_name) = binary_prop {
                    let (b, _, _) = read_binary_entry(item, bin_name, &node.name)?;
                    b
                } else {
                    let src_prop = data_prop.unwrap_or("protobuf");
                    let raw_str = get_dot_path(item, src_prop)
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            EngineError::InvalidInput(format!(
                                "protobuf decode field '{src_prop}' missing or not a string"
                            ))
                        })?;
                    match input_format {
                        "hex" => hex::decode(raw_str.trim()).map_err(|e| {
                            EngineError::InvalidInput(format!("invalid hex protobuf input: {e}"))
                        })?,
                        _ => base64::engine::general_purpose::STANDARD
                            .decode(raw_str.trim())
                            .map_err(|e| {
                                EngineError::InvalidInput(format!(
                                    "invalid base64 protobuf input: {e}"
                                ))
                            })?,
                    }
                };

                let decoded = if mode == "inspect" {
                    inspect_protobuf_wire(&raw_bytes, limits)?
                } else if let Some(ref schema) = schema_opt {
                    decode_protobuf_with_schema(
                        &raw_bytes,
                        schema,
                        ProtoDecodeOptions {
                            limits,
                            preserve_unknown_fields,
                            include_defaults,
                        },
                    )?
                } else {
                    decode_protobuf_schemaless(&raw_bytes, limits)?
                };

                if let Some(dest_prop) = params
                    .get("destinationPropertyName")
                    .or_else(|| params.get("outputPropertyName"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    let mut m = Map::new();
                    set_dot_path(&mut m, dest_prop, decoded, true);
                    Ok(Value::Object(m))
                } else {
                    Ok(decoded)
                }
            }
            other => Err(EngineError::InvalidInput(format!(
                "unsupported protobuf node mode '{other}' (expected encode|decode|inspect)"
            ))),
        })();

        match step_res {
            Ok(v) => regular_out.push(v),
            Err(e) => {
                let msg = e.to_string();
                match on_error {
                    OnErrorMode::StopWorkflow => {
                        return Err(EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: msg,
                        });
                    }
                    OnErrorMode::ContinueRegularOutput => {
                        errors.push((Some(idx), msg.clone()));
                        regular_out.push(serde_json::json!({ "error": msg }));
                    }
                    OnErrorMode::ContinueErrorOutput => {
                        errors.push((Some(idx), msg.clone()));
                        error_out.push(serde_json::json!({ "error": msg }));
                    }
                }
            }
        }
    }

    let outputs = if matches!(on_error, OnErrorMode::ContinueErrorOutput) {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };

    Ok(NodeExecOutcome {
        outputs,
        errors,
        http_requests: Vec::new(),
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    })
}
