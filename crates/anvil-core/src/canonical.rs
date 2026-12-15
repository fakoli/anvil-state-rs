//! Single canonical UTF-8 JSON encoder and domain-separated SHA-256 hashing.
//!
//! Serializes directly into a bounded `BTreeMap`-backed canonical value tree without
//! passing through `serde_json::to_value` (which silently coerces `NaN`/`Infinity` floats
//! to `null`). Object keys are sorted explicitly by **Unicode scalar value order**
//! (`BTreeMap<String, _>` / `str::cmp`), making this encoder immune to
//! `serde_json/preserve_order` feature unification and avoiding RFC 8785 UTF-16
//! code-unit order divergences.

use std::collections::BTreeMap;
use std::fmt;

use serde::ser::{
    self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant, Serializer,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::CanonicalJsonError;

/// Domain prefix for hash-chained event IDs.
pub const DOMAIN_EVENT_ID: &str = "anvil.v2.event_id\0";
/// Domain prefix for signed `AcceptanceProof` preimages.
pub const DOMAIN_ACCEPTANCE_PROOF: &str = "anvil.v2.acceptance_proof\0";
/// Domain prefix for countersigned `VerifiedProof` preimages.
pub const DOMAIN_VERIFIED_PROOF: &str = "anvil.v2.verified_proof\0";
/// Domain prefix for submitted evidence bundle digests.
pub const DOMAIN_EVIDENCE_BUNDLE: &str = "anvil.v2.evidence_bundle\0";
/// Domain prefix for canonical storage state snapshots.
pub const DOMAIN_STATE_SNAPSHOT: &str = "anvil.v2.state_snapshot\0";

/// Maximum UTF-8 bytes kept per key segment in lazy diagnostic error paths.
const MAX_ERROR_PATH_KEY_BYTES: usize = 64;

/// Bounds enforced during canonical JSON encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalLimits {
    /// Maximum nested container depth.
    pub max_depth: usize,
    /// Maximum total JSON nodes visited.
    pub max_nodes: usize,
    /// Maximum encoded UTF-8 byte length.
    pub max_bytes: usize,
    /// Maximum UTF-8 byte length for any single string or key.
    pub max_string_bytes: usize,
}

impl Default for CanonicalLimits {
    fn default() -> Self {
        Self {
            max_depth: 128,
            max_nodes: 100_000,
            max_bytes: 16 * 1024 * 1024,
            max_string_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Encode any `Serialize` value into canonical compact UTF-8 JSON bytes using default limits.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CanonicalJsonError> {
    canonical_json_bytes_with_limits(value, CanonicalLimits::default())
}

/// Encode any `Serialize` value into canonical compact UTF-8 JSON bytes with explicit limits.
pub fn canonical_json_bytes_with_limits<T: Serialize>(
    value: &T,
    limits: CanonicalLimits,
) -> Result<Vec<u8>, CanonicalJsonError> {
    let mut state = SerializeState::new(limits);
    let canonical = value
        .serialize(CanonicalSerializer {
            state: &mut state,
            depth: 0,
        })
        .map_err(|e| e.0)?;

    let mut encoder = ByteEncoder {
        limits,
        out: Vec::with_capacity(limits.max_bytes.min(256)),
    };
    encoder.encode_canonical(&canonical)?;
    Ok(encoder.out)
}

/// Encode a `serde_json::Value` into canonical compact UTF-8 JSON bytes with explicit limits.
pub fn canonical_json_value_bytes(
    value: &Value,
    limits: CanonicalLimits,
) -> Result<Vec<u8>, CanonicalJsonError> {
    canonical_json_bytes_with_limits(value, limits)
}

/// Return `true` iff `raw` parses as a valid RFC 8259 JSON object whose container nesting depth
/// does not exceed `max_depth`.
#[must_use]
pub fn is_valid_json_object_with_max_depth(raw: &str, max_depth: usize) -> bool {
    let Ok(root) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    if !root.is_object() {
        return false;
    }
    let mut stack: Vec<(&Value, usize)> = vec![(&root, 1)];
    while let Some((val, depth)) = stack.pop() {
        if depth > max_depth {
            return false;
        }
        match val {
            Value::Object(map) => {
                for v in map.values() {
                    if v.is_object() || v.is_array() {
                        stack.push((v, depth.saturating_add(1)));
                    }
                }
            }
            Value::Array(items) => {
                for v in items {
                    if v.is_object() || v.is_array() {
                        stack.push((v, depth.saturating_add(1)));
                    }
                }
            }
            _ => {}
        }
    }
    true
}

/// Compute lowercase hex SHA-256 over `domain || canonical_json_bytes(value)`.
pub fn domain_separated_sha256<T: Serialize>(
    domain: &str,
    value: &T,
) -> Result<String, CanonicalJsonError> {
    domain_separated_sha256_with_limits(domain, value, CanonicalLimits::default())
}

/// Compute lowercase hex SHA-256 over `domain || canonical_json_bytes_with_limits(value, limits)`.
pub fn domain_separated_sha256_with_limits<T: Serialize>(
    domain: &str,
    value: &T,
    limits: CanonicalLimits,
) -> Result<String, CanonicalJsonError> {
    validate_domain(domain)?;
    let encoded = canonical_json_bytes_with_limits(value, limits)?;
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(&encoded);
    Ok(hex::encode(hasher.finalize()))
}

/// Compute lowercase hex SHA-256 of arbitrary raw bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn validate_domain(domain: &str) -> Result<(), CanonicalJsonError> {
    if domain.len() <= 1 {
        return Err(CanonicalJsonError::InvalidDomain {
            reason: "domain must be non-empty before terminating NUL",
        });
    }
    if !domain.ends_with('\0') {
        return Err(CanonicalJsonError::InvalidDomain {
            reason: "domain must end with a terminating NUL byte",
        });
    }
    let label = &domain.as_bytes()[..domain.len() - 1];
    if !label.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(CanonicalJsonError::InvalidDomain {
            reason: "domain label must contain only visible non-whitespace ASCII bytes before NUL",
        });
    }
    Ok(())
}

fn encoded_str_len(s: &str) -> usize {
    let mut len = 2usize; // opening and closing quotes
    for ch in s.chars() {
        let delta = match ch {
            '"' | '\\' | '\u{0008}' | '\u{000C}' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
        len = len.saturating_add(delta);
    }
    len
}

fn encoded_int_len(v: i64) -> usize {
    if v == 0 {
        return 1;
    }
    let sign = usize::from(v < 0);
    let digits = (v.unsigned_abs().ilog10() as usize) + 1;
    sign + digits
}

fn truncate_path_key(key: &str) -> String {
    if key.len() <= MAX_ERROR_PATH_KEY_BYTES {
        return key.to_owned();
    }
    let mut end = MAX_ERROR_PATH_KEY_BYTES;
    while end > 0 && !key.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = key.get(..end).unwrap_or("");
    format!("{prefix}...")
}

// ============================================================================
// Direct Bounded BTreeMap-backed Canonical Serializer
// ============================================================================

#[derive(Debug)]
enum CanonicalValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<CanonicalValue>),
    Object(BTreeMap<String, CanonicalValue>),
}

#[derive(Debug)]
enum PathSegment {
    Index(usize),
    Key(String),
    StaticKey(&'static str),
}

#[derive(Debug)]
struct SerError(CanonicalJsonError);

impl fmt::Display for SerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for SerError {}

impl ser::Error for SerError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(CanonicalJsonError::SerializeFailed(msg.to_string()))
    }
}

struct SerializeState {
    limits: CanonicalLimits,
    nodes: usize,
    encoded_bytes: usize,
    path: Vec<PathSegment>,
}

impl SerializeState {
    fn new(limits: CanonicalLimits) -> Self {
        Self {
            limits,
            nodes: 0,
            encoded_bytes: 0,
            path: Vec::with_capacity(limits.max_depth.min(32)),
        }
    }

    fn format_path(&self) -> String {
        let mut out = String::from("$");
        for seg in &self.path {
            match seg {
                PathSegment::Index(idx) => {
                    out.push('[');
                    out.push_str(&idx.to_string());
                    out.push(']');
                }
                PathSegment::Key(k) => {
                    out.push('.');
                    out.push_str(k);
                }
                PathSegment::StaticKey(k) => {
                    out.push('.');
                    out.push_str(k);
                }
            }
        }
        out
    }

    fn bump_node(&mut self) -> Result<(), SerError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.limits.max_nodes {
            return Err(SerError(CanonicalJsonError::NodeLimitExceeded {
                path: self.format_path(),
                limit: self.limits.max_nodes,
            }));
        }
        Ok(())
    }

    fn charge_bytes(&mut self, count: usize) -> Result<(), SerError> {
        if count > self.limits.max_bytes.saturating_sub(self.encoded_bytes) {
            return Err(SerError(CanonicalJsonError::ByteLimitExceeded {
                limit: self.limits.max_bytes,
            }));
        }
        self.encoded_bytes += count;
        Ok(())
    }

    fn enter_container(&mut self, depth: usize) -> Result<usize, SerError> {
        let next = depth.saturating_add(1);
        if next > self.limits.max_depth {
            return Err(SerError(CanonicalJsonError::DepthExceeded {
                path: self.format_path(),
                limit: self.limits.max_depth,
            }));
        }
        self.charge_bytes(2)?; // container delimiters `[]` or `{}`
        Ok(next)
    }

    fn check_and_charge_string(&mut self, s: &str, extra_bytes: usize) -> Result<(), SerError> {
        if s.len() > self.limits.max_string_bytes {
            return Err(SerError(CanonicalJsonError::StringByteLimitExceeded {
                path: self.format_path(),
                limit: self.limits.max_string_bytes,
            }));
        }
        let cost = encoded_str_len(s).saturating_add(extra_bytes);
        self.charge_bytes(cost)
    }
}

struct CanonicalSerializer<'a> {
    state: &'a mut SerializeState,
    depth: usize,
}

impl<'a> Serializer for CanonicalSerializer<'a> {
    type Ok = CanonicalValue;
    type Error = SerError;

    type SerializeSeq = SeqBuilder<'a>;
    type SerializeTuple = SeqBuilder<'a>;
    type SerializeTupleStruct = SeqBuilder<'a>;
    type SerializeTupleVariant = VariantSeqBuilder<'a>;
    type SerializeMap = MapBuilder<'a>;
    type SerializeStruct = MapBuilder<'a>;
    type SerializeStructVariant = VariantMapBuilder<'a>;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        self.state.bump_node()?;
        self.state.charge_bytes(if v { 4 } else { 5 })?;
        Ok(CanonicalValue::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        self.state.bump_node()?;
        self.state.charge_bytes(encoded_int_len(v))?;
        Ok(CanonicalValue::Int(v))
    }

    fn serialize_i128(self, v: i128) -> Result<Self::Ok, Self::Error> {
        #[allow(
            clippy::map_err_ignore,
            reason = "TryFromIntError only indicates i64 overflow, which CanonicalJsonError::IntegerOutOfRange already captures"
        )]
        let int_val = i64::try_from(v).map_err(|_| {
            SerError(CanonicalJsonError::IntegerOutOfRange {
                path: self.state.format_path(),
            })
        })?;
        self.serialize_i64(int_val)
    }

    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        #[allow(
            clippy::map_err_ignore,
            reason = "TryFromIntError only indicates i64 overflow, which CanonicalJsonError::IntegerOutOfRange already captures"
        )]
        let int_val = i64::try_from(v).map_err(|_| {
            SerError(CanonicalJsonError::IntegerOutOfRange {
                path: self.state.format_path(),
            })
        })?;
        self.serialize_i64(int_val)
    }

    fn serialize_u128(self, v: u128) -> Result<Self::Ok, Self::Error> {
        #[allow(
            clippy::map_err_ignore,
            reason = "TryFromIntError only indicates i64 overflow, which CanonicalJsonError::IntegerOutOfRange already captures"
        )]
        let int_val = i64::try_from(v).map_err(|_| {
            SerError(CanonicalJsonError::IntegerOutOfRange {
                path: self.state.format_path(),
            })
        })?;
        self.serialize_i64(int_val)
    }

    fn serialize_f32(self, _v: f32) -> Result<Self::Ok, Self::Error> {
        Err(SerError(CanonicalJsonError::FloatForbidden {
            path: self.state.format_path(),
        }))
    }

    fn serialize_f64(self, _v: f64) -> Result<Self::Ok, Self::Error> {
        Err(SerError(CanonicalJsonError::FloatForbidden {
            path: self.state.format_path(),
        }))
    }

    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        let mut buf = [0u8; 4];
        self.serialize_str(v.encode_utf8(&mut buf))
    }

    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        self.state.bump_node()?;
        self.state.check_and_charge_string(v, 0)?;
        Ok(CanonicalValue::String(v.to_owned()))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        self.state.bump_node()?;
        let _next_depth = self.state.enter_container(self.depth)?;
        let cap = v
            .len()
            .min(self.state.limits.max_nodes)
            .min(self.state.limits.max_bytes)
            .min(1024);
        let mut items = Vec::with_capacity(cap);
        for (idx, &b) in v.iter().enumerate() {
            self.state.path.push(PathSegment::Index(idx));
            let res = (|| -> Result<(), SerError> {
                self.state.bump_node()?;
                let comma = usize::from(idx > 0);
                self.state
                    .charge_bytes(comma + encoded_int_len(i64::from(b)))?;
                Ok(())
            })();
            self.state.path.pop();
            res?;
            items.push(CanonicalValue::Int(i64::from(b)));
        }
        Ok(CanonicalValue::Array(items))
    }

    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        self.serialize_unit()
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        self.state.bump_node()?;
        self.state.charge_bytes(4)?; // `null`
        Ok(CanonicalValue::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
        self.serialize_unit()
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.serialize_str(variant)
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.state.bump_node()?;
        let next_depth = self.state.enter_container(self.depth)?;
        self.state.check_and_charge_string(variant, 1)?; // `"variant":`
        self.state.path.push(PathSegment::StaticKey(variant));
        let inner = value.serialize(CanonicalSerializer {
            state: self.state,
            depth: next_depth,
        });
        self.state.path.pop();
        let inner = inner?;
        let mut map = BTreeMap::new();
        map.insert(variant.to_owned(), inner);
        Ok(CanonicalValue::Object(map))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        self.state.bump_node()?;
        let next_depth = self.state.enter_container(self.depth)?;
        let cap = len
            .unwrap_or(0)
            .min(self.state.limits.max_nodes)
            .min(self.state.limits.max_bytes)
            .min(1024);
        Ok(SeqBuilder {
            state: self.state,
            depth: next_depth,
            items: Vec::with_capacity(cap),
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        self.state.bump_node()?;
        let obj_depth = self.state.enter_container(self.depth)?;
        self.state.check_and_charge_string(variant, 1)?; // `"variant":`
        self.state.path.push(PathSegment::StaticKey(variant));
        let inner_res = (|| -> Result<usize, SerError> {
            self.state.bump_node()?;
            self.state.enter_container(obj_depth)
        })();
        let seq_depth = match inner_res {
            Ok(d) => d,
            Err(e) => {
                self.state.path.pop();
                return Err(e);
            }
        };
        let cap = len
            .min(self.state.limits.max_nodes)
            .min(self.state.limits.max_bytes)
            .min(1024);
        Ok(VariantSeqBuilder {
            state: self.state,
            depth: seq_depth,
            variant: variant.to_owned(),
            items: Vec::with_capacity(cap),
        })
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        self.state.bump_node()?;
        let next_depth = self.state.enter_container(self.depth)?;
        Ok(MapBuilder {
            state: self.state,
            depth: next_depth,
            entries: BTreeMap::new(),
            next_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        self.serialize_map(Some(len))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        self.state.bump_node()?;
        let obj_depth = self.state.enter_container(self.depth)?;
        self.state.check_and_charge_string(variant, 1)?; // `"variant":`
        self.state.path.push(PathSegment::StaticKey(variant));
        let inner_res = (|| -> Result<usize, SerError> {
            self.state.bump_node()?;
            self.state.enter_container(obj_depth)
        })();
        let inner_depth = match inner_res {
            Ok(d) => d,
            Err(e) => {
                self.state.path.pop();
                return Err(e);
            }
        };
        Ok(VariantMapBuilder {
            state: self.state,
            depth: inner_depth,
            variant: variant.to_owned(),
            entries: BTreeMap::new(),
        })
    }
}

struct SeqBuilder<'a> {
    state: &'a mut SerializeState,
    depth: usize,
    items: Vec<CanonicalValue>,
}

impl SerializeSeq for SeqBuilder<'_> {
    type Ok = CanonicalValue;
    type Error = SerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        if !self.items.is_empty() {
            self.state.charge_bytes(1)?; // `,`
        }
        let idx = self.items.len();
        self.state.path.push(PathSegment::Index(idx));
        let elem = value.serialize(CanonicalSerializer {
            state: self.state,
            depth: self.depth,
        });
        self.state.path.pop();
        self.items.push(elem?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(CanonicalValue::Array(self.items))
    }
}

impl SerializeTuple for SeqBuilder<'_> {
    type Ok = CanonicalValue;
    type Error = SerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        SerializeSeq::end(self)
    }
}

impl SerializeTupleStruct for SeqBuilder<'_> {
    type Ok = CanonicalValue;
    type Error = SerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        SerializeSeq::end(self)
    }
}

struct VariantSeqBuilder<'a> {
    state: &'a mut SerializeState,
    depth: usize,
    variant: String,
    items: Vec<CanonicalValue>,
}

impl SerializeTupleVariant for VariantSeqBuilder<'_> {
    type Ok = CanonicalValue;
    type Error = SerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        if !self.items.is_empty() {
            self.state.charge_bytes(1)?; // `,`
        }
        let idx = self.items.len();
        self.state.path.push(PathSegment::Index(idx));
        let elem = value.serialize(CanonicalSerializer {
            state: self.state,
            depth: self.depth,
        });
        self.state.path.pop();
        self.items.push(elem?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.state.path.pop();
        let mut outer = BTreeMap::new();
        outer.insert(self.variant, CanonicalValue::Array(self.items));
        Ok(CanonicalValue::Object(outer))
    }
}

struct MapBuilder<'a> {
    state: &'a mut SerializeState,
    depth: usize,
    entries: BTreeMap<String, CanonicalValue>,
    next_key: Option<String>,
}

struct KeySerializer<'a> {
    state: &'a mut SerializeState,
    needs_comma: bool,
}

impl KeySerializer<'_> {
    fn non_string_key(&self) -> SerError {
        SerError(CanonicalJsonError::SerializeFailed(format!(
            "canonical JSON object keys must be strings at {}",
            self.state.format_path()
        )))
    }
}

impl Serializer for KeySerializer<'_> {
    type Ok = String;
    type Error = SerError;

    type SerializeSeq = ser::Impossible<String, SerError>;
    type SerializeTuple = ser::Impossible<String, SerError>;
    type SerializeTupleStruct = ser::Impossible<String, SerError>;
    type SerializeTupleVariant = ser::Impossible<String, SerError>;
    type SerializeMap = ser::Impossible<String, SerError>;
    type SerializeStruct = ser::Impossible<String, SerError>;
    type SerializeStructVariant = ser::Impossible<String, SerError>;

    fn serialize_bool(self, _v: bool) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_i8(self, _v: i8) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_i16(self, _v: i16) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_i32(self, _v: i32) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_i64(self, _v: i64) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_u8(self, _v: u8) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_u16(self, _v: u16) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_u32(self, _v: u32) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_u64(self, _v: u64) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_f32(self, _v: f32) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_f64(self, _v: f64) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        let mut buf = [0u8; 4];
        self.serialize_str(v.encode_utf8(&mut buf))
    }
    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        let overhead = 1 + usize::from(self.needs_comma); // `:` plus optional `,`
        self.state.check_and_charge_string(v, overhead)?;
        Ok(v.to_owned())
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, _value: &T) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.serialize_str(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(self.non_string_key())
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(self.non_string_key())
    }
}

impl SerializeMap for MapBuilder<'_> {
    type Ok = CanonicalValue;
    type Error = SerError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        if self.next_key.is_some() {
            return Err(SerError(CanonicalJsonError::SerializeFailed(format!(
                "serialize_key called twice without serialize_value at {}",
                self.state.format_path()
            ))));
        }
        let needs_comma = !self.entries.is_empty();
        self.state.path.push(PathSegment::StaticKey("<key>"));
        let key_res = key.serialize(KeySerializer {
            state: self.state,
            needs_comma,
        });
        self.state.path.pop();
        self.next_key = Some(key_res?);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let Some(key) = self.next_key.take() else {
            return Err(SerError(CanonicalJsonError::SerializeFailed(
                "serialize_value called before serialize_key".to_owned(),
            )));
        };
        if self.entries.contains_key(&key) {
            return Err(SerError(CanonicalJsonError::SerializeFailed(format!(
                "duplicate canonical JSON key {:?} at {}",
                truncate_path_key(&key),
                self.state.format_path()
            ))));
        }
        self.state
            .path
            .push(PathSegment::Key(truncate_path_key(&key)));
        let val = value.serialize(CanonicalSerializer {
            state: self.state,
            depth: self.depth,
        });
        self.state.path.pop();
        self.entries.insert(key, val?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        if self.next_key.is_some() {
            return Err(SerError(CanonicalJsonError::SerializeFailed(format!(
                "canonical JSON map ended with unpaired key at {}",
                self.state.format_path()
            ))));
        }
        Ok(CanonicalValue::Object(self.entries))
    }
}

impl SerializeStruct for MapBuilder<'_> {
    type Ok = CanonicalValue;
    type Error = SerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        if self.entries.contains_key(key) {
            return Err(SerError(CanonicalJsonError::SerializeFailed(format!(
                "duplicate canonical JSON field {key:?} at {}",
                self.state.format_path()
            ))));
        }
        let overhead = 1 + usize::from(!self.entries.is_empty()); // `:` + optional `,`
        self.state.check_and_charge_string(key, overhead)?;
        self.state.path.push(PathSegment::StaticKey(key));
        let val = value.serialize(CanonicalSerializer {
            state: self.state,
            depth: self.depth,
        });
        self.state.path.pop();
        self.entries.insert(key.to_owned(), val?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(CanonicalValue::Object(self.entries))
    }
}

struct VariantMapBuilder<'a> {
    state: &'a mut SerializeState,
    depth: usize,
    variant: String,
    entries: BTreeMap<String, CanonicalValue>,
}

impl SerializeStructVariant for VariantMapBuilder<'_> {
    type Ok = CanonicalValue;
    type Error = SerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        if self.entries.contains_key(key) {
            return Err(SerError(CanonicalJsonError::SerializeFailed(format!(
                "duplicate canonical JSON variant field {key:?} at {}",
                self.state.format_path()
            ))));
        }
        let overhead = 1 + usize::from(!self.entries.is_empty()); // `:` + optional `,`
        self.state.check_and_charge_string(key, overhead)?;
        self.state.path.push(PathSegment::StaticKey(key));
        let val = value.serialize(CanonicalSerializer {
            state: self.state,
            depth: self.depth,
        });
        self.state.path.pop();
        self.entries.insert(key.to_owned(), val?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.state.path.pop();
        let mut outer = BTreeMap::new();
        outer.insert(self.variant, CanonicalValue::Object(self.entries));
        Ok(CanonicalValue::Object(outer))
    }
}

// ============================================================================
// Compact UTF-8 Canonical Byte Encoder
// ============================================================================

struct ByteEncoder {
    limits: CanonicalLimits,
    out: Vec<u8>,
}

impl ByteEncoder {
    fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), CanonicalJsonError> {
        if bytes.len() > self.limits.max_bytes.saturating_sub(self.out.len()) {
            return Err(CanonicalJsonError::ByteLimitExceeded {
                limit: self.limits.max_bytes,
            });
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    fn push_byte(&mut self, byte: u8) -> Result<(), CanonicalJsonError> {
        if self.out.len() >= self.limits.max_bytes {
            return Err(CanonicalJsonError::ByteLimitExceeded {
                limit: self.limits.max_bytes,
            });
        }
        self.out.push(byte);
        Ok(())
    }

    fn encode_string(&mut self, s: &str) -> Result<(), CanonicalJsonError> {
        self.push_byte(b'"')?;
        for ch in s.chars() {
            match ch {
                '"' => self.push_bytes(b"\\\"")?,
                '\\' => self.push_bytes(b"\\\\")?,
                '\u{0008}' => self.push_bytes(b"\\b")?,
                '\u{000C}' => self.push_bytes(b"\\f")?,
                '\n' => self.push_bytes(b"\\n")?,
                '\r' => self.push_bytes(b"\\r")?,
                '\t' => self.push_bytes(b"\\t")?,
                c if (c as u32) < 0x20 => {
                    let code = c as u8;
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let esc = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(code >> 4) as usize],
                        HEX[(code & 0x0f) as usize],
                    ];
                    self.push_bytes(&esc)?;
                }
                c => {
                    let mut buf = [0u8; 4];
                    let encoded = c.encode_utf8(&mut buf);
                    self.push_bytes(encoded.as_bytes())?;
                }
            }
        }
        self.push_byte(b'"')
    }

    fn encode_canonical(&mut self, value: &CanonicalValue) -> Result<(), CanonicalJsonError> {
        match value {
            CanonicalValue::Null => self.push_bytes(b"null"),
            CanonicalValue::Bool(true) => self.push_bytes(b"true"),
            CanonicalValue::Bool(false) => self.push_bytes(b"false"),
            CanonicalValue::Int(i) => self.push_bytes(i.to_string().as_bytes()),
            CanonicalValue::String(s) => self.encode_string(s),
            CanonicalValue::Array(items) => {
                self.push_byte(b'[')?;
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        self.push_byte(b',')?;
                    }
                    self.encode_canonical(item)?;
                }
                self.push_byte(b']')
            }
            CanonicalValue::Object(entries) => {
                // `BTreeMap<String, _>` iterates strictly in Unicode scalar value order (`str::cmp`).
                self.push_byte(b'{')?;
                for (idx, (key, val)) in entries.iter().enumerate() {
                    if idx > 0 {
                        self.push_byte(b',')?;
                    }
                    self.encode_string(key)?;
                    self.push_byte(b':')?;
                    self.encode_canonical(val)?;
                }
                self.push_byte(b'}')
            }
        }
    }
}
