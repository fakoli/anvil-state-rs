//! Single canonical UTF-8 JSON encoder and domain-separated SHA-256 hashing.
//!
//! Object keys are sorted explicitly by **Unicode scalar value order** (`str::cmp`),
//! making this encoder immune to `serde_json/preserve_order` feature unification and
//! cleanly avoiding RFC 8785 UTF-16 code-unit order divergences.

use serde::Serialize;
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
    let json_value = serde_json::to_value(value)
        .map_err(|e| CanonicalJsonError::SerializeFailed(e.to_string()))?;
    canonical_json_value_bytes(&json_value, limits)
}

/// Encode a `serde_json::Value` into canonical compact UTF-8 JSON bytes with explicit limits.
pub fn canonical_json_value_bytes(
    value: &Value,
    limits: CanonicalLimits,
) -> Result<Vec<u8>, CanonicalJsonError> {
    let mut encoder = Encoder {
        limits,
        nodes: 0,
        out: Vec::with_capacity(256),
    };
    encoder.encode_value(value, 0, "$")?;
    Ok(encoder.out)
}

/// Compute lowercase hex SHA-256 over `domain || canonical_json_bytes(value)`.
pub fn domain_separated_sha256<T: Serialize>(
    domain: &str,
    value: &T,
) -> Result<String, CanonicalJsonError> {
    validate_domain(domain)?;
    let encoded = canonical_json_bytes(value)?;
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
    if !domain.is_ascii() {
        return Err(CanonicalJsonError::InvalidDomain {
            reason: "domain must be ASCII",
        });
    }
    if !domain.ends_with('\0') || domain.bytes().filter(|&b| b == 0).count() != 1 {
        return Err(CanonicalJsonError::InvalidDomain {
            reason: "domain must end with exactly one NUL byte",
        });
    }
    Ok(())
}

struct Encoder {
    limits: CanonicalLimits,
    nodes: usize,
    out: Vec<u8>,
}

impl Encoder {
    fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), CanonicalJsonError> {
        if self.out.len().saturating_add(bytes.len()) > self.limits.max_bytes {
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

    fn encode_string(&mut self, s: &str, path: &str) -> Result<(), CanonicalJsonError> {
        if s.len() > self.limits.max_string_bytes {
            return Err(CanonicalJsonError::StringByteLimitExceeded {
                path: path.to_owned(),
                limit: self.limits.max_string_bytes,
            });
        }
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

    fn encode_value(
        &mut self,
        value: &Value,
        depth: usize,
        path: &str,
    ) -> Result<(), CanonicalJsonError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.limits.max_nodes {
            return Err(CanonicalJsonError::NodeLimitExceeded {
                path: path.to_owned(),
                limit: self.limits.max_nodes,
            });
        }
        if depth > self.limits.max_depth {
            return Err(CanonicalJsonError::DepthExceeded {
                path: path.to_owned(),
                limit: self.limits.max_depth,
            });
        }

        match value {
            Value::Null => self.push_bytes(b"null"),
            Value::Bool(true) => self.push_bytes(b"true"),
            Value::Bool(false) => self.push_bytes(b"false"),
            Value::Number(n) => {
                if n.is_f64() {
                    return Err(CanonicalJsonError::FloatForbidden {
                        path: path.to_owned(),
                    });
                }
                let Some(int_val) = n.as_i64() else {
                    return Err(CanonicalJsonError::IntegerOutOfRange {
                        path: path.to_owned(),
                    });
                };
                self.push_bytes(int_val.to_string().as_bytes())
            }
            Value::String(s) => self.encode_string(s, path),
            Value::Array(items) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > self.limits.max_depth && !items.is_empty() {
                    return Err(CanonicalJsonError::DepthExceeded {
                        path: path.to_owned(),
                        limit: self.limits.max_depth,
                    });
                }
                self.push_byte(b'[')?;
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        self.push_byte(b',')?;
                    }
                    let child_path = format!("{path}[{idx}]");
                    self.encode_value(item, next_depth, &child_path)?;
                }
                self.push_byte(b']')
            }
            Value::Object(map) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > self.limits.max_depth && !map.is_empty() {
                    return Err(CanonicalJsonError::DepthExceeded {
                        path: path.to_owned(),
                        limit: self.limits.max_depth,
                    });
                }
                // Explicit Unicode scalar value sorting (`str::cmp`), completely immune
                // to `serde_json/preserve_order` feature unification.
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_unstable_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));

                self.push_byte(b'{')?;
                for (idx, (key, val)) in entries.into_iter().enumerate() {
                    if idx > 0 {
                        self.push_byte(b',')?;
                    }
                    let child_path = format!("{path}.{key}");
                    self.encode_string(key, &child_path)?;
                    self.push_byte(b':')?;
                    self.encode_value(val, next_depth, &child_path)?;
                }
                self.push_byte(b'}')
            }
        }
    }
}
