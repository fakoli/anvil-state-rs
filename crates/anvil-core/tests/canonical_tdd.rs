#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use anvil_core::{
    CanonicalJsonError, CanonicalLimits, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID,
    DOMAIN_EVIDENCE_BUNDLE, DOMAIN_STATE_SNAPSHOT, DOMAIN_VERIFIED_PROOF, canonical_json_bytes,
    canonical_json_bytes_with_limits, canonical_json_value_bytes, domain_separated_sha256,
    sha256_hex,
};
use proptest::prelude::*;
use serde::Serialize;
use serde_json::{Map, Value, json};

#[derive(Serialize)]
struct Scalar<T> {
    v: T,
}

#[test]
fn canonical_sorts_keys_by_unicode_scalar_order_including_supplementary_planes() {
    // Unicode scalar value order:
    // U+007F < U+0080 < U+D7FF < U+E000 < U+FFFF < U+10000 < U+1F600 < U+10FFFF
    // Note: RFC 8785 (UTF-16 code-unit order) places U+10000..=U+10FFFF (0xD800..=0xDBFF)
    // BEFORE U+E000..=U+FFFF! Anvil State-RS MUST sort by Unicode scalar value.
    let keys = [
        "\u{10FFFF}",
        "\u{1F600}",
        "\u{10000}",
        "\u{FFFF}",
        "\u{E000}",
        "\u{D7FF}",
        "\u{0080}",
        "\u{007F}",
        "a",
    ];
    let mut map = Map::new();
    for (idx, k) in keys.iter().enumerate() {
        map.insert((*k).to_owned(), Value::from(idx as i64));
    }

    let bytes = canonical_json_bytes(&Value::Object(map)).unwrap();
    let encoded = std::str::from_utf8(&bytes).unwrap();
    let expected = concat!(
        "{\"a\":8,",
        "\"\u{007F}\":7,",
        "\"\u{0080}\":6,",
        "\"\u{D7FF}\":5,",
        "\"\u{E000}\":4,",
        "\"\u{FFFF}\":3,",
        "\"\u{10000}\":2,",
        "\"\u{1F600}\":1,",
        "\"\u{10FFFF}\":0}"
    );
    assert_eq!(encoded, expected);
    assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
    assert!(!bytes.ends_with(b"\n"));
    assert!(!bytes.ends_with(b"\r"));
}

#[test]
fn canonical_forbids_all_floats_including_nan_and_infinity() {
    for val in [
        0.0f64,
        -0.0,
        1.5,
        -42.25,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        let err = canonical_json_bytes(&Scalar { v: val }).unwrap_err();
        assert!(
            matches!(err, CanonicalJsonError::FloatForbidden { .. }),
            "expected FloatForbidden for f64 {val:?}, got {err:?}"
        );
    }

    for val in [0.0f32, 3.25, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let err = canonical_json_bytes(&Scalar { v: val }).unwrap_err();
        assert!(
            matches!(err, CanonicalJsonError::FloatForbidden { .. }),
            "expected FloatForbidden for f32 {val:?}, got {err:?}"
        );
    }

    let json_float_err = canonical_json_bytes(&json!({"nested": [1, 2.0]})).unwrap_err();
    assert!(matches!(
        json_float_err,
        CanonicalJsonError::FloatForbidden { .. }
    ));
}

#[test]
fn canonical_enforces_signed_i64_bounds() {
    // Exact i64 extremes succeed
    let ok = json!({"min": i64::MIN, "max": i64::MAX, "zero": 0});
    let encoded = String::from_utf8(canonical_json_bytes(&ok).unwrap()).unwrap();
    assert_eq!(
        encoded,
        format!("{{\"max\":{},\"min\":{},\"zero\":0}}", i64::MAX, i64::MIN)
    );

    let above_max = (i64::MAX as u64) + 1;
    for result in [
        canonical_json_bytes(&Scalar { v: above_max }),
        canonical_json_bytes(&Scalar { v: u64::MAX }),
        canonical_json_bytes(&Scalar { v: u128::MAX }),
        canonical_json_bytes(&Scalar {
            v: i128::from(i64::MIN) - 1,
        }),
        canonical_json_bytes(&Scalar {
            v: i128::from(i64::MAX) + 1,
        }),
    ] {
        assert!(
            matches!(result, Err(CanonicalJsonError::IntegerOutOfRange { path }) if path == "$.v")
        );
    }
}

#[test]
fn canonical_enum_variants_preserve_bytes_and_nested_error_paths() {
    #[derive(Serialize)]
    enum Sample {
        Tuple(i64, &'static str),
        Fields { z: i64, a: bool },
    }
    let tuple = Sample::Tuple(4, "文");
    let fields = Sample::Fields { z: 2, a: true };
    for (value, encoded, variant, second) in [
        (&tuple, r#"{"Tuple":[4,"文"]}"#, "$.Tuple", "$.Tuple[1]"),
        (
            &fields,
            r#"{"Fields":{"a":true,"z":2}}"#,
            "$.Fields",
            "$.Fields.a",
        ),
    ] {
        let limits = CanonicalLimits {
            max_depth: 2,
            max_nodes: 4,
            max_bytes: encoded.len(),
            ..CanonicalLimits::default()
        };
        assert_eq!(
            canonical_json_bytes_with_limits(value, limits).unwrap(),
            encoded.as_bytes()
        );
        let check = |limits| canonical_json_bytes_with_limits(value, limits).unwrap_err();
        assert!(matches!(check(CanonicalLimits { max_depth: 1, ..limits }),
            CanonicalJsonError::DepthExceeded { path, .. } if path == variant));
        assert!(matches!(check(CanonicalLimits { max_nodes: 3, ..limits }),
            CanonicalJsonError::NodeLimitExceeded { path, .. } if path == second));
        assert!(matches!(
            check(CanonicalLimits {
                max_bytes: encoded.len() - 1,
                ..limits
            }),
            CanonicalJsonError::ByteLimitExceeded { .. }
        ));
    }
}

#[test]
fn canonical_enforces_depth_node_string_and_byte_limits_including_empty_containers() {
    let depth2 = CanonicalLimits {
        max_depth: 2,
        max_nodes: 100,
        max_bytes: 4096,
        max_string_bytes: 1024,
    };

    // Depth 2 succeeds; depth 3 fails even when innermost container is empty!
    assert!(canonical_json_bytes_with_limits(&json!({"a": {"b": 1}}), depth2).is_ok());
    assert!(canonical_json_bytes_with_limits(&json!([[1, 2]]), depth2).is_ok());
    assert!(matches!(
        canonical_json_bytes_with_limits(&json!([[[]]]), depth2),
        Err(CanonicalJsonError::DepthExceeded { .. })
    ));
    assert!(matches!(
        canonical_json_bytes_with_limits(&json!({"a": {"b": {}}}), depth2),
        Err(CanonicalJsonError::DepthExceeded { .. })
    ));

    let depth0 = CanonicalLimits {
        max_depth: 0,
        ..depth2
    };
    assert!(canonical_json_bytes_with_limits(&json!(42), depth0).is_ok());
    assert!(matches!(
        canonical_json_bytes_with_limits(&json!([]), depth0),
        Err(CanonicalJsonError::DepthExceeded { .. })
    ));
    assert!(matches!(
        canonical_json_bytes_with_limits(&json!({}), depth0),
        Err(CanonicalJsonError::DepthExceeded { .. })
    ));

    // Node limit
    let node_cap = CanonicalLimits {
        max_depth: 16,
        max_nodes: 3,
        max_bytes: 4096,
        max_string_bytes: 1024,
    };
    assert!(matches!(
        canonical_json_bytes_with_limits(&json!([1, 2, 3]), node_cap),
        Err(CanonicalJsonError::NodeLimitExceeded { .. })
    ));

    // String byte limit
    let str_cap = CanonicalLimits {
        max_depth: 16,
        max_nodes: 100,
        max_bytes: 4096,
        max_string_bytes: 4,
    };
    assert!(canonical_json_bytes_with_limits(&json!("abcd"), str_cap).is_ok());
    assert!(matches!(
        canonical_json_bytes_with_limits(&json!("abcde"), str_cap),
        Err(CanonicalJsonError::StringByteLimitExceeded { .. })
    ));
    assert!(matches!(
        canonical_json_bytes_with_limits(&json!({"abcde": 1}), str_cap),
        Err(CanonicalJsonError::StringByteLimitExceeded { .. })
    ));

    // Serialized byte limit
    let byte_cap = CanonicalLimits {
        max_depth: 16,
        max_nodes: 100,
        max_bytes: 10,
        max_string_bytes: 100,
    };
    assert!(matches!(
        canonical_json_bytes_with_limits(&json!({"key": "value"}), byte_cap),
        Err(CanonicalJsonError::ByteLimitExceeded { .. })
    ));

    // Value API matches Serialize API
    let v = json!({"b": [1, true, null], "a": "ok"});
    assert_eq!(
        canonical_json_bytes(&v).unwrap(),
        canonical_json_value_bytes(&v, CanonicalLimits::default()).unwrap()
    );

    // Non-string map keys and duplicate map keys MUST be rejected
    let mut int_key_map = BTreeMap::new();
    int_key_map.insert(1i32, "one");
    assert!(matches!(
        canonical_json_bytes(&int_key_map),
        Err(CanonicalJsonError::SerializeFailed(_))
    ));

    enum MalformedMap {
        Duplicate,
        Unpaired,
        DoubleKey,
        MissingKey,
    }
    impl Serialize for MalformedMap {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeMap;
            let mut map = serializer.serialize_map(None)?;
            match self {
                Self::Duplicate => {
                    map.serialize_entry("a", &1i64)?;
                    map.serialize_entry("a", &2i64)?;
                }
                Self::Unpaired => map.serialize_key("dangling")?,
                Self::DoubleKey => {
                    map.serialize_key("first")?;
                    map.serialize_key("second")?;
                }
                Self::MissingKey => map.serialize_value(&1i64)?,
            }
            map.end()
        }
    }
    for (malformed, diagnostic) in [
        (MalformedMap::Duplicate, "duplicate canonical JSON key"),
        (MalformedMap::Unpaired, "unpaired key"),
        (MalformedMap::DoubleKey, "serialize_key called twice"),
        (MalformedMap::MissingKey, "serialize_value called before"),
    ] {
        assert!(
            matches!(
                canonical_json_bytes(&malformed),
                Err(CanonicalJsonError::SerializeFailed(reason)) if reason.contains(diagnostic)
            ),
            "{diagnostic}"
        );
    }

    // Phase-1 fail-fast ByteLimitExceeded: custom Serialize stops on element 1 before allocating
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct GiantStream<'a> {
        visited: &'a AtomicUsize,
    }
    impl Serialize for GiantStream<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeSeq;
            let mut seq = serializer.serialize_seq(Some(1_000))?;
            let chunk = "x".repeat(10_000);
            for _ in 0..1_000 {
                self.visited.fetch_add(1, Ordering::Relaxed);
                seq.serialize_element(&chunk)?;
            }
            seq.end()
        }
    }
    let visited = AtomicUsize::new(0);
    let tight_bytes = CanonicalLimits {
        max_depth: 16,
        max_nodes: 100_000,
        max_bytes: 4096,
        max_string_bytes: 1_000_000,
    };
    let err = canonical_json_bytes_with_limits(&GiantStream { visited: &visited }, tight_bytes)
        .unwrap_err();
    assert!(matches!(
        err,
        CanonicalJsonError::ByteLimitExceeded { limit: 4096 }
    ));
    assert_eq!(
        visited.load(Ordering::Relaxed),
        1,
        "Phase 1 must fail fast on the first oversized string instead of buffering all 1,000 elements"
    );
}

#[test]
fn canonical_escapes_control_characters_and_preserves_utf8_verbatim() {
    let payload = json!({
        "controls": "\"\\\u{0008}\u{000C}\n\r\t\u{0000}\u{001F}",
        "unicode": "café 日本語 🚀"
    });
    let encoded = String::from_utf8(canonical_json_bytes(&payload).unwrap()).unwrap();
    assert_eq!(
        encoded,
        r#"{"controls":"\"\\\b\f\n\r\t\u0000\u001f","unicode":"café 日本語 🚀"}"#
    );
}

#[test]
fn canonical_domain_separated_sha256_validates_domains_and_matches_raw_hash() {
    let payload = json!({"id": "T001.3", "ok": true});

    let domains = [
        DOMAIN_EVENT_ID,
        DOMAIN_ACCEPTANCE_PROOF,
        DOMAIN_VERIFIED_PROOF,
        DOMAIN_EVIDENCE_BUNDLE,
        DOMAIN_STATE_SNAPSHOT,
    ];
    let mut digests = BTreeMap::new();
    for domain in domains {
        let digest = domain_separated_sha256(domain, &payload).unwrap();
        assert_eq!(digest.len(), 64);

        // Manually verify SHA-256(domain || canonical_json_bytes(payload))
        let mut raw = Vec::new();
        raw.extend_from_slice(domain.as_bytes());
        raw.extend_from_slice(&canonical_json_bytes(&payload).unwrap());
        assert_eq!(digest, sha256_hex(&raw));

        assert!(
            digests.insert(digest, domain).is_none(),
            "distinct domains must never collide"
        );
    }

    // Invalid domains must fail closed
    for bad_domain in [
        "",
        "\0",
        "no-trailing-nul",
        "embedded\0nul\0",
        "non-ascii-é\0",
        "has space\0",
        "has\nnewline\0",
        "\x01ctrl\0",
    ] {
        assert!(
            matches!(
                domain_separated_sha256(bad_domain, &payload),
                Err(CanonicalJsonError::InvalidDomain { .. })
            ),
            "expected InvalidDomain for {bad_domain:?}"
        );
    }
}

#[test]
fn canonical_serde_json_preserve_order_is_absent_in_workspace() {
    // Verify Cargo.toml does not enable `preserve_order` and that Map iterates in sorted BTreeMap order
    let mut m = Map::new();
    m.insert("z".to_owned(), Value::from(1));
    m.insert("a".to_owned(), Value::from(2));
    m.insert("m".to_owned(), Value::from(3));
    let keys: Vec<&str> = m.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        vec!["a", "m", "z"],
        "serde_json::Map should be BTreeMap-backed (preserve_order disabled)"
    );
}

proptest! {
    #[test]
    fn canonical_unicode_scalar_ordering_and_hash_determinism_across_permutations(
        raw_entries in prop::collection::vec(
            (
                prop::sample::select(vec![
                    "a", "b", "Z", "\u{007F}", "\u{0080}", "\u{00E9}",
                    "\u{D7FF}", "\u{E000}", "\u{F8FF}", "\u{FFFF}",
                    "\u{10000}", "\u{1F600}", "\u{1F680}", "\u{10FFFF}",
                ]),
                -1_000_000i64..=1_000_000i64,
            ),
            1..20,
        )
    ) {
        // Deduplicate deterministically into a BTreeMap (ground truth Unicode scalar order)
        let mut truth: BTreeMap<String, i64> = BTreeMap::new();
        for (k, v) in raw_entries {
            truth.insert(k.to_owned(), v);
        }

        // Build forward and reversed serde_json::Maps and compare canonical bytes + SHA-256
        let mut forward = Map::new();
        for (k, v) in &truth {
            forward.insert(k.clone(), Value::from(*v));
        }
        let mut reverse = Map::new();
        for (k, v) in truth.iter().rev() {
            reverse.insert(k.clone(), Value::from(*v));
        }

        let b_truth = canonical_json_bytes(&truth).unwrap();
        let b_fwd = canonical_json_bytes(&Value::Object(forward)).unwrap();
        let b_rev = canonical_json_bytes(&Value::Object(reverse)).unwrap();
        prop_assert_eq!(&b_truth, &b_fwd);
        prop_assert_eq!(&b_fwd, &b_rev);

        let h_truth = domain_separated_sha256(DOMAIN_EVENT_ID, &truth).unwrap();
        let h_rev = domain_separated_sha256(DOMAIN_EVENT_ID, &Value::Object(
            truth.iter().rev().map(|(k, v)| (k.clone(), Value::from(*v))).collect()
        )).unwrap();
        prop_assert_eq!(h_truth, h_rev);

        // Verify keys appear in strictly ascending Unicode scalar order in output bytes
        let encoded = std::str::from_utf8(&b_truth).unwrap();
        let expected_keys: Vec<&String> = truth.keys().collect();
        let mut search_from = 0usize;
        for key in expected_keys {
            let needle = format!("\"{key}\":");
            let found = encoded[search_from..].find(&needle);
            prop_assert!(found.is_some(), "missing key {:?} in {}", key, encoded);
            search_from += found.unwrap() + needle.len();
        }
    }
}
