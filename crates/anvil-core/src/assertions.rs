//! 12-operator deterministic JSON artifact assertion engine with strict project-root
//! path/symlink confinement, bounded reads, and float-free canonical results (`R006`, `T005`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind as IoErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::ids::normalize_conflict_path;
use crate::prd_parser::{ArtifactAssertion, AssertionValue, Predicate, PredicateOp};

/// Maximum JSON artifact file size accepted for assertion evaluation (`4 MiB`).
pub const MAX_ARTIFACT_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSON_CONVERT_DEPTH: usize = 128;
const MAX_FAILURE_MESSAGE_CHARS: usize = 512;
const MAX_DECIMAL_LEN: usize = 256;
const MAX_DECIMAL_EXP: i64 = 10_000;
const MAX_SYMLINK_HOPS: usize = 40;

/// Deterministic, float-free outcome of evaluating one [`ArtifactAssertion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionResult {
    /// Declared normalized artifact path.
    pub artifact: String,
    /// Optional bound task claim ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    /// True iff all predicates and phase checks succeeded.
    pub passed: bool,
    /// Human-readable failure reasons (empty iff `passed == true`).
    #[serde(default)]
    pub failures: Vec<String>,
    /// Observed float-free values keyed by predicate path.
    #[serde(default)]
    pub observed: BTreeMap<String, AssertionValue>,
    /// True when the artifact file does not exist yet (incomplete evidence vs. contradiction).
    #[serde(default)]
    pub missing_artifact: bool,
}

fn sanitize_bounded(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in raw.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control()
            || matches!(
                ch,
                '\u{061C}'
                    | '\u{200E}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Convert a parsed [`serde_json::Value`] into a float-free [`AssertionValue`].
#[must_use]
pub fn json_value_to_assertion_value(value: &serde_json::Value) -> AssertionValue {
    try_convert_json_bounded(value, 0).unwrap_or(AssertionValue::Null)
}

fn try_convert_json_bounded(value: &serde_json::Value, depth: usize) -> Result<AssertionValue, ()> {
    if depth >= MAX_JSON_CONVERT_DEPTH {
        return Err(());
    }
    Ok(match value {
        serde_json::Value::Null => AssertionValue::Null,
        serde_json::Value::Bool(b) => AssertionValue::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                AssertionValue::Int(i)
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    AssertionValue::Int(i)
                } else {
                    AssertionValue::Decimal(u.to_string())
                }
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    AssertionValue::Null
                } else if f == 0.0 {
                    AssertionValue::Decimal("0".to_owned())
                } else {
                    AssertionValue::Decimal(f.to_string())
                }
            } else {
                AssertionValue::Decimal(n.to_string())
            }
        }
        serde_json::Value::String(s) => AssertionValue::String(s.clone()),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for elem in items {
                out.push(try_convert_json_bounded(elem, depth + 1)?);
            }
            AssertionValue::List(out)
        }
        serde_json::Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), try_convert_json_bounded(v, depth + 1)?);
            }
            AssertionValue::Object(out)
        }
    })
}

/// Normalized exact base-10 decimal (`(-1)^negative * 0.sig_digits * 10^(exp10 + sig_digits.len())`).
///
/// Zero is uniquely represented as `(negative: false, sig_digits: [], exp10: 0)`.
/// Comparison runs in `O(len)` without allocating padded digit strings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDecimal {
    negative: bool,
    sig_digits: Vec<u8>,
    /// Power of 10 of the LEAST significant digit in `sig_digits`.
    exp10: i64,
}

impl ParsedDecimal {
    fn from_i64(v: i64) -> Self {
        if v == 0 {
            return Self {
                negative: false,
                sig_digits: Vec::new(),
                exp10: 0,
            };
        }
        let negative = v < 0;
        let abs_str = v.unsigned_abs().to_string();
        Self::normalize(negative, abs_str.as_bytes(), 0)
    }

    fn parse_str(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() || s.len() > MAX_DECIMAL_LEN {
            return None;
        }
        let (negative, rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };

        let (mantissa, exp_part) = match rest.find(['e', 'E']) {
            Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
            None => (rest, None),
        };

        let explicit_exp: i64 = match exp_part {
            Some(e) => {
                let parsed: i64 = e.parse().ok()?;
                if parsed.abs() > MAX_DECIMAL_EXP {
                    return None;
                }
                parsed
            }
            None => 0,
        };

        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((a, b)) => (a, b),
            None => (mantissa, ""),
        };
        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }

        let frac_len = i64::try_from(frac_part.len()).ok()?;
        let exp10 = explicit_exp.checked_sub(frac_len)?;
        if exp10.abs() > MAX_DECIMAL_EXP.saturating_mul(2) {
            return None;
        }

        let mut raw_digits = Vec::with_capacity(int_part.len() + frac_part.len());
        raw_digits.extend_from_slice(int_part.as_bytes());
        raw_digits.extend_from_slice(frac_part.as_bytes());
        Some(Self::normalize(negative, &raw_digits, exp10))
    }

    fn normalize(negative: bool, ascii_digits: &[u8], mut exp10: i64) -> Self {
        let first_nz = ascii_digits.iter().position(|&b| b != b'0');
        let Some(start) = first_nz else {
            return Self {
                negative: false,
                sig_digits: Vec::new(),
                exp10: 0,
            };
        };
        let mut end = ascii_digits.len();
        while end > start && ascii_digits[end - 1] == b'0' {
            end -= 1;
            exp10 = exp10.saturating_add(1);
        }
        let sig_digits = ascii_digits[start..end].iter().map(|&b| b - b'0').collect();
        Self {
            negative,
            sig_digits,
            exp10,
        }
    }

    fn is_zero(&self) -> bool {
        self.sig_digits.is_empty()
    }

    fn msd_order(&self) -> i64 {
        let len = i64::try_from(self.sig_digits.len()).unwrap_or(0);
        self.exp10.saturating_add(len.saturating_sub(1))
    }

    fn cmp_magnitude(&self, other: &Self) -> Ordering {
        match (self.is_zero(), other.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        match self.msd_order().cmp(&other.msd_order()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        let max_len = self.sig_digits.len().max(other.sig_digits.len());
        for i in 0..max_len {
            let a = self.sig_digits.get(i).copied().unwrap_or(0);
            let b = other.sig_digits.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl Ord for ParsedDecimal {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.negative, other.negative) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.cmp_magnitude(other),
            (true, true) => other.cmp_magnitude(self),
        }
    }
}

impl PartialOrd for ParsedDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn as_decimal(val: &AssertionValue) -> Option<ParsedDecimal> {
    match val {
        AssertionValue::Int(i) => Some(ParsedDecimal::from_i64(*i)),
        AssertionValue::Decimal(s) => ParsedDecimal::parse_str(s),
        AssertionValue::Null
        | AssertionValue::Bool(_)
        | AssertionValue::String(_)
        | AssertionValue::List(_)
        | AssertionValue::Object(_) => None,
    }
}

fn values_equal(lhs: &AssertionValue, rhs: &AssertionValue) -> bool {
    if let (Some(a), Some(b)) = (as_decimal(lhs), as_decimal(rhs)) {
        return a == b;
    }
    match (lhs, rhs) {
        (AssertionValue::Null, AssertionValue::Null) => true,
        (AssertionValue::Bool(a), AssertionValue::Bool(b)) => a == b,
        (AssertionValue::String(a), AssertionValue::String(b)) => a == b,
        (AssertionValue::List(a), AssertionValue::List(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| values_equal(x, y))
        }
        (AssertionValue::Object(a), AssertionValue::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|((ka, va), (kb, vb))| ka == kb && values_equal(va, vb))
        }
        _ => false,
    }
}

enum PathResolution<'a> {
    InvalidSyntax(&'static str),
    NotFound,
    Found {
        wildcard: bool,
        values: Vec<&'a AssertionValue>,
        /// True when a post-wildcard segment was missing on at least one expanded element.
        partial_missing: bool,
    },
}

fn resolve_path<'a>(doc: &'a AssertionValue, path: &str) -> PathResolution<'a> {
    if path.is_empty() {
        return PathResolution::InvalidSyntax("path must not be empty");
    }

    // Validate full path syntax upfront so malformed paths (double wildcard, empty segment,
    // unsupported bracket syntax) NEVER pass vacuously under not_contains/not_equals.
    let mut parsed_segments: Vec<(&str, bool)> = Vec::new();
    let mut saw_wildcard = false;
    for segment in path.split('.') {
        if segment.is_empty() {
            return PathResolution::InvalidSyntax("path contains an empty segment");
        }
        match segment.strip_suffix("[*]") {
            Some(base) => {
                if saw_wildcard {
                    return PathResolution::InvalidSyntax(
                        "only a single [*] wildcard level is supported",
                    );
                }
                if base.contains('[') || base.contains(']') {
                    return PathResolution::InvalidSyntax("unsupported bracket syntax in path");
                }
                saw_wildcard = true;
                parsed_segments.push((base, true));
            }
            None => {
                if segment.contains('[') || segment.contains(']') {
                    return PathResolution::InvalidSyntax("unsupported bracket syntax in path");
                }
                parsed_segments.push((segment, false));
            }
        }
    }

    let mut values: Vec<&'a AssertionValue> = vec![doc];
    let mut after_wildcard = false;
    let mut partial_missing = false;

    for (key, wildcard) in parsed_segments {
        let mut next_values = Vec::new();
        for current in values {
            let step = if key.is_empty() {
                Some(current)
            } else {
                match current {
                    AssertionValue::Object(map) => map.get(key),
                    _ => None,
                }
            };

            let Some(step_val) = step else {
                if after_wildcard {
                    // Heterogeneous list after `[*]`: keep scanning remaining elements so
                    // `not_contains`/`not_equals`/`contains`/`check_phases` inspect every
                    // matched value while universal quantifiers fail closed via `partial_missing`.
                    partial_missing = true;
                    continue;
                }
                return PathResolution::NotFound;
            };

            if wildcard {
                match step_val {
                    AssertionValue::List(items) => {
                        next_values.extend(items.iter());
                    }
                    _ => return PathResolution::NotFound,
                }
            } else {
                next_values.push(step_val);
            }
        }
        if wildcard {
            after_wildcard = true;
        }
        values = next_values;
    }

    PathResolution::Found {
        wildcard: saw_wildcard,
        values,
        partial_missing,
    }
}

fn observed_summary(values: &[&AssertionValue], wildcard: bool) -> AssertionValue {
    if !wildcard && values.len() == 1 {
        values[0].clone()
    } else {
        AssertionValue::List(values.iter().map(|&v| v.clone()).collect())
    }
}

fn check_predicate(
    doc: &AssertionValue,
    pred: &Predicate,
) -> (bool, Option<String>, AssertionValue) {
    let op = pred.op;
    let (wildcard, values, partial_missing) = match resolve_path(doc, &pred.path) {
        PathResolution::InvalidSyntax(reason) => {
            return (
                false,
                Some(sanitize_bounded(
                    &format!("invalid predicate path '{}': {reason}", pred.path),
                    MAX_FAILURE_MESSAGE_CHARS,
                )),
                AssertionValue::Null,
            );
        }
        PathResolution::NotFound => {
            // Vacuous-truth operators: an unresolved valid path proves absence ONLY when the
            // predicate itself carries an expected comparison value.
            if matches!(op, PredicateOp::NotContains | PredicateOp::NotEquals) {
                if pred.value.is_none() {
                    return (
                        false,
                        Some(sanitize_bounded(
                            &format!(
                                "predicate '{}' missing expected value for {op:?}",
                                pred.path
                            ),
                            MAX_FAILURE_MESSAGE_CHARS,
                        )),
                        AssertionValue::Null,
                    );
                }
                return (true, None, AssertionValue::Null);
            }
            return (
                false,
                Some(sanitize_bounded(
                    &format!("path '{}' not found in artifact", pred.path),
                    MAX_FAILURE_MESSAGE_CHARS,
                )),
                AssertionValue::Null,
            );
        }
        PathResolution::Found {
            wildcard,
            values,
            partial_missing,
        } => (wildcard, values, partial_missing),
    };

    let obs = observed_summary(&values, wildcard);

    match op {
        PredicateOp::Exists => {
            if !partial_missing {
                (true, None, obs)
            } else {
                (
                    false,
                    Some(sanitize_bounded(
                        &format!("path '{}' missing on one or more list elements", pred.path),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                )
            }
        }
        PredicateOp::NotNull => {
            if !partial_missing
                && !values.is_empty()
                && values.iter().all(|v| !matches!(v, AssertionValue::Null))
            {
                (true, None, obs)
            } else {
                (
                    false,
                    Some(sanitize_bounded(
                        &format!(
                            "'{}' is null, empty, or missing on a list element",
                            pred.path
                        ),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                )
            }
        }
        PredicateOp::Equals => {
            let Some(ref expected) = pred.value else {
                return (
                    false,
                    Some(format!(
                        "predicate '{}' missing expected value for equals",
                        pred.path
                    )),
                    obs,
                );
            };
            if !partial_missing
                && !values.is_empty()
                && values.iter().all(|v| values_equal(v, expected))
            {
                (true, None, obs)
            } else {
                (
                    false,
                    Some(sanitize_bounded(
                        &format!("'{}' != {expected:?} (observed {obs:?})", pred.path),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                )
            }
        }
        PredicateOp::NotEquals => {
            let Some(ref expected) = pred.value else {
                return (
                    false,
                    Some(format!(
                        "predicate '{}' missing expected value for not_equals",
                        pred.path
                    )),
                    obs,
                );
            };
            if values.iter().all(|v| !values_equal(v, expected)) {
                (true, None, obs)
            } else {
                (
                    false,
                    Some(sanitize_bounded(
                        &format!("'{}' == {expected:?}", pred.path),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                )
            }
        }
        PredicateOp::Contains => {
            let Some(ref expected) = pred.value else {
                return (
                    false,
                    Some(format!(
                        "predicate '{}' missing expected value for contains",
                        pred.path
                    )),
                    obs,
                );
            };
            let matched = value_contains(&values, wildcard, expected);
            if matched {
                (true, None, obs)
            } else {
                (
                    false,
                    Some(sanitize_bounded(
                        &format!(
                            "'{}' does not contain {expected:?} (observed {obs:?})",
                            pred.path
                        ),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                )
            }
        }
        PredicateOp::NotContains => {
            let Some(ref expected) = pred.value else {
                return (
                    false,
                    Some(format!(
                        "predicate '{}' missing expected value for not_contains",
                        pred.path
                    )),
                    obs,
                );
            };
            let matched = value_contains(&values, wildcard, expected);
            if !matched {
                (true, None, obs)
            } else {
                (
                    false,
                    Some(sanitize_bounded(
                        &format!("'{}' contains {expected:?}", pred.path),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                )
            }
        }
        PredicateOp::Gt | PredicateOp::Gte | PredicateOp::Lt | PredicateOp::Lte => {
            let Some(expected_dec) = pred.value.as_ref().and_then(as_decimal) else {
                return (
                    false,
                    Some(sanitize_bounded(
                        &format!("'{}' requires a finite numeric comparison value", pred.path),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                );
            };
            if partial_missing || values.is_empty() {
                return (
                    false,
                    Some(sanitize_bounded(
                        &format!(
                            "'{}' missing on one or more elements or resolved to zero values for {op:?}",
                            pred.path
                        ),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                );
            }
            for &v in &values {
                let Some(val_dec) = as_decimal(v) else {
                    return (
                        false,
                        Some(sanitize_bounded(
                            &format!(
                                "'{}' is not numerically comparable to {:?} (observed {obs:?})",
                                pred.path, pred.value
                            ),
                            MAX_FAILURE_MESSAGE_CHARS,
                        )),
                        obs,
                    );
                };
                let ord = val_dec.cmp(&expected_dec);
                let ok = match op {
                    PredicateOp::Gt => ord == Ordering::Greater,
                    PredicateOp::Gte => ord != Ordering::Less,
                    PredicateOp::Lt => ord == Ordering::Less,
                    PredicateOp::Lte => ord != Ordering::Greater,
                    _ => false,
                };
                if !ok {
                    return (
                        false,
                        Some(sanitize_bounded(
                            &format!(
                                "'{}' fails {op:?} {:?} (observed {obs:?})",
                                pred.path, pred.value
                            ),
                            MAX_FAILURE_MESSAGE_CHARS,
                        )),
                        obs,
                    );
                }
            }
            (true, None, obs)
        }
        PredicateOp::LenEq | PredicateOp::LenGte => {
            let Some(AssertionValue::Int(expected_i64)) = pred.value else {
                return (
                    false,
                    Some(sanitize_bounded(
                        &format!(
                            "'{}' requires a non-negative integer length target",
                            pred.path
                        ),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                );
            };
            let Ok(expected_len) = usize::try_from(expected_i64) else {
                return (
                    false,
                    Some(sanitize_bounded(
                        &format!("'{}' length target must be non-negative", pred.path),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                );
            };
            let measured = if wildcard {
                Some(values.len())
            } else if values.len() == 1 {
                match values[0] {
                    AssertionValue::List(items) => Some(items.len()),
                    AssertionValue::String(s) => Some(s.chars().count()),
                    AssertionValue::Object(map) => Some(map.len()),
                    _ => None,
                }
            } else {
                Some(values.len())
            };
            let Some(actual_len) = measured else {
                return (
                    false,
                    Some(sanitize_bounded(
                        &format!("'{}' has no length (observed {obs:?})", pred.path),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                );
            };
            let ok = match op {
                PredicateOp::LenEq => actual_len == expected_len,
                PredicateOp::LenGte => actual_len >= expected_len,
                _ => false,
            };
            if ok {
                (true, None, obs)
            } else {
                (
                    false,
                    Some(sanitize_bounded(
                        &format!(
                            "len('{}') == {actual_len}, fails {op:?} {expected_len}",
                            pred.path
                        ),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )),
                    obs,
                )
            }
        }
    }
}

fn value_contains(values: &[&AssertionValue], wildcard: bool, expected: &AssertionValue) -> bool {
    if wildcard {
        return values.iter().any(|v| values_equal(v, expected));
    }
    if values.len() == 1 {
        match values[0] {
            AssertionValue::List(items) => items.iter().any(|e| values_equal(e, expected)),
            AssertionValue::String(s) => match expected {
                AssertionValue::String(sub) => s.contains(sub.as_str()),
                _ => false,
            },
            other => values_equal(other, expected),
        }
    } else {
        values.iter().any(|v| values_equal(v, expected))
    }
}

fn check_phases(doc: &AssertionValue, assertion: &ArtifactAssertion) -> Vec<String> {
    let mut failures = Vec::new();
    if assertion.must_reach.is_none() && assertion.must_not_fail_before.is_none() {
        return failures;
    }
    let Some(ref stage_path) = assertion.stage_path else {
        failures.push(
            "phase predicates require both stage_order and stage_path on the assertion".to_owned(),
        );
        return failures;
    };
    if assertion.stage_order.is_empty() {
        failures.push(
            "phase predicates require both stage_order and stage_path on the assertion".to_owned(),
        );
        return failures;
    }

    let mut order: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, stage) in assertion.stage_order.iter().enumerate() {
        if order.insert(stage.as_str(), idx).is_some() {
            failures.push(sanitize_bounded(
                &format!("stage_order contains duplicate stage '{stage}'"),
                MAX_FAILURE_MESSAGE_CHARS,
            ));
            return failures;
        }
    }

    let mut unknown: BTreeSet<String> = BTreeSet::new();
    let mut failed_stages: Vec<&str> = Vec::new();

    match resolve_path(doc, stage_path) {
        PathResolution::InvalidSyntax(reason) => {
            failures.push(sanitize_bounded(
                &format!("invalid stage_path '{stage_path}': {reason}"),
                MAX_FAILURE_MESSAGE_CHARS,
            ));
            return failures;
        }
        PathResolution::NotFound => {}
        PathResolution::Found {
            values: raw_stages, ..
        } => {
            for val in raw_stages {
                match val {
                    AssertionValue::String(s) => {
                        if order.contains_key(s.as_str()) {
                            failed_stages.push(s.as_str());
                        } else {
                            unknown.insert(s.clone());
                        }
                    }
                    other => {
                        unknown.insert(format!("{other:?}"));
                    }
                }
            }
        }
    }

    if !unknown.is_empty() {
        let unknown_list: Vec<String> = unknown.into_iter().collect();
        failures.push(sanitize_bounded(
            &format!("artifact records unknown stage(s) {unknown_list:?} not in stage_order"),
            MAX_FAILURE_MESSAGE_CHARS,
        ));
    }

    if let Some(ref target_name) = assertion.must_not_fail_before {
        match order.get(target_name.as_str()) {
            None => failures.push(sanitize_bounded(
                &format!("must_not_fail_before stage '{target_name}' is not in stage_order"),
                MAX_FAILURE_MESSAGE_CHARS,
            )),
            Some(&target_idx) => {
                if let Some(&early) = failed_stages
                    .iter()
                    .find(|&&s| order.get(s).is_some_and(|&idx| idx < target_idx))
                {
                    failures.push(sanitize_bounded(
                        &format!("artifact failed at stage '{early}', before '{target_name}'"),
                        MAX_FAILURE_MESSAGE_CHARS,
                    ));
                }
            }
        }
    }

    if let Some(ref target_name) = assertion.must_reach {
        match order.get(target_name.as_str()) {
            None => failures.push(sanitize_bounded(
                &format!("must_reach stage '{target_name}' is not in stage_order"),
                MAX_FAILURE_MESSAGE_CHARS,
            )),
            Some(&target_idx) => {
                if let Some(&blocking) = failed_stages
                    .iter()
                    .find(|&&s| order.get(s).is_some_and(|&idx| idx <= target_idx))
                {
                    failures.push(sanitize_bounded(
                        &format!(
                            "artifact failed at stage '{blocking}', so it never completed '{target_name}'"
                        ),
                        MAX_FAILURE_MESSAGE_CHARS,
                    ));
                }
            }
        }
    }

    failures
}

/// Evaluate one [`ArtifactAssertion`] purely in memory against a parsed [`AssertionValue`].
#[must_use]
pub fn evaluate_assertion_value(
    assertion: &ArtifactAssertion,
    doc: &AssertionValue,
) -> AssertionResult {
    let mut failures = Vec::new();
    let mut observed = BTreeMap::new();

    for pred in &assertion.assertions {
        let (passed, reason, obs) = check_predicate(doc, pred);
        observed.insert(pred.path.clone(), obs);
        if !passed && let Some(msg) = reason {
            failures.push(msg);
        }
    }

    failures.extend(check_phases(doc, assertion));

    AssertionResult {
        artifact: assertion.artifact.clone(),
        claim: assertion.claim.clone(),
        passed: failures.is_empty(),
        failures,
        observed,
        missing_artifact: false,
    }
}

enum ConfinedReadError {
    Escape(String),
    Missing(String),
    Unreadable(String),
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut depth_after_root: usize = 0;
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                out.push(p.as_os_str());
            }
            Component::RootDir => {
                out.push(comp.as_os_str());
                has_root = true;
                depth_after_root = 0;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if depth_after_root > 0 {
                    out.pop();
                    depth_after_root -= 1;
                } else if !has_root {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => {
                out.push(seg);
                depth_after_root += 1;
            }
        }
    }
    out
}

fn classify_dangling_symlink(
    canonical_root: &Path,
    start_link: &Path,
    declared_artifact: &str,
) -> ConfinedReadError {
    let escape_err = || {
        ConfinedReadError::Escape(sanitize_bounded(
            &format!("artifact path '{declared_artifact}' escapes the project root"),
            MAX_FAILURE_MESSAGE_CHARS,
        ))
    };
    let missing_err = || {
        ConfinedReadError::Missing(sanitize_bounded(
            &format!("artifact '{declared_artifact}' does not exist"),
            MAX_FAILURE_MESSAGE_CHARS,
        ))
    };

    let mut link_path = start_link.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        let target = match fs::read_link(&link_path) {
            Ok(t) => t,
            Err(err) if err.kind() == IoErrorKind::NotFound => return missing_err(),
            Err(err) => {
                return ConfinedReadError::Unreadable(sanitize_bounded(
                    &format!("artifact '{declared_artifact}' unreadable: {err}"),
                    MAX_FAILURE_MESSAGE_CHARS,
                ));
            }
        };

        let parent = link_path.parent().unwrap_or(canonical_root);
        let raw_target = if target.is_absolute() {
            target
        } else {
            parent.join(target)
        };
        let next_path = normalize_lexical(&raw_target);
        if !next_path.starts_with(canonical_root) {
            return escape_err();
        }

        // Walk the relative tail of `next_path` from `canonical_root` to detect both
        // intermediate symlinked directories escaping root and chained dangling symlinks.
        let Ok(rel_tail) = next_path.strip_prefix(canonical_root) else {
            return escape_err();
        };
        let mut step = canonical_root.to_path_buf();
        let mut next_dangling_link: Option<PathBuf> = None;
        for comp in rel_tail.components() {
            step.push(comp.as_os_str());
            match fs::symlink_metadata(&step) {
                Ok(meta) if meta.file_type().is_symlink() => match fs::canonicalize(&step) {
                    Ok(resolved) => {
                        if !resolved.starts_with(canonical_root) {
                            return escape_err();
                        }
                        step = resolved;
                    }
                    Err(err) if err.kind() == IoErrorKind::NotFound => {
                        next_dangling_link = Some(step);
                        break;
                    }
                    Err(err) => {
                        return ConfinedReadError::Unreadable(sanitize_bounded(
                            &format!("artifact '{declared_artifact}' unreadable: {err}"),
                            MAX_FAILURE_MESSAGE_CHARS,
                        ));
                    }
                },
                Ok(_) => {}
                Err(err) if err.kind() == IoErrorKind::NotFound => return missing_err(),
                Err(err) => {
                    return ConfinedReadError::Unreadable(sanitize_bounded(
                        &format!("artifact '{declared_artifact}' unreadable: {err}"),
                        MAX_FAILURE_MESSAGE_CHARS,
                    ));
                }
            }
        }

        if let Some(chained) = next_dangling_link {
            link_path = chained;
        } else {
            return missing_err();
        }
    }

    ConfinedReadError::Unreadable(sanitize_bounded(
        &format!("artifact '{declared_artifact}' exceeded maximum symlink hop depth"),
        MAX_FAILURE_MESSAGE_CHARS,
    ))
}

fn read_confined_artifact_file(
    project_root: &Path,
    declared_artifact: &str,
) -> Result<Vec<u8>, ConfinedReadError> {
    let norm = normalize_conflict_path(declared_artifact).map_err(|err| {
        let detail = match &err {
            CoreError::InvalidConflictPath { reason, .. } => *reason,
            _ => "",
        };
        let msg = if detail.is_empty() {
            format!("artifact path '{declared_artifact}' escapes the project root ({err})")
        } else {
            format!("artifact path '{declared_artifact}' escapes the project root ({detail})")
        };
        ConfinedReadError::Escape(sanitize_bounded(&msg, MAX_FAILURE_MESSAGE_CHARS))
    })?;

    let canonical_root = fs::canonicalize(project_root).map_err(|e| {
        ConfinedReadError::Unreadable(sanitize_bounded(
            &format!("project root unreadable: {e}"),
            MAX_FAILURE_MESSAGE_CHARS,
        ))
    })?;

    // Walk every component from canonical_root so symlinked parent directories or dangling
    // symlinks pointing outside project_root are caught as escapes (never misreported as missing).
    let mut cursor = PathBuf::from(&canonical_root);
    for seg in norm.split('/') {
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    match fs::canonicalize(&cursor) {
                        Ok(resolved) => {
                            if !resolved.starts_with(&canonical_root) {
                                return Err(ConfinedReadError::Escape(sanitize_bounded(
                                    &format!(
                                        "artifact path '{declared_artifact}' escapes the project root"
                                    ),
                                    MAX_FAILURE_MESSAGE_CHARS,
                                )));
                            }
                            cursor = resolved;
                        }
                        Err(err) if err.kind() == IoErrorKind::NotFound => {
                            return Err(classify_dangling_symlink(
                                &canonical_root,
                                &cursor,
                                declared_artifact,
                            ));
                        }
                        Err(err) => {
                            return Err(ConfinedReadError::Unreadable(sanitize_bounded(
                                &format!("artifact '{declared_artifact}' unreadable: {err}"),
                                MAX_FAILURE_MESSAGE_CHARS,
                            )));
                        }
                    }
                }
            }
            Err(err) if err.kind() == IoErrorKind::NotFound => {
                return Err(ConfinedReadError::Missing(sanitize_bounded(
                    &format!("artifact '{declared_artifact}' does not exist"),
                    MAX_FAILURE_MESSAGE_CHARS,
                )));
            }
            Err(err) => {
                return Err(ConfinedReadError::Unreadable(sanitize_bounded(
                    &format!("artifact '{declared_artifact}' unreadable: {err}"),
                    MAX_FAILURE_MESSAGE_CHARS,
                )));
            }
        }
    }

    let resolved_leaf = fs::canonicalize(&cursor).map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            ConfinedReadError::Missing(sanitize_bounded(
                &format!("artifact '{declared_artifact}' does not exist"),
                MAX_FAILURE_MESSAGE_CHARS,
            ))
        } else {
            ConfinedReadError::Unreadable(sanitize_bounded(
                &format!("artifact '{declared_artifact}' unreadable: {err}"),
                MAX_FAILURE_MESSAGE_CHARS,
            ))
        }
    })?;

    if !resolved_leaf.starts_with(&canonical_root) {
        return Err(ConfinedReadError::Escape(sanitize_bounded(
            &format!("artifact path '{declared_artifact}' escapes the project root"),
            MAX_FAILURE_MESSAGE_CHARS,
        )));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `resolved_leaf` is canonicalized (contains no symlinks), so O_NOFOLLOW closes
        // leaf-swap TOCTOU races and O_NONBLOCK prevents blocking on FIFOs/special devices.
        open_opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = open_opts.open(&resolved_leaf).map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            ConfinedReadError::Missing(sanitize_bounded(
                &format!("artifact '{declared_artifact}' does not exist"),
                MAX_FAILURE_MESSAGE_CHARS,
            ))
        } else {
            ConfinedReadError::Unreadable(sanitize_bounded(
                &format!("artifact '{declared_artifact}' unreadable: {err}"),
                MAX_FAILURE_MESSAGE_CHARS,
            ))
        }
    })?;

    let meta = file.metadata().map_err(|err| {
        ConfinedReadError::Unreadable(sanitize_bounded(
            &format!("artifact '{declared_artifact}' metadata unreadable: {err}"),
            MAX_FAILURE_MESSAGE_CHARS,
        ))
    })?;
    if !meta.is_file() {
        return Err(ConfinedReadError::Unreadable(sanitize_bounded(
            &format!("artifact '{declared_artifact}' is not a regular file"),
            MAX_FAILURE_MESSAGE_CHARS,
        )));
    }
    let max_bytes_u64 = u64::try_from(MAX_ARTIFACT_FILE_BYTES).unwrap_or(u64::MAX);
    if meta.len() > max_bytes_u64 {
        return Err(ConfinedReadError::Unreadable(sanitize_bounded(
            &format!(
                "artifact '{declared_artifact}' exceeds maximum size of {MAX_ARTIFACT_FILE_BYTES} bytes"
            ),
            MAX_FAILURE_MESSAGE_CHARS,
        )));
    }

    let mut buf = Vec::new();
    let max_plus_one = max_bytes_u64.saturating_add(1);
    file.take(max_plus_one)
        .read_to_end(&mut buf)
        .map_err(|err| {
            ConfinedReadError::Unreadable(sanitize_bounded(
                &format!("artifact '{declared_artifact}' unreadable: {err}"),
                MAX_FAILURE_MESSAGE_CHARS,
            ))
        })?;
    if buf.len() > MAX_ARTIFACT_FILE_BYTES {
        return Err(ConfinedReadError::Unreadable(sanitize_bounded(
            &format!(
                "artifact '{declared_artifact}' exceeds maximum size of {MAX_ARTIFACT_FILE_BYTES} bytes"
            ),
            MAX_FAILURE_MESSAGE_CHARS,
        )));
    }

    Ok(buf)
}

/// Evaluate all [`ArtifactAssertion`] contracts against bounded, symlink-confined JSON files
/// under `project_root`. Total by contract: never panics and returns one [`AssertionResult`]
/// per input assertion.
#[must_use]
pub fn evaluate_assertions(
    assertions: &[ArtifactAssertion],
    project_root: &Path,
) -> Vec<AssertionResult> {
    let mut results = Vec::with_capacity(assertions.len());

    for assertion in assertions {
        let bytes = match read_confined_artifact_file(project_root, &assertion.artifact) {
            Ok(b) => b,
            Err(ConfinedReadError::Escape(msg)) => {
                results.push(AssertionResult {
                    artifact: assertion.artifact.clone(),
                    claim: assertion.claim.clone(),
                    passed: false,
                    failures: vec![msg],
                    observed: BTreeMap::new(),
                    missing_artifact: false,
                });
                continue;
            }
            Err(ConfinedReadError::Missing(msg)) => {
                results.push(AssertionResult {
                    artifact: assertion.artifact.clone(),
                    claim: assertion.claim.clone(),
                    passed: false,
                    failures: vec![msg],
                    observed: BTreeMap::new(),
                    missing_artifact: true,
                });
                continue;
            }
            Err(ConfinedReadError::Unreadable(msg)) => {
                results.push(AssertionResult {
                    artifact: assertion.artifact.clone(),
                    claim: assertion.claim.clone(),
                    passed: false,
                    failures: vec![msg],
                    observed: BTreeMap::new(),
                    missing_artifact: false,
                });
                continue;
            }
        };

        let raw_json: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(err) => {
                results.push(AssertionResult {
                    artifact: assertion.artifact.clone(),
                    claim: assertion.claim.clone(),
                    passed: false,
                    failures: vec![sanitize_bounded(
                        &format!("artifact '{}' is not valid JSON: {err}", assertion.artifact),
                        MAX_FAILURE_MESSAGE_CHARS,
                    )],
                    observed: BTreeMap::new(),
                    missing_artifact: false,
                });
                continue;
            }
        };

        let Ok(doc) = try_convert_json_bounded(&raw_json, 0) else {
            results.push(AssertionResult {
                artifact: assertion.artifact.clone(),
                claim: assertion.claim.clone(),
                passed: false,
                failures: vec![sanitize_bounded(
                    &format!(
                        "artifact '{}' exceeds maximum JSON nesting depth of {MAX_JSON_CONVERT_DEPTH}",
                        assertion.artifact
                    ),
                    MAX_FAILURE_MESSAGE_CHARS,
                )],
                observed: BTreeMap::new(),
                missing_artifact: false,
            });
            continue;
        };
        results.push(evaluate_assertion_value(assertion, &doc));
    }

    results
}
