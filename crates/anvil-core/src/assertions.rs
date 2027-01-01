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
                if parsed.checked_abs()? > MAX_DECIMAL_EXP {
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
        if exp10.checked_abs()? > MAX_DECIMAL_EXP.saturating_mul(2) {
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
    predicate: &Predicate,
) -> (AssertionValue, Option<String>) {
    let path = &predicate.path;
    let op = predicate.op;
    let unresolved = |message: String| {
        (
            AssertionValue::Null,
            Some(sanitize_bounded(&message, MAX_FAILURE_MESSAGE_CHARS)),
        )
    };
    match resolve_path(doc, path) {
        PathResolution::InvalidSyntax(reason) => {
            unresolved(format!("invalid predicate path '{path}': {reason}"))
        }
        PathResolution::NotFound => {
            // Only valid negative predicates can prove absence on an unresolved path.
            if !matches!(op, PredicateOp::NotContains | PredicateOp::NotEquals) {
                unresolved(format!("path '{path}' not found in artifact"))
            } else if predicate.value.is_none() {
                unresolved(format!(
                    "predicate '{path}' missing expected value for {op:?}"
                ))
            } else {
                (AssertionValue::Null, None)
            }
        }
        PathResolution::Found {
            wildcard,
            values,
            partial_missing,
        } => {
            let observed = observed_summary(&values, wildcard);
            let failure =
                check_resolved(predicate, &values, wildcard, partial_missing, &observed).err();
            (observed, failure)
        }
    }
}

fn check_resolved(
    predicate: &Predicate,
    values: &[&AssertionValue],
    wildcard: bool,
    partial_missing: bool,
    observed: &AssertionValue,
) -> Result<(), String> {
    let path = &predicate.path;
    let op = predicate.op;
    let complete = !partial_missing && !values.is_empty();
    let expected_value = |operation: &str| {
        predicate
            .value
            .as_ref()
            .ok_or_else(|| format!("predicate '{path}' missing expected value for {operation}"))
    };
    let failure = |message: String| Err(sanitize_bounded(&message, MAX_FAILURE_MESSAGE_CHARS));

    match op {
        PredicateOp::Exists => {
            if !complete {
                return failure(format!(
                    "path '{path}' missing on one or more list elements or resolved to zero values"
                ));
            }
        }
        PredicateOp::NotNull => {
            if !complete
                || values
                    .iter()
                    .any(|value| matches!(value, AssertionValue::Null))
            {
                return failure(format!(
                    "'{path}' is null, empty, or missing on a list element"
                ));
            }
        }
        PredicateOp::Equals => {
            let expected = expected_value("equals")?;
            if !complete || !values.iter().all(|value| values_equal(value, expected)) {
                return failure(format!("'{path}' != {expected:?} (observed {observed:?})"));
            }
        }
        PredicateOp::NotEquals => {
            let expected = expected_value("not_equals")?;
            if values.iter().any(|value| values_equal(value, expected)) {
                return failure(format!("'{path}' == {expected:?}"));
            }
        }
        PredicateOp::Contains => {
            let expected = expected_value("contains")?;
            if !value_contains(values, wildcard, expected) {
                return failure(format!(
                    "'{path}' does not contain {expected:?} (observed {observed:?})"
                ));
            }
        }
        PredicateOp::NotContains => {
            let expected = expected_value("not_contains")?;
            if value_contains(values, wildcard, expected) {
                return failure(format!("'{path}' contains {expected:?}"));
            }
        }
        PredicateOp::Gt | PredicateOp::Gte | PredicateOp::Lt | PredicateOp::Lte => {
            let Some(expected) = predicate.value.as_ref().and_then(as_decimal) else {
                return failure(format!(
                    "'{path}' requires a finite numeric comparison value"
                ));
            };
            if !complete {
                return failure(format!(
                    "'{path}' missing on one or more elements or resolved to zero values for {op:?}"
                ));
            }
            for value in values {
                let Some(actual) = as_decimal(value) else {
                    return failure(format!(
                        "'{path}' is not numerically comparable to {:?} (observed {observed:?})",
                        predicate.value
                    ));
                };
                let ordering = actual.cmp(&expected);
                let passes = match op {
                    PredicateOp::Gt => ordering.is_gt(),
                    PredicateOp::Gte => ordering.is_ge(),
                    PredicateOp::Lt => ordering.is_lt(),
                    PredicateOp::Lte => ordering.is_le(),
                    _ => false,
                };
                if !passes {
                    return failure(format!(
                        "'{path}' fails {op:?} {:?} (observed {observed:?})",
                        predicate.value
                    ));
                }
            }
        }
        PredicateOp::LenEq | PredicateOp::LenGte => {
            let Some(AssertionValue::Int(target)) = predicate.value else {
                return failure(format!(
                    "'{path}' requires a non-negative integer length target"
                ));
            };
            let Ok(expected) = usize::try_from(target) else {
                return failure(format!("'{path}' length target must be non-negative"));
            };
            let actual = if wildcard || values.len() != 1 {
                values.len()
            } else {
                match values[0] {
                    AssertionValue::List(items) => items.len(),
                    AssertionValue::String(text) => text.chars().count(),
                    AssertionValue::Object(map) => map.len(),
                    _ => return failure(format!("'{path}' has no length (observed {observed:?})")),
                }
            };
            if actual < expected || (op == PredicateOp::LenEq && actual != expected) {
                return failure(format!(
                    "len('{path}') == {actual}, fails {op:?} {expected}"
                ));
            }
        }
    }
    Ok(())
}

fn value_contains(values: &[&AssertionValue], wildcard: bool, expected: &AssertionValue) -> bool {
    if !wildcard && values.len() == 1 {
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
    let Some(stage_path) = assertion
        .stage_path
        .as_ref()
        .filter(|_| !assertion.stage_order.is_empty())
    else {
        return vec![
            "phase predicates require both stage_order and stage_path on the assertion".to_owned(),
        ];
    };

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
    let mut failed_stages = Vec::new();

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
                        if let Some(&index) = order.get(s.as_str()) {
                            failed_stages.push((s, index));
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

    for (rule, target, inclusive) in [
        (
            "must_not_fail_before",
            &assertion.must_not_fail_before,
            false,
        ),
        ("must_reach", &assertion.must_reach, true),
    ] {
        let Some(target) = target else {
            continue;
        };
        let Some(&target_index) = order.get(target.as_str()) else {
            failures.push(sanitize_bounded(
                &format!("{rule} stage '{target}' is not in stage_order"),
                MAX_FAILURE_MESSAGE_CHARS,
            ));
            continue;
        };
        if let Some((stage, _)) = failed_stages
            .iter()
            .find(|(_, index)| *index < target_index || (inclusive && *index == target_index))
        {
            let message = if inclusive {
                format!("artifact failed at stage '{stage}', so it never completed '{target}'")
            } else {
                format!("artifact failed at stage '{stage}', before '{target}'")
            };
            failures.push(sanitize_bounded(&message, MAX_FAILURE_MESSAGE_CHARS));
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
        let (value, failure) = check_predicate(doc, pred);
        observed.insert(pred.path.clone(), value);
        failures.extend(failure);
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

impl ConfinedReadError {
    fn escape(artifact: &str) -> Self {
        Self::Escape(format!(
            "artifact path '{artifact}' escapes the project root"
        ))
    }

    fn missing(artifact: &str) -> Self {
        Self::Missing(format!("artifact '{artifact}' does not exist"))
    }

    fn io_error(artifact: &str, error: std::io::Error) -> Self {
        if error.kind() == IoErrorKind::NotFound {
            Self::missing(artifact)
        } else {
            Self::Unreadable(format!("artifact '{artifact}' unreadable: {error}"))
        }
    }

    fn result(self, assertion: &ArtifactAssertion) -> AssertionResult {
        let missing_artifact = matches!(self, Self::Missing(_));
        let (Self::Missing(message) | Self::Escape(message) | Self::Unreadable(message)) = self;
        AssertionResult {
            artifact: assertion.artifact.clone(),
            claim: assertion.claim.clone(),
            passed: false,
            failures: vec![sanitize_bounded(&message, MAX_FAILURE_MESSAGE_CHARS)],
            observed: BTreeMap::new(),
            missing_artifact,
        }
    }
}

enum ComponentState {
    Resolved,
    DanglingSymlink,
}

/// A missing component is incomplete evidence. A dangling symlink first
/// needs a separate check to determine whether its target escapes the root.
fn resolve_component(
    path: &mut PathBuf,
    root: &Path,
    artifact: &str,
) -> Result<ComponentState, ConfinedReadError> {
    let metadata = fs::symlink_metadata(&*path)
        .map_err(|error| ConfinedReadError::io_error(artifact, error))?;
    if metadata.file_type().is_symlink() {
        match fs::canonicalize(&*path) {
            Ok(target) if target.starts_with(root) => *path = target,
            Ok(_) => return Err(ConfinedReadError::escape(artifact)),
            Err(error) if error.kind() == IoErrorKind::NotFound => {
                return Ok(ComponentState::DanglingSymlink);
            }
            Err(error) => return Err(ConfinedReadError::io_error(artifact, error)),
        }
    }
    Ok(ComponentState::Resolved)
}

fn classify_dangling_symlink(
    canonical_root: &Path,
    start_link: &Path,
    artifact: &str,
) -> ConfinedReadError {
    let mut link = start_link.to_path_buf();
    'chain: for _ in 0..MAX_SYMLINK_HOPS {
        let target = match fs::read_link(&link) {
            Ok(target) => target,
            Err(error) => return ConfinedReadError::io_error(artifact, error),
        };
        let parent = link.parent().unwrap_or(canonical_root);
        let target = normalize_lexical(&parent.join(target));
        let Ok(relative) = target.strip_prefix(canonical_root) else {
            return ConfinedReadError::escape(artifact);
        };
        let mut path = canonical_root.to_path_buf();
        for component in relative.components() {
            path.push(component.as_os_str());
            match resolve_component(&mut path, canonical_root, artifact) {
                Ok(ComponentState::Resolved) => {}
                Ok(ComponentState::DanglingSymlink) => {
                    link = path;
                    continue 'chain;
                }
                Err(error) => return error,
            }
        }
        return ConfinedReadError::missing(artifact);
    }

    ConfinedReadError::Unreadable(format!(
        "artifact '{artifact}' exceeded maximum symlink hop depth"
    ))
}

fn read_confined_artifact_file(
    project_root: &Path,
    artifact: &str,
) -> Result<Vec<u8>, ConfinedReadError> {
    let norm = normalize_conflict_path(artifact).map_err(|err| {
        let detail = match &err {
            CoreError::InvalidConflictPath { reason, .. } if !reason.is_empty() => {
                reason.to_string()
            }
            _ => err.to_string(),
        };
        ConfinedReadError::Escape(format!(
            "artifact path '{artifact}' escapes the project root ({detail})"
        ))
    })?;

    let root = fs::canonicalize(project_root)
        .map_err(|err| ConfinedReadError::Unreadable(format!("project root unreadable: {err}")))?;
    let io_error = |error| ConfinedReadError::io_error(artifact, error);
    let mut cursor = root.clone();
    for segment in norm.split('/') {
        cursor.push(segment);
        if let ComponentState::DanglingSymlink = resolve_component(&mut cursor, &root, artifact)? {
            return Err(classify_dangling_symlink(&root, &cursor, artifact));
        }
    }

    let resolved_leaf = fs::canonicalize(&cursor).map_err(io_error)?;
    if !resolved_leaf.starts_with(&root) {
        return Err(ConfinedReadError::escape(artifact));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Refuse leaf symlink swaps and avoid blocking on FIFOs.
        open_opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = open_opts.open(&resolved_leaf).map_err(io_error)?;
    let metadata = file.metadata().map_err(|err| {
        ConfinedReadError::Unreadable(format!("artifact '{artifact}' metadata unreadable: {err}"))
    })?;
    if !metadata.is_file() {
        return Err(ConfinedReadError::Unreadable(format!(
            "artifact '{artifact}' is not a regular file"
        )));
    }
    let too_large = || {
        ConfinedReadError::Unreadable(format!(
            "artifact '{artifact}' exceeds maximum size of {MAX_ARTIFACT_FILE_BYTES} bytes"
        ))
    };
    let max_bytes = u64::try_from(MAX_ARTIFACT_FILE_BYTES).unwrap_or(u64::MAX);
    if metadata.len() > max_bytes {
        return Err(too_large());
    }

    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            ConfinedReadError::Unreadable(format!("artifact '{artifact}' unreadable: {err}"))
        })?;
    if buf.len() > MAX_ARTIFACT_FILE_BYTES {
        return Err(too_large());
    }
    Ok(buf)
}

fn read_artifact(root: &Path, artifact: &str) -> Result<AssertionValue, ConfinedReadError> {
    let bytes = read_confined_artifact_file(root, artifact)?;
    let json = serde_json::from_slice(&bytes).map_err(|err| {
        ConfinedReadError::Unreadable(format!("artifact '{artifact}' is not valid JSON: {err}"))
    })?;
    try_convert_json_bounded(&json, 0).map_err(|_depth| {
        ConfinedReadError::Unreadable(format!(
            "artifact '{artifact}' exceeds maximum JSON nesting depth of {MAX_JSON_CONVERT_DEPTH}"
        ))
    })
}

/// Evaluate all [`ArtifactAssertion`] contracts against bounded, symlink-confined JSON files
/// under `project_root`. Return one [`AssertionResult`] per input assertion in order.
#[must_use]
pub fn evaluate_assertions(
    assertions: &[ArtifactAssertion],
    project_root: &Path,
) -> Vec<AssertionResult> {
    assertions
        .iter()
        .map(
            |assertion| match read_artifact(project_root, &assertion.artifact) {
                Ok(doc) => evaluate_assertion_value(assertion, &doc),
                Err(error) => error.result(assertion),
            },
        )
        .collect()
}
