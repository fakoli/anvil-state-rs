//! Deterministic, strictly linear-time (`O(N)`) secret redaction.
//!
//! Scrubs PEM/PGP private key blocks, URL userinfo credentials, `Authorization` /
//! `Proxy-Authorization` headers, bare `Bearer` tokens, provider API keys and
//! tokens, compact JWTs, sensitive key-value assignments, CLI secret flags, and
//! sensitive JSON object keys/subtrees before command excerpts, diagnostics, or
//! logs are persisted.
//!
//! # Security properties
//!
//! - **Strictly linear time (`O(N)`)**: zero backtracking regexes; every pass
//!   advances monotonically across the input bytes.
//! - **Exact sentinel & strict env-var exemptions only**: only exact `[REDACTED]` /
//!   `[REDACTED:DEPTH_LIMIT]` values and strict POSIX env references (`$VAR` /
//!   `${VAR}` matching `^[A-Z_][A-Z0-9_]*$`) are skipped, preventing bypasses via
//!   `$2b$12$...` hashes, `$`-prefixed passwords, or `[REDACTED]secret` prefixes.
//! - **Identity on clean text**: inputs containing no recognizable secret shape
//!   return `Cow::Borrowed` untouched.
//! - **Idempotent**: `redact_text(&redact_text(s)) == redact_text(s)` for all
//!   inputs.
//! - **UTF-8 safe & panic-free**: never slices inside multi-byte UTF-8
//!   sequences and uses zero `unwrap`/`expect`/`panic`.

use std::borrow::Cow;
use std::ops::Range;

use serde_json::{Map, Value};

/// Replacement marker substituted for scrubbed secret values.
pub const REDACTED: &str = "[REDACTED]";

/// Replacement marker used when JSON redaction reaches its maximum depth.
pub const REDACTED_DEPTH_LIMIT: &str = "[REDACTED:DEPTH_LIMIT]";

/// Default maximum recursion depth for [`redact_json_value`].
pub const DEFAULT_REDACT_MAX_DEPTH: usize = 64;

/// Advisory upper bound constant retained for callers inspecting redaction constants.
/// Scanners consume complete tokens to their delimiter in strictly `O(N)` time
/// so arbitrarily long secrets never leak trailing bytes.
pub const MAX_SECRET_VALUE_BYTES: usize = 4096;

/// Advisory constant for URL authority userinfo scanning.
/// URL authority scanning runs to the authority delimiter in strictly `O(N)` time
/// so arbitrarily long userinfo credentials never leak trailing bytes.
pub const MAX_USERINFO_BYTES: usize = 1024;

const MAX_PEM_LABEL_BYTES: usize = 40;
const MAX_KEY_NAME_BYTES: usize = 128;
const MAX_ENV_VAR_NAME_BYTES: usize = 128;
const MAX_SCHEME_BYTES: usize = 32;
const MAX_SENSITIVE_KEY_BYTES: usize = 32;

const PEM_BEGIN_PREFIX: &str = "-----BEGIN ";
const PEM_END_PREFIX: &str = "-----END ";
const PEM_KEY_SUFFIX: &str = "PRIVATE KEY-----";
const PGP_KEY_SUFFIX: &str = "PRIVATE KEY BLOCK-----";

const SENSITIVE_KEY_KEYWORDS: &[&str] = &[
    "api_key",
    "api-key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "credential",
    "private_key",
    "private-key",
];

const EXACT_SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "proxy_authorization",
    "aws_secret_access_key",
    "aws_session_token",
    "github_token",
    "gh_token",
    "anthropic_api_key",
    "openai_api_key",
    "private_key",
    "private_keys",
    "webhook_secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "installation_token",
    "x_access_token",
    "api_key",
    "api_keys",
    "apikey",
    "apikeys",
    "secret_key",
    "secret_keys",
    "session_token",
    "password",
    "passwords",
    "passwd",
    "credential",
    "credentials",
    "token",
    "tokens",
    "secret",
    "secrets",
];

const SENSITIVE_KEY_SUFFIXES: &[&str] = &[
    "_token",
    "_tokens",
    "_secret",
    "_secrets",
    "_password",
    "_passwords",
    "_passwd",
    "_api_key",
    "_api_keys",
    "_apikey",
    "_apikeys",
    "_private_key",
    "_private_keys",
    "_credential",
    "_credentials",
    "_authorization",
];

const NON_SECRET_SENTINELS: &[&str] = &[
    "null", "none", "true", "false", "str", "int", "bool", "float", "string", "option", "any",
];

/// Scrub recognizable secrets from `input` in strictly linear time.
#[must_use]
pub fn redact_text(input: &str) -> String {
    redact_text_cow(input).into_owned()
}

/// Scrub recognizable secrets from `input`, borrowing unchanged clean text with zero allocation.
#[must_use]
pub fn redact_text_cow(input: &str) -> Cow<'_, str> {
    if input.is_empty() {
        return Cow::Borrowed(input);
    }

    let text = redact_ranges(input, private_key_ranges(input));
    let text = apply_pass(text, |s| redact_ranges(s, url_userinfo_ranges(s)));
    let text = apply_pass(text, |s| redact_ranges(s, authorization_ranges(s)));
    let text = apply_pass(text, |s| {
        let values = assignment_ranges(s, AssignmentPolicy::Output).map(|(_, range)| range);
        redact_ranges(s, values)
    });
    apply_pass(text, |s| redact_ranges(s, token_ranges(s)))
}

/// Return `true` iff `input` contains a disallowed literal secret under the syntax-aware
/// input validation rule (D001).
///
/// Unlike [`redact_text`], which scrubs broadly for captured command output and logs,
/// this validator distinguishes literal secrets from documentation prose and safe CLI
/// references:
/// - **Rejected:** PEM/PGP private key blocks, known provider token prefixes (`ghp_`,
///   `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `glpat-`, `sk-*`, `AKIA`/`ASIA`/
///   `AROA`/`AIDA`, `AIza`, `xox*`, compact JWTs), URL `user:pass@host` credentials,
///   explicit `Bearer`/`Basic` auth values, explicit `key=secret_value` assignments and
///   CLI secret flags (excluding `-env` flags naming uppercase env vars and numeric token
///   limits) with non-placeholder values, and `[REDACTED]` concatenated with an actual
///   secret (for example `[REDACTED]ghp_...` or `password=[REDACTED]hunter2`).
/// - **Allowed:** Markdown prose colons (`Auth policy: reject ...`, `Token limit: 4096`,
///   `password: hashed before storage`), `-env` / `_env` flags naming uppercase env vars
///   (`--token-env ANTHROPIC_API_KEY`, `--api-key-env=ANVIL_SERVER_TOKEN`), non-secret
///   numeric token limits (`max_tokens: 4096`, `max_tokens=4096`), and user-only SSH/HTTPS
///   URLs (`ssh://git@example.test/repo.git`).
#[must_use]
pub fn contains_secret_literal(input: &str) -> bool {
    if input.is_empty() {
        return false;
    }
    private_key_ranges(input).next().is_some()
        || url_userinfo_ranges(input).any(|range| {
            input
                .get(range)
                .and_then(|userinfo| userinfo.split_once(':'))
                .is_some_and(|(_, password)| {
                    !password.is_empty() && !is_already_redacted_or_env_ref(password)
                })
        })
        || authorization_ranges(input).next().is_some()
        || assignment_ranges(input, AssignmentPolicy::Input).any(|(key, range)| {
            input
                .get(range)
                .is_some_and(|value| !is_allowed_input_assignment_value(key, value))
        })
        || token_ranges(input).next().is_some()
}

/// Return `true` if `key` names a sensitive credential/secret field (case- and hyphen-insensitive).
///
/// Works in bounded `O(1)` space for arbitrarily long keys so >128-byte keys ending in
/// `_api_key`, `_secret`, `_token`, `_password`, etc. never fail open.
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    // All exact names and suffixes fit in the same small buffer. Compare
    // suffixes as bytes because the buffer may begin mid-codepoint.
    let bytes = key.trim().as_bytes();
    let start = bytes.len().saturating_sub(MAX_SENSITIVE_KEY_BYTES);
    let mut normalized = [0; MAX_SENSITIVE_KEY_BYTES];
    let tail = &bytes[start..];
    for (output, &byte) in normalized.iter_mut().zip(tail) {
        *output = if byte == b'-' {
            b'_'
        } else {
            byte.to_ascii_lowercase()
        };
    }
    let normalized = &normalized[..tail.len()];
    (start == 0
        && EXACT_SENSITIVE_KEYS
            .iter()
            .any(|key| normalized == key.as_bytes()))
        || SENSITIVE_KEY_SUFFIXES
            .iter()
            .any(|suffix| normalized.ends_with(suffix.as_bytes()))
}

/// Return `true` iff `val` is an exact redaction placeholder sentinel.
fn is_exact_redacted_sentinel(val: &str) -> bool {
    val == REDACTED || val == REDACTED_DEPTH_LIMIT
}

/// Return `true` iff `val` is a strict POSIX environment variable reference (`$VAR` or `${VAR}`)
/// where `VAR` matches `^[A-Z_][A-Z0-9_]{0,127}$`.
fn is_strict_env_var_ref(val: &str) -> bool {
    let inner = if let Some(braced) = val.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        braced
    } else if let Some(bare) = val.strip_prefix('$') {
        bare
    } else {
        return false;
    };

    let bytes = inner.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENV_VAR_NAME_BYTES {
        return false;
    }
    (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn is_already_redacted_or_env_ref(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty() || is_exact_redacted_sentinel(trimmed) || is_strict_env_var_ref(trimmed)
}

/// Return `true` if `input` contains a disallowed D001 secret literal or a truncated PEM private
/// key marker (`PRIVATE KEY-----`). Use this single shared predicate for all input-validation and
/// stored-text readback boundaries across Store, CLI, MCP, and Workbench.
#[must_use]
pub fn contains_disallowed_secret_input(input: &str) -> bool {
    contains_secret_literal(input) || input.contains("PRIVATE KEY-----")
}

/// Return a deep redacted copy of a JSON `Value` using [`DEFAULT_REDACT_MAX_DEPTH`].
#[must_use]
pub fn redact_json_value(value: &Value) -> Value {
    redact_json_value_with_max_depth(value, DEFAULT_REDACT_MAX_DEPTH)
}

/// Return a deep redacted copy of a JSON `Value`, bounding recursion at `max_depth`.
#[must_use]
pub fn redact_json_value_with_max_depth(value: &Value, max_depth: usize) -> Value {
    redact_json_recursive(value, 0, max_depth.max(1), false, false, None)
}

/// Return a deep redacted copy of a JSON `Value` bounded by [`DEFAULT_REDACT_MAX_DEPTH`],
/// preserving `is_sensitive_key` subtree redaction, `is_already_redacted_or_env_ref` handling,
/// and object key scrubbing while gating string redaction under keys accepted by `preserve_field`
/// on [`contains_disallowed_secret_input`]. All other strings continue to use broad [`redact_text`].
#[must_use]
pub fn redact_json_value_preserving_d001_fields(
    value: &Value,
    preserve_field: fn(&str) -> bool,
) -> Value {
    redact_json_recursive(
        value,
        0,
        DEFAULT_REDACT_MAX_DEPTH,
        false,
        false,
        Some(preserve_field),
    )
}

fn redact_json_recursive(
    value: &Value,
    depth: usize,
    max_depth: usize,
    in_sensitive_subtree: bool,
    preserve_d001_prose: bool,
    preserve_field: Option<fn(&str) -> bool>,
) -> Value {
    match value {
        Value::Null | Value::Bool(_) => value.clone(),
        Value::Number(_) => {
            if in_sensitive_subtree {
                Value::String(REDACTED.to_owned())
            } else {
                value.clone()
            }
        }
        Value::String(s) => {
            if in_sensitive_subtree && !is_already_redacted_or_env_ref(s) {
                Value::String(REDACTED.to_owned())
            } else if !in_sensitive_subtree && preserve_d001_prose {
                if contains_disallowed_secret_input(s) {
                    Value::String(redact_text(s))
                } else {
                    Value::String(s.clone())
                }
            } else {
                Value::String(redact_text(s))
            }
        }
        Value::Array(items) => {
            if depth >= max_depth {
                return Value::String(REDACTED_DEPTH_LIMIT.to_owned());
            }
            let next_depth = depth.saturating_add(1);
            Value::Array(
                items
                    .iter()
                    .map(|item| {
                        redact_json_recursive(
                            item,
                            next_depth,
                            max_depth,
                            in_sensitive_subtree,
                            preserve_d001_prose,
                            preserve_field,
                        )
                    })
                    .collect(),
            )
        }
        Value::Object(map) => {
            if depth >= max_depth {
                return Value::String(REDACTED_DEPTH_LIMIT.to_owned());
            }
            let next_depth = depth.saturating_add(1);
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let red_key = redact_text(k);
                let child_sensitive = in_sensitive_subtree || is_sensitive_key(k);
                let child_preserve = !child_sensitive && preserve_field.is_some_and(|pred| pred(k));
                let red_val = redact_json_recursive(
                    v,
                    next_depth,
                    max_depth,
                    child_sensitive,
                    child_preserve,
                    preserve_field,
                );
                out.insert(red_key, red_val);
            }
            Value::Object(out)
        }
    }
}

/// All passes yield ordered, non-overlapping byte ranges. Delay allocation until
/// the first match so clean output remains borrowed.
fn redact_ranges(input: &str, mut ranges: impl Iterator<Item = Range<usize>>) -> Cow<'_, str> {
    let Some(first) = ranges.next() else {
        return Cow::Borrowed(input);
    };
    let mut output = String::with_capacity(input.len());
    let mut emitted = 0;
    for range in std::iter::once(first).chain(ranges) {
        if let Some(prefix) = input.get(emitted..range.start) {
            output.push_str(prefix);
        }
        output.push_str(REDACTED);
        emitted = range.end;
    }
    if let Some(tail) = input.get(emitted..) {
        output.push_str(tail);
    }
    Cow::Owned(output)
}

fn apply_pass<'a>(prev: Cow<'a, str>, pass: for<'b> fn(&'b str) -> Cow<'b, str>) -> Cow<'a, str> {
    match prev {
        Cow::Borrowed(s) => pass(s),
        Cow::Owned(s) => match pass(&s) {
            Cow::Borrowed(_) => Cow::Owned(s),
            Cow::Owned(updated) => Cow::Owned(updated),
        },
    }
}

// ============================================================================
// Pass 1: PEM & PGP Private Key Blocks (strictly O(N), including truncated)
// ============================================================================

fn find_pem_marker(input: &str, from: usize, prefix: &str) -> Option<(usize, usize)> {
    let mut search = from;
    while search < input.len() {
        let rel = input.get(search..)?.find(prefix)?;
        let start = search + rel;
        let label_start = start + prefix.len();
        let scan_end = label_start
            .saturating_add(MAX_PEM_LABEL_BYTES)
            .saturating_add(PGP_KEY_SUFFIX.len())
            .min(input.len());

        // Scan only ASCII label bytes up to MAX_PEM_LABEL_BYTES + suffix len.
        let bytes = input.as_bytes();
        let mut cursor = label_start;
        let mut matched_end = None;
        while cursor <= scan_end {
            if input.get(cursor..)?.starts_with(PEM_KEY_SUFFIX) {
                matched_end = Some(cursor + PEM_KEY_SUFFIX.len());
                break;
            }
            if input.get(cursor..)?.starts_with(PGP_KEY_SUFFIX) {
                matched_end = Some(cursor + PGP_KEY_SUFFIX.len());
                break;
            }
            if cursor >= label_start + MAX_PEM_LABEL_BYTES {
                break;
            }
            let Some(&b) = bytes.get(cursor) else {
                break;
            };
            if !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-') {
                break;
            }
            cursor += 1;
        }

        if let Some(end) = matched_end {
            return Some((start, end));
        }
        search = label_start;
    }
    None
}

fn private_key_ranges(input: &str) -> impl Iterator<Item = Range<usize>> {
    let mut cursor = if input.contains("PRIVATE KEY") {
        0
    } else {
        input.len()
    };
    std::iter::from_fn(move || {
        let (start, body) = find_pem_marker(input, cursor, PEM_BEGIN_PREFIX)?;
        // Truncated blocks include the entire remainder of the input.
        cursor = find_pem_marker(input, body, PEM_END_PREFIX).map_or(input.len(), |(_, end)| end);
        Some(start..cursor)
    })
}

// ============================================================================
// Pass 2: URL Userinfo Credentials (strictly O(N))
// ============================================================================

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn has_valid_url_scheme(bytes: &[u8], sep: usize) -> bool {
    if sep == 0 {
        return false;
    }
    let mut start = sep;
    while start > 0 {
        let prev = bytes[start - 1];
        if is_scheme_char(prev) {
            start -= 1;
            if sep - start > MAX_SCHEME_BYTES {
                return false;
            }
        } else {
            break;
        }
    }
    if start == sep {
        return false;
    }
    // RFC 3986: scheme starts with ALPHA and is not preceded by an identifier character.
    bytes[start].is_ascii_alphabetic() && (start == 0 || !is_scheme_char(bytes[start - 1]))
}

fn is_authority_terminator(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'/' | b'?'
                | b'#'
                | b'"'
                | b'\''
                | b'<'
                | b'>'
                | b'`'
                | b'\\'
                | b')'
                | b']'
                | b'}'
                | b';'
                | b','
        )
}

fn url_userinfo_ranges(input: &str) -> impl Iterator<Item = Range<usize>> {
    let bytes = input.as_bytes();
    let mut cursor = if input.contains("://") && input.contains('@') {
        0
    } else {
        input.len()
    };
    std::iter::from_fn(move || {
        loop {
            let separator = cursor + input.get(cursor..)?.find("://")?;
            cursor = separator + 3;
            if !has_valid_url_scheme(bytes, separator) {
                continue;
            }

            // Take the last @ in each authority, as passwords can contain @.
            // Keep a leading [REDACTED] and any following userinfo in one span.
            let start = cursor;
            let allow_brackets = bytes.get(start) == Some(&b'[');
            let mut last_at = None;
            while let Some(&byte) = bytes.get(cursor) {
                if is_authority_terminator(byte) && !(allow_brackets && byte == b']') {
                    break;
                }
                if byte == b'@' {
                    last_at = Some(cursor);
                }
                cursor += 1;
            }
            if let Some(end) = last_at
                && end > start
                && let Some(userinfo) = input.get(start..end)
                && !is_exact_redacted_sentinel(userinfo)
            {
                return Some(start..end);
            }
        }
    })
}

// ============================================================================
// Pass 3: Authorization Headers & Bare Bearer Tokens (strictly O(N))
// ============================================================================

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_header_token_terminator(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b'}' | b']' | b'\\' | b'<' | b'>' | b')'
        )
}

fn is_bare_bearer_terminator(b: u8, allow_brackets: bool, allow_braces: bool) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b'\\' | b'<' | b'>' | b')' | b'('
        )
        || (b == b']' && !allow_brackets)
        || (b == b'}' && !allow_braces)
}

fn starts_with_ascii_ci(bytes: &[u8], pos: usize, needle: &[u8]) -> bool {
    let Some(slice) = bytes.get(pos..pos.saturating_add(needle.len())) else {
        return false;
    };
    slice.eq_ignore_ascii_case(needle)
}

fn skip_spaces_tabs(bytes: &[u8], mut pos: usize, max: usize) -> (usize, usize) {
    let mut count = 0;
    while count < max && pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
        count += 1;
    }
    (pos, count)
}

fn looks_like_bearer_token(tok: &str) -> bool {
    if is_already_redacted_or_env_ref(tok) {
        return false;
    }
    if tok.len() >= 16 {
        return true;
    }
    // Dotted token like JWT or structured token (`abc.def`).
    if let Some(dot) = tok.find('.')
        && dot > 0
        && dot + 1 < tok.len()
        && tok.len() >= 5
    {
        return true;
    }
    tok.len() >= 4
        && tok.bytes().any(|b| {
            b.is_ascii_digit() || matches!(b, b'_' | b'+' | b'/' | b'=' | b'$' | b'!' | b'[' | b']')
        })
}

fn try_match_auth_header(input: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let header_len = if starts_with_ascii_ci(bytes, start, b"proxy-authorization") {
        "proxy-authorization".len()
    } else if starts_with_ascii_ci(bytes, start, b"authorization") {
        "authorization".len()
    } else {
        return None;
    };

    let mut pos = start + header_len;
    if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
        pos += 1;
    }
    let (next_pos, _) = skip_spaces_tabs(bytes, pos, 8);
    pos = next_pos;
    if pos >= bytes.len() || !matches!(bytes[pos], b':' | b'=') {
        return None;
    }
    pos += 1;
    let (next_pos, _) = skip_spaces_tabs(bytes, pos, 8);
    pos = next_pos;
    if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
        pos += 1;
    }

    let scheme_len = if starts_with_ascii_ci(bytes, pos, b"bearer") {
        6
    } else if starts_with_ascii_ci(bytes, pos, b"basic")
        || starts_with_ascii_ci(bytes, pos, b"token")
    {
        5
    } else {
        return None;
    };
    pos += scheme_len;

    let (val_start, spaces) = skip_spaces_tabs(bytes, pos, 8);
    if spaces == 0 || val_start >= bytes.len() {
        return None;
    }

    // Scan to the complete delimiter FIRST, allowing `]` when starting with `[`
    // (for `[REDACTED]` vs `[REDACTED]leaked`) and `}` when starting with `${`.
    let allow_brackets = bytes[val_start] == b'[';
    let allow_braces = bytes[val_start] == b'$' && bytes.get(val_start + 1) == Some(&b'{');
    let mut val_end = val_start;
    while val_end < bytes.len() {
        let b = bytes[val_end];
        if is_header_token_terminator(b)
            && !(allow_brackets && b == b']')
            && !(allow_braces && b == b'}')
        {
            break;
        }
        val_end += 1;
    }

    let val = input.get(val_start..val_end)?;
    if val.is_empty() || is_already_redacted_or_env_ref(val) {
        return None;
    }
    Some((val_start, val_end))
}

fn try_match_bare_scheme(
    input: &str,
    start: usize,
    scheme: &[u8],
    predicate: fn(&str) -> bool,
) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    if !starts_with_ascii_ci(bytes, start, scheme) {
        return None;
    }
    let after_word = start + scheme.len();
    let (val_start, spaces) = skip_spaces_tabs(bytes, after_word, 8);
    if spaces == 0 || val_start >= bytes.len() {
        return None;
    }

    let allow_brackets = bytes[val_start] == b'[';
    let allow_braces = bytes[val_start] == b'$' && bytes.get(val_start + 1) == Some(&b'{');
    let mut val_end = val_start;
    while val_end < bytes.len()
        && !is_bare_bearer_terminator(bytes[val_end], allow_brackets, allow_braces)
    {
        val_end += 1;
    }
    let token = input.get(val_start..val_end)?;
    if predicate(token) {
        Some((val_start, val_end))
    } else {
        None
    }
}

fn decode_base64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode a bounded standard or URL-safe Base64 token (with or without `=` padding) and
/// return `true` iff it decodes cleanly to printable UTF-8 `user:pass` credentials containing
/// a non-empty username and password separated by `:`.
fn decodes_to_basic_user_pass(tok: &str) -> bool {
    let trimmed = tok.trim_end_matches('=');
    let pad_len = tok.len() - trimmed.len();
    if pad_len > 2 || trimmed.len() < 4 || trimmed.len() > 256 || trimmed.len() % 4 == 1 {
        return false;
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(v0) = decode_base64_value(bytes[i]) else {
            return false;
        };
        let Some(v1) = bytes.get(i + 1).copied().and_then(decode_base64_value) else {
            return false;
        };
        out.push((v0 << 2) | (v1 >> 4));
        if let Some(b2) = bytes.get(i + 2).copied() {
            let Some(v2) = decode_base64_value(b2) else {
                return false;
            };
            out.push((v1 << 4) | (v2 >> 2));
            if let Some(b3) = bytes.get(i + 3).copied() {
                let Some(v3) = decode_base64_value(b3) else {
                    return false;
                };
                out.push((v2 << 6) | v3);
            }
        }
        i += 4;
    }
    let Ok(decoded) = std::str::from_utf8(&out) else {
        return false;
    };
    if decoded.chars().any(char::is_control) {
        return false;
    }
    let Some((user, pass)) = decoded.split_once(':') else {
        return false;
    };
    !user.is_empty() && !pass.is_empty()
}

fn looks_like_basic_credential(tok: &str) -> bool {
    if is_already_redacted_or_env_ref(tok) {
        return false;
    }
    if tok.starts_with("[REDACTED") {
        return true;
    }
    if tok.len() < 8 {
        return false;
    }
    if !tok
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return false;
    }
    if decodes_to_basic_user_pass(tok) {
        return true;
    }
    // Fallback for opaque/non-UTF-8 base64 credentials (requires explicit padding or
    // non-alphabetic base64 diversity so PascalCase identifiers like `Basic AuthScheme`
    // and `Basic UserProfile` never false-positive).
    (tok.ends_with('=') && tok.len().is_multiple_of(4))
        || (tok.len() >= 12
            && tok
                .bytes()
                .any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'_')))
}

fn authorization_ranges(input: &str) -> impl Iterator<Item = Range<usize>> {
    let bytes = input.as_bytes();
    let mut cursor = 0;
    std::iter::from_fn(move || {
        while let Some(&byte) = bytes.get(cursor) {
            if (cursor == 0 || !is_token_char(bytes[cursor - 1]))
                && matches!(byte, b'a' | b'A' | b'p' | b'P' | b'b' | b'B')
                && let Some((start, end)) = try_match_auth_header(input, cursor)
                    .or_else(|| {
                        try_match_bare_scheme(input, cursor, b"bearer", looks_like_bearer_token)
                    })
                    .or_else(|| {
                        try_match_bare_scheme(input, cursor, b"basic", looks_like_basic_credential)
                    })
            {
                cursor = end;
                return Some(start..end);
            }
            cursor += 1;
        }
        None
    })
}

fn is_env_var_selector_key(raw_key: &str) -> bool {
    let lower = raw_key.to_ascii_lowercase();
    lower.ends_with("-env")
        || lower.ends_with("_env")
        || lower.ends_with("-env-var")
        || lower.ends_with("_env_var")
        || lower.ends_with("-env-name")
        || lower.ends_with("_env_name")
}

fn is_bare_env_var_name(val: &str) -> bool {
    let bytes = val.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_ENV_VAR_NAME_BYTES {
        return false;
    }
    bytes[0].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

const TOKEN_LIMIT_QUALIFIERS: &[&str] = &[
    "max",
    "min",
    "limit",
    "limits",
    "budget",
    "count",
    "size",
    "window",
    "cap",
    "length",
    "len",
    "rate",
    "context",
    "output",
    "input",
    "prompt",
    "completion",
    "total",
    "used",
    "remaining",
];

const CREDENTIAL_QUALIFIERS: &[&str] = &[
    "access",
    "auth",
    "session",
    "refresh",
    "api",
    "bearer",
    "otp",
    "secret",
    "password",
    "passwd",
    "key",
    "apikey",
    "private",
    "credential",
    "credentials",
    "installation",
    "client",
    "csrf",
    "id",
];

fn is_numeric_token_limit(raw_key: &str, val: &str) -> bool {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let lower = raw_key.to_ascii_lowercase().replace('-', "_");
    let parts: Vec<&str> = lower.split('_').filter(|s| !s.is_empty()).collect();
    let has_token_word = parts.iter().any(|p| matches!(*p, "token" | "tokens"));
    let has_limit_qualifier = parts.iter().any(|p| TOKEN_LIMIT_QUALIFIERS.contains(p));
    let has_credential_qualifier = parts.iter().any(|p| CREDENTIAL_QUALIFIERS.contains(p));
    has_token_word && has_limit_qualifier && !has_credential_qualifier
}

fn is_allowed_input_assignment_value(raw_key: &str, raw_val: &str) -> bool {
    let trimmed = raw_val.trim().trim_end_matches('`');
    is_already_redacted_or_env_ref(trimmed)
        || is_non_secret_sentinel(trimmed)
        || (is_env_var_selector_key(raw_key) && is_bare_env_var_name(trimmed))
        || is_numeric_token_limit(raw_key, trimmed)
}

// ============================================================================
// Pass 4: Sensitive Key-Value Assignments & CLI Flags (strictly O(N))
// ============================================================================

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn is_unquoted_value_stop(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\''
                | b','
                | b';'
                | b'&'
                | b'|'
                | b')'
                | b'('
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'>'
                | b'<'
                | b'\\'
                | b'#'
        )
}

fn key_has_sensitive_keyword(raw_key: &str) -> bool {
    let lower = raw_key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "proxy_authorization"
    ) {
        return true;
    }
    SENSITIVE_KEY_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_auth_scheme_redacted(val: &str) -> bool {
    let trimmed = val.trim();
    for prefix in [
        "bearer ", "basic ", "token ", "bearer\t", "basic\t", "token\t",
    ] {
        if trimmed.len() > prefix.len()
            && trimmed
                .as_bytes()
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
        {
            let rest = trimmed.get(prefix.len()..).unwrap_or("").trim();
            if is_exact_redacted_sentinel(rest) || is_strict_env_var_ref(rest) {
                return true;
            }
        }
    }
    false
}

fn is_non_secret_sentinel(val: &str) -> bool {
    let trimmed = val.trim();
    NON_SECRET_SENTINELS
        .iter()
        .any(|word| trimmed.eq_ignore_ascii_case(word))
}

/// Extract the next whitespace/header-delimited token starting at `start` (used to verify
/// whether an unquoted `Bearer`/`Basic`/`Token` word is followed by an exact sentinel or env ref).
fn next_exact_token(input: &str, mut start: usize) -> Option<&str> {
    let bytes = input.as_bytes();
    while start < bytes.len() && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    if start >= bytes.len() {
        return None;
    }
    let allow_brackets = bytes[start] == b'[';
    let allow_braces = bytes[start] == b'$' && bytes.get(start + 1) == Some(&b'{');
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if is_header_token_terminator(b)
            && !(allow_brackets && b == b']')
            && !(allow_braces && b == b'}')
        {
            break;
        }
        end += 1;
    }
    input.get(start..end)
}

/// Parse a value starting at `val_start`, returning `(replace_start, replace_end, next_cursor)`.
/// Preserves surrounding quotes when the value is quoted and properly closed.
fn scan_secret_value(
    input: &str,
    val_start: usize,
    allow_dash_start: bool,
) -> Option<(usize, usize, usize)> {
    let bytes = input.as_bytes();
    let &first = bytes.get(val_start)?;

    if first == b'"' || first == b'\'' {
        let quote = first;
        let inner_start = val_start + 1;
        let mut cursor = inner_start;
        let mut closed = false;
        while cursor < bytes.len() {
            let b = bytes[cursor];
            if b == b'\n' || b == b'\r' {
                break;
            }
            if b == b'\\'
                && quote == b'"'
                && cursor + 1 < bytes.len()
                && bytes[cursor + 1].is_ascii()
            {
                cursor += 2;
                continue;
            }
            if b == quote {
                closed = true;
                break;
            }
            cursor += 1;
        }
        let inner = input.get(inner_start..cursor)?;
        let next = if closed { cursor + 1 } else { cursor };
        if is_already_redacted_or_env_ref(inner) || is_auth_scheme_redacted(inner) {
            return Some((next, next, next)); // sentinel no-op handled by caller
        }
        return Some((inner_start, cursor, next));
    }

    if !allow_dash_start && first == b'-' {
        return None;
    }

    // Handle values starting with `[REDACTED...` carefully so exact `[REDACTED]` stays
    // untouched (idempotent), while prefix-bypass values like `password=[REDACTED]hunter2`
    // are scanned to the full delimiter and completely redacted!
    if first == b'[' {
        if !input
            .get(val_start..)
            .is_some_and(|s| s.starts_with("[REDACTED"))
        {
            return None;
        }
        let mut cursor = val_start;
        while cursor < bytes.len() {
            let b = bytes[cursor];
            if is_unquoted_value_stop(b) && !matches!(b, b'[' | b']') {
                break;
            }
            cursor += 1;
        }
        let val = input.get(val_start..cursor)?;
        if is_exact_redacted_sentinel(val) {
            return Some((cursor, cursor, cursor));
        }
        return Some((val_start, cursor, cursor));
    }

    // Allow `${VAR}` (or `${...}trailing`) so valid braced env refs stay exempt while
    // forged `${...}secret` values are scanned and redacted completely.
    let allow_braces = first == b'$' && bytes.get(val_start + 1) == Some(&b'{');
    if !allow_braces && is_unquoted_value_stop(first) {
        return None;
    }

    let mut cursor = val_start;
    while cursor < bytes.len() {
        let b = bytes[cursor];
        if is_unquoted_value_stop(b) && !(allow_braces && matches!(b, b'{' | b'}')) {
            break;
        }
        cursor += 1;
    }
    let val = input.get(val_start..cursor)?;
    if is_already_redacted_or_env_ref(val) || is_non_secret_sentinel(val) {
        return None;
    }
    // Avoid redacting `Authorization: Bearer [REDACTED]` (or `Bearer $VAR`) where `Bearer`
    // is the auth scheme followed by an exact sentinel or strict env ref.
    if (val.eq_ignore_ascii_case("bearer")
        || val.eq_ignore_ascii_case("basic")
        || val.eq_ignore_ascii_case("token"))
        && next_exact_token(input, cursor)
            .is_some_and(|tok| is_exact_redacted_sentinel(tok) || is_strict_env_var_ref(tok))
    {
        return None;
    }
    Some((val_start, cursor, cursor))
}

enum AssignmentPolicy {
    /// Unquoted prose colons are valid D001 input, even after a sensitive word.
    Input,
    /// Also scrub unquoted keys followed by a colon and whitespace in logs.
    Output,
}

/// Both policies scan flags, keys, quotes and delimiters in the same order.
/// Leave input-only value exemptions (env selectors, numeric limits) to the caller.
fn assignment_ranges(
    input: &str,
    policy: AssignmentPolicy,
) -> impl Iterator<Item = (&str, Range<usize>)> {
    let bytes = input.as_bytes();
    let mut cursor = 0;
    std::iter::from_fn(move || {
        while let Some(&byte) = bytes.get(cursor) {
            let (key, value_start, allow_dash) = if byte == b'-'
                && (cursor == 0 || !is_token_char(bytes[cursor - 1]))
            {
                // A CLI flag accepts either an equals sign or whitespace. Only the
                // equals form can consume a value beginning with another dash.
                cursor += 1;
                if bytes.get(cursor) == Some(&b'-') {
                    cursor += 1;
                }
                let start = cursor;
                let limit = start.saturating_add(MAX_KEY_NAME_BYTES).min(bytes.len());
                while cursor < limit && is_token_char(bytes[cursor]) {
                    cursor += 1;
                }
                let Some(key) = input
                    .get(start..cursor)
                    .filter(|s| key_has_sensitive_keyword(s))
                else {
                    continue;
                };
                if bytes.get(cursor) == Some(&b'=') && bytes.get(cursor + 1) != Some(&b'=') {
                    (key, cursor + 1, true)
                } else {
                    let (start, spaces) = skip_spaces_tabs(bytes, cursor, 4);
                    if spaces == 0 {
                        continue;
                    }
                    (key, start, false)
                }
            } else {
                let quoted = matches!(byte, b'"' | b'\'');
                if !quoted && (!is_key_char(byte) || (cursor > 0 && is_key_char(bytes[cursor - 1])))
                {
                    cursor += 1;
                    continue;
                }
                let start = cursor + usize::from(quoted);
                let mut end = start;
                while end < bytes.len() && is_key_char(bytes[end]) {
                    end += 1;
                }
                if end == start || (quoted && bytes.get(end) != Some(&byte)) {
                    // Retry just after the opening quote for a quoted assignment
                    // where the key itself is unquoted.
                    cursor += 1;
                    continue;
                }
                cursor = end + usize::from(quoted);
                let Some(key) = input
                    .get(start..end)
                    .filter(|s| key_has_sensitive_keyword(s))
                else {
                    continue;
                };
                let (separator, _) = skip_spaces_tabs(bytes, cursor, 4);
                let Some(&delimiter @ (b'=' | b':')) = bytes.get(separator) else {
                    continue;
                };
                if bytes.get(separator + 1) == Some(&delimiter) {
                    continue;
                }
                let (start, spaces) = skip_spaces_tabs(bytes, separator + 1, 4);
                if delimiter == b':'
                    && !quoted
                    && (spaces == 0 || matches!(policy, AssignmentPolicy::Input))
                {
                    continue;
                }
                (key, start, true)
            };

            if let Some((start, end, next)) = scan_secret_value(input, value_start, allow_dash) {
                cursor = next;
                if start < end {
                    return Some((key, start..end));
                }
            }
        }
        None
    })
}

// ============================================================================
// Pass 5: Standalone Provider Token Shapes & Compact JWTs (strictly O(N))
// ============================================================================

fn token_end(bytes: &[u8], mut cursor: usize) -> usize {
    while cursor < bytes.len() && is_token_char(bytes[cursor]) {
        cursor += 1;
    }
    cursor
}

/// The first segment has already been scanned up to the first dot.
fn jwt_end(bytes: &[u8], mut end: usize) -> Option<usize> {
    for _ in 0..2 {
        if bytes.get(end) != Some(&b'.') {
            return None;
        }
        let start = end + 1;
        end = token_end(bytes, start);
        if end - start < 6 {
            return None;
        }
    }
    Some(end)
}

/// Input contains only ASCII alphanumerics, underscores and dashes. Match
/// entire runs so a longer invalid token can never be partially replaced.
fn is_provider_token(token: &str) -> bool {
    let has_body = |prefixes: &[&str], minimum: usize| {
        prefixes
            .iter()
            .any(|prefix| token.len() >= prefix.len() + minimum && token.starts_with(prefix))
    };
    match token.as_bytes().first() {
        Some(b'g') => {
            has_body(&["glpat-"], 10)
                || (has_body(&["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"], 6)
                    && !token.contains('-'))
        }
        Some(b's') => {
            has_body(&["sk-ant-", "sk-proj-"], 8)
                || has_body(&["sk_live_", "sk_test_"], 12)
                || has_body(&["sk-"], 20)
        }
        Some(b'A') => {
            has_body(&["AIza"], 20)
                || (token.len() == 20
                    && has_body(&["AKIA", "ASIA", "AROA", "AIDA"], 16)
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        }
        Some(b'x') => {
            has_body(&["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-"], 10)
                && !token.contains('_')
        }
        _ => false,
    }
}

fn token_ranges(input: &str) -> impl Iterator<Item = Range<usize>> {
    let bytes = input.as_bytes();
    let mut cursor = 0;
    std::iter::from_fn(move || {
        while let Some(&byte) = bytes.get(cursor) {
            if !is_token_char(byte) {
                cursor += 1;
                continue;
            }
            let start = cursor;
            cursor = token_end(bytes, start);
            let token = input.get(start..cursor)?;
            if token.len() >= 9
                && token.starts_with("eyJ")
                && let Some(end) = jwt_end(bytes, cursor)
            {
                cursor = end;
                return Some(start..end);
            }
            if is_provider_token(token) {
                return Some(start..cursor);
            }
        }
        None
    })
}
