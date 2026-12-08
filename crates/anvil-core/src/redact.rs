//! Deterministic, strictly linear-time (`O(N)`) secret redaction.
//!
//! Scrubs PEM private key blocks, URL userinfo credentials, `Authorization` /
//! `Proxy-Authorization` headers, bare `Bearer` tokens, provider API keys and
//! tokens, compact JWTs, sensitive key-value assignments, CLI secret flags, and
//! sensitive JSON object keys before command excerpts, diagnostics, or logs are
//! persisted.
//!
//! # Security properties
//!
//! - **Strictly linear time (`O(N)`)**: zero backtracking regexes; every pass
//!   advances monotonically across the input bytes with bounded token lengths.
//! - **Identity on clean text**: inputs containing no recognizable secret shape
//!   return `Cow::Borrowed` untouched.
//! - **Idempotent**: `redact_text(&redact_text(s)) == redact_text(s)` for all
//!   inputs.
//! - **UTF-8 safe & panic-free**: never slices inside multi-byte UTF-8
//!   sequences and uses zero `unwrap`/`expect`/`panic`.

use std::borrow::Cow;

use serde_json::{Map, Value};

/// Replacement marker substituted for scrubbed secret values.
pub const REDACTED: &str = "[REDACTED]";

/// Replacement marker used when JSON redaction reaches its maximum depth.
pub const REDACTED_DEPTH_LIMIT: &str = "[REDACTED:DEPTH_LIMIT]";

/// Default maximum recursion depth for [`redact_json_value`].
pub const DEFAULT_REDACT_MAX_DEPTH: usize = 64;

/// Advisory upper bound constant for legacy callers inspecting redaction constants.
/// Note: scanners consume complete tokens to their delimiter in strictly `O(N)` time
/// so secrets longer than this value never leak trailing bytes.
pub const MAX_SECRET_VALUE_BYTES: usize = 4096;

/// Advisory constant for URL authority userinfo scanning.
/// Note: URL authority scanning runs to the authority delimiter in strictly `O(N)` time
/// so userinfo credentials longer than this value never leak trailing bytes.
pub const MAX_USERINFO_BYTES: usize = 1024;

const MAX_PEM_LABEL_BYTES: usize = 40;
const MAX_KEY_NAME_BYTES: usize = 128;
const MAX_SCHEME_BYTES: usize = 32;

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

    let step1 = redact_pem_blocks(input);
    let step2 = apply_pass(step1, redact_url_userinfo);
    let step3 = apply_pass(step2, redact_auth_and_bearer);
    let step4 = apply_pass(step3, redact_assignments_and_flags);
    apply_pass(step4, redact_token_shapes)
}

/// Return `true` iff `input` contains a recognizable secret literal that redaction would scrub.
#[must_use]
pub fn contains_secret_literal(input: &str) -> bool {
    matches!(redact_text_cow(input), Cow::Owned(_))
}

/// Return `true` if `key` names a sensitive credential/secret field (case- and hyphen-insensitive).
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_KEY_NAME_BYTES {
        return false;
    }
    let normalized: String = trimmed
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    if EXACT_SENSITIVE_KEYS.contains(&normalized.as_str()) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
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
    SUFFIXES.iter().any(|suffix| normalized.ends_with(suffix))
}

/// Return a deep redacted copy of a JSON `Value` using [`DEFAULT_REDACT_MAX_DEPTH`].
#[must_use]
pub fn redact_json_value(value: &Value) -> Value {
    redact_json_value_with_max_depth(value, DEFAULT_REDACT_MAX_DEPTH)
}

/// Return a deep redacted copy of a JSON `Value`, bounding recursion at `max_depth`.
#[must_use]
pub fn redact_json_value_with_max_depth(value: &Value, max_depth: usize) -> Value {
    redact_json_recursive(value, 0, max_depth.max(1))
}

fn redact_json_recursive(value: &Value, depth: usize, max_depth: usize) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(s) => Value::String(redact_text(s)),
        Value::Array(items) => {
            if depth >= max_depth {
                return Value::String(REDACTED_DEPTH_LIMIT.to_owned());
            }
            let next_depth = depth.saturating_add(1);
            Value::Array(
                items
                    .iter()
                    .map(|item| redact_json_recursive(item, next_depth, max_depth))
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
                let sensitive = is_sensitive_key(k);
                let red_val = match v {
                    Value::String(s) if sensitive && !is_already_redacted_or_env_ref(s) => {
                        Value::String(REDACTED.to_owned())
                    }
                    Value::Array(items) if sensitive => {
                        if next_depth >= max_depth {
                            Value::String(REDACTED_DEPTH_LIMIT.to_owned())
                        } else {
                            let elem_depth = next_depth.saturating_add(1);
                            Value::Array(
                                items
                                    .iter()
                                    .map(|item| match item {
                                        Value::String(s) if !is_already_redacted_or_env_ref(s) => {
                                            Value::String(REDACTED.to_owned())
                                        }
                                        other => {
                                            redact_json_recursive(other, elem_depth, max_depth)
                                        }
                                    })
                                    .collect(),
                            )
                        }
                    }
                    _ => redact_json_recursive(v, next_depth, max_depth),
                };
                out.insert(red_key, red_val);
            }
            Value::Object(out)
        }
    }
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
// Pass 1: PEM Private Key Blocks (strictly O(N), including truncated blocks)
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

fn redact_pem_blocks(input: &str) -> Cow<'_, str> {
    if !input.contains("PRIVATE KEY") {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut pos = 0;

    while pos < input.len() {
        let Some((begin_start, begin_end)) = find_pem_marker(input, pos, PEM_BEGIN_PREFIX) else {
            if let Some(buf) = out.as_mut()
                && let Some(tail) = input.get(pos..)
            {
                buf.push_str(tail);
            }
            break;
        };

        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
        if let Some(prefix) = input.get(pos..begin_start) {
            buf.push_str(prefix);
        }
        buf.push_str(REDACTED);

        // Unclosed/truncated PEM blocks redact through EOF so partial key material never leaks.
        match find_pem_marker(input, begin_end, PEM_END_PREFIX) {
            Some((_end_start, end_end)) => pos = end_end,
            None => break,
        }
    }

    match out {
        Some(buf) => Cow::Owned(buf),
        None => Cow::Borrowed(input),
    }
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
    if !bytes[start].is_ascii_alphabetic() {
        return false;
    }
    if start > 0 && is_scheme_char(bytes[start - 1]) {
        return false;
    }
    true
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

fn redact_url_userinfo(input: &str) -> Cow<'_, str> {
    if !input.contains("://") || !input.contains('@') {
        return Cow::Borrowed(input);
    }

    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut emitted = 0usize;
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        let Some(rel) = input.get(cursor..).and_then(|s| s.find("://")) else {
            break;
        };
        let sep = cursor + rel;
        let auth_start = sep + 3;

        if !has_valid_url_scheme(bytes, sep) {
            cursor = auth_start;
            continue;
        }

        // Scan the entire authority once up to a delimiter (strictly O(N) since `cursor`
        // advances past `scan`), tracking the LAST '@' so passwords containing '@'
        // (e.g. `user:p@ss@host`) and arbitrarily long tokens are redacted in full.
        let mut scan = auth_start;
        let mut last_at: Option<usize> = None;
        while scan < bytes.len() {
            let b = bytes[scan];
            if is_authority_terminator(b) {
                break;
            }
            if b == b'@' {
                last_at = Some(scan);
            }
            scan += 1;
        }

        if let Some(at_idx) = last_at
            && at_idx > auth_start
            && let Some(userinfo) = input.get(auth_start..at_idx)
            && !userinfo.starts_with("[REDACTED")
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            if let Some(chunk) = input.get(emitted..auth_start) {
                buf.push_str(chunk);
            }
            buf.push_str(REDACTED);
            buf.push('@');
            emitted = at_idx + 1;
            cursor = scan.max(emitted);
        } else {
            cursor = scan.max(auth_start);
        }
    }

    match out {
        Some(mut buf) => {
            if let Some(tail) = input.get(emitted..) {
                buf.push_str(tail);
            }
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

// ============================================================================
// Pass 3: Authorization Headers & Bare Bearer Tokens (strictly O(N))
// ============================================================================

fn is_word_boundary_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_bearer_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn is_header_token_terminator(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b'}' | b']' | b'\\' | b'<' | b'>' | b')'
        )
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
    if tok.is_empty() || tok.starts_with("[REDACTED") || tok.starts_with('$') {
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
    if tok.len() >= 4
        && tok
            .bytes()
            .any(|b| b.is_ascii_digit() || matches!(b, b'_' | b'+' | b'/' | b'='))
    {
        return true;
    }
    false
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
    if input
        .get(val_start..)
        .is_some_and(|s| s.starts_with("[REDACTED") || s.starts_with('$'))
    {
        return None;
    }

    let mut val_end = val_start;
    while val_end < bytes.len() && !is_header_token_terminator(bytes[val_end]) {
        val_end += 1;
    }
    if val_end > val_start && input.is_char_boundary(val_end) {
        Some((val_start, val_end))
    } else {
        None
    }
}

fn try_match_bare_bearer(input: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    if !starts_with_ascii_ci(bytes, start, b"bearer") {
        return None;
    }
    let after_word = start + 6;
    let (val_start, spaces) = skip_spaces_tabs(bytes, after_word, 8);
    if spaces == 0 || val_start >= bytes.len() {
        return None;
    }
    if input
        .get(val_start..)
        .is_some_and(|s| s.starts_with("[REDACTED") || s.starts_with('$'))
    {
        return None;
    }

    let mut val_end = val_start;
    while val_end < bytes.len() && is_bearer_token_char(bytes[val_end]) {
        val_end += 1;
    }
    let token = input.get(val_start..val_end)?;
    if looks_like_bearer_token(token) {
        Some((val_start, val_end))
    } else {
        None
    }
}

fn redact_auth_and_bearer(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut emitted = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        let at_boundary = i == 0 || !is_word_boundary_char(bytes[i - 1]);
        if at_boundary
            && matches!(b, b'a' | b'A' | b'p' | b'P' | b'b' | b'B')
            && let Some((val_start, val_end)) =
                try_match_auth_header(input, i).or_else(|| try_match_bare_bearer(input, i))
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            if let Some(prefix) = input.get(emitted..val_start) {
                buf.push_str(prefix);
            }
            buf.push_str(REDACTED);
            emitted = val_end;
            i = val_end;
            continue;
        }
        i += 1;
    }

    match out {
        Some(mut buf) => {
            if let Some(tail) = input.get(emitted..) {
                buf.push_str(tail);
            }
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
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

fn is_already_redacted_or_env_ref(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty() || trimmed.starts_with("[REDACTED") || trimmed.starts_with('$')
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
            let rest = trimmed.get(prefix.len()..).unwrap_or("").trim_start();
            if rest.starts_with("[REDACTED") || rest.starts_with('$') {
                return true;
            }
        }
    }
    false
}

fn is_non_secret_sentinel(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    NON_SECRET_SENTINELS.contains(&lower.as_str())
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
        if is_already_redacted_or_env_ref(inner) || is_auth_scheme_redacted(inner) {
            let next = if closed { cursor + 1 } else { cursor };
            return Some((next, next, next)); // sentinel no-op handled by caller
        }
        let next = if closed { cursor + 1 } else { cursor };
        return Some((inner_start, cursor, next));
    }

    if !allow_dash_start && first == b'-' {
        return None;
    }
    if is_unquoted_value_stop(first) {
        return None;
    }

    // If value starts with `[REDACTED`, skip past the closing `]` so it stays untouched.
    if input
        .get(val_start..)
        .is_some_and(|s| s.starts_with("[REDACTED"))
    {
        return None;
    }

    let mut cursor = val_start;
    while cursor < bytes.len() && !is_unquoted_value_stop(bytes[cursor]) {
        cursor += 1;
    }
    let val = input.get(val_start..cursor)?;
    if is_already_redacted_or_env_ref(val) || is_non_secret_sentinel(val) {
        return None;
    }
    // Avoid redacting `Authorization: Bearer [REDACTED]` where `Bearer` is the auth scheme.
    if (val.eq_ignore_ascii_case("bearer")
        || val.eq_ignore_ascii_case("basic")
        || val.eq_ignore_ascii_case("token"))
        && input
            .get(cursor..)
            .map(str::trim_start)
            .is_some_and(|rest| rest.starts_with("[REDACTED") || rest.starts_with('$'))
    {
        return None;
    }
    Some((val_start, cursor, cursor))
}

fn redact_assignments_and_flags(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut emitted = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        // 1. CLI secret flags (`--token value`, `--api-key=value`, `-password value`).
        if b == b'-' && (i == 0 || !is_word_boundary_char(bytes[i - 1])) {
            let mut flag_end = i + 1;
            if flag_end < bytes.len() && bytes[flag_end] == b'-' {
                flag_end += 1;
            }
            let name_start = flag_end;
            let name_limit = name_start
                .saturating_add(MAX_KEY_NAME_BYTES)
                .min(bytes.len());
            while flag_end < name_limit && is_word_boundary_char(bytes[flag_end]) {
                flag_end += 1;
            }
            if flag_end > name_start
                && let Some(flag_name) = input.get(name_start..flag_end)
                && key_has_sensitive_keyword(flag_name)
            {
                // `--flag=value`
                if bytes.get(flag_end) == Some(&b'=')
                    && bytes.get(flag_end + 1) != Some(&b'=')
                    && let Some((rs, re, next)) = scan_secret_value(input, flag_end + 1, true)
                {
                    if rs < re {
                        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                        if let Some(prefix) = input.get(emitted..rs) {
                            buf.push_str(prefix);
                        }
                        buf.push_str(REDACTED);
                        emitted = re;
                    }
                    i = next;
                    continue;
                }
                // `--flag value`
                let (val_start, spaces) = skip_spaces_tabs(bytes, flag_end, 4);
                if spaces > 0
                    && let Some((rs, re, next)) = scan_secret_value(input, val_start, false)
                {
                    if rs < re {
                        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                        if let Some(prefix) = input.get(emitted..rs) {
                            buf.push_str(prefix);
                        }
                        buf.push_str(REDACTED);
                        emitted = re;
                    }
                    i = next;
                    continue;
                }
            }
            i = flag_end.max(i + 1);
            continue;
        }

        // 2. Key-value assignments (`KEY=val`, `KEY: val`, `"api_key":"val"`).
        let (opening_quote, key_start) = if matches!(b, b'"' | b'\'') {
            (Some(b), i + 1)
        } else if is_key_char(b) && (i == 0 || !is_key_char(bytes[i - 1])) {
            (None, i)
        } else {
            i += 1;
            continue;
        };

        let mut key_end = key_start;
        let key_limit = key_start
            .saturating_add(MAX_KEY_NAME_BYTES)
            .min(bytes.len());
        while key_end < key_limit && is_key_char(bytes[key_end]) {
            key_end += 1;
        }

        if key_end == key_start {
            i += 1;
            continue;
        }

        let mut sep_pos = key_end;
        let key_was_quoted = if let Some(q) = opening_quote {
            if bytes.get(sep_pos) == Some(&q) {
                sep_pos += 1;
                true
            } else {
                // Quote did not close around the identifier (e.g. `"api_key=secret"`):
                // advance past just the opening quote so `api_key=secret` is scanned next.
                i += 1;
                continue;
            }
        } else {
            false
        };

        let Some(raw_key) = input.get(key_start..key_end) else {
            i = key_end.max(i + 1);
            continue;
        };

        if !key_has_sensitive_keyword(raw_key) {
            i = sep_pos.max(i + 1);
            continue;
        }

        // Check separator: `[ \t]{0,4}=(?!=)[ \t]{0,4}` or `:(?!:)[ \t]{1,4}` (or `{0,4}` if quoted).
        let (after_pre_ws, _) = skip_spaces_tabs(bytes, sep_pos, 4);
        let val_start_opt = match bytes.get(after_pre_ws) {
            Some(&b'=') if bytes.get(after_pre_ws + 1) != Some(&b'=') => {
                let (vs, _) = skip_spaces_tabs(bytes, after_pre_ws + 1, 4);
                Some(vs)
            }
            Some(&b':') if bytes.get(after_pre_ws + 1) != Some(&b':') => {
                let (vs, spaces) = skip_spaces_tabs(bytes, after_pre_ws + 1, 4);
                if spaces > 0 || key_was_quoted {
                    Some(vs)
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(val_start) = val_start_opt
            && let Some((rs, re, next)) = scan_secret_value(input, val_start, true)
        {
            if rs < re {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                if let Some(prefix) = input.get(emitted..rs) {
                    buf.push_str(prefix);
                }
                buf.push_str(REDACTED);
                emitted = re;
            }
            i = next;
            continue;
        }

        i = sep_pos.max(i + 1);
    }

    match out {
        Some(mut buf) => {
            if let Some(tail) = input.get(emitted..) {
                buf.push_str(tail);
            }
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

// ============================================================================
// Pass 5: Standalone Provider Token Shapes & Compact JWTs (strictly O(N))
// ============================================================================

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_jwt_segment_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn match_jwt(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes.get(start..start + 3).is_some_and(|s| s == b"eyJ") {
        return None;
    }
    let mut pos = start + 3;
    let seg1_limit = start.saturating_add(3 + 2048).min(bytes.len());
    while pos < seg1_limit && is_jwt_segment_char(bytes[pos]) {
        pos += 1;
    }
    if pos - (start + 3) < 6 || bytes.get(pos) != Some(&b'.') {
        return None;
    }
    pos += 1;

    let seg2_start = pos;
    let seg2_limit = seg2_start.saturating_add(4096).min(bytes.len());
    while pos < seg2_limit && is_jwt_segment_char(bytes[pos]) {
        pos += 1;
    }
    if pos - seg2_start < 6 || bytes.get(pos) != Some(&b'.') {
        return None;
    }
    pos += 1;

    let seg3_start = pos;
    let seg3_limit = seg3_start.saturating_add(2048).min(bytes.len());
    while pos < seg3_limit && is_jwt_segment_char(bytes[pos]) {
        pos += 1;
    }
    if pos - seg3_start < 6 {
        return None;
    }
    if bytes.get(pos).is_some_and(|&b| is_token_char(b)) {
        return None;
    }
    Some(pos)
}

fn match_prefixed_token(
    bytes: &[u8],
    start: usize,
    prefix: &[u8],
    min_body: usize,
    max_body: usize,
    allow_byte: fn(u8) -> bool,
) -> Option<usize> {
    if bytes.get(start..start.saturating_add(prefix.len())) != Some(prefix) {
        return None;
    }
    let body_start = start + prefix.len();
    let limit = body_start.saturating_add(max_body).min(bytes.len());
    let mut end = body_start;
    while end < limit && allow_byte(bytes[end]) {
        end += 1;
    }
    let body_len = end - body_start;
    if body_len < min_body {
        return None;
    }
    // Must end on a token boundary so longer non-matching runs don't partially redact.
    if bytes.get(end).is_some_and(|&b| is_token_char(b)) {
        return None;
    }
    Some(end)
}

fn is_alnum_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_alnum_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_aws_key_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn match_standalone_token(bytes: &[u8], start: usize) -> Option<usize> {
    match bytes.get(start).copied()? {
        b'e' => match_jwt(bytes, start),
        b'g' => match_prefixed_token(bytes, start, b"github_pat_", 6, 255, is_alnum_underscore)
            .or_else(|| match_prefixed_token(bytes, start, b"ghp_", 6, 255, is_alnum_underscore))
            .or_else(|| match_prefixed_token(bytes, start, b"gho_", 6, 255, is_alnum_underscore))
            .or_else(|| match_prefixed_token(bytes, start, b"ghu_", 6, 255, is_alnum_underscore))
            .or_else(|| match_prefixed_token(bytes, start, b"ghs_", 6, 255, is_alnum_underscore))
            .or_else(|| match_prefixed_token(bytes, start, b"ghr_", 6, 255, is_alnum_underscore))
            .or_else(|| match_prefixed_token(bytes, start, b"glpat-", 10, 255, is_token_char)),
        b's' => match_prefixed_token(bytes, start, b"sk-ant-", 8, 512, is_token_char)
            .or_else(|| match_prefixed_token(bytes, start, b"sk-proj-", 8, 512, is_token_char))
            .or_else(|| match_prefixed_token(bytes, start, b"sk_live_", 12, 512, is_token_char))
            .or_else(|| match_prefixed_token(bytes, start, b"sk_test_", 12, 512, is_token_char))
            .or_else(|| match_prefixed_token(bytes, start, b"sk-", 20, 512, is_token_char)),
        b'A' => match_prefixed_token(bytes, start, b"AKIA", 16, 16, is_aws_key_char)
            .or_else(|| match_prefixed_token(bytes, start, b"ASIA", 16, 16, is_aws_key_char))
            .or_else(|| match_prefixed_token(bytes, start, b"AIza", 20, 64, is_token_char)),
        b'x' => match_prefixed_token(bytes, start, b"xoxb-", 10, 255, is_alnum_dash)
            .or_else(|| match_prefixed_token(bytes, start, b"xoxp-", 10, 255, is_alnum_dash))
            .or_else(|| match_prefixed_token(bytes, start, b"xoxa-", 10, 255, is_alnum_dash))
            .or_else(|| match_prefixed_token(bytes, start, b"xoxr-", 10, 255, is_alnum_dash))
            .or_else(|| match_prefixed_token(bytes, start, b"xoxs-", 10, 255, is_alnum_dash)),
        _ => None,
    }
}

fn redact_token_shapes(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut emitted = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if is_token_char(b) {
            if let Some(end) = match_standalone_token(bytes, i) {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                if let Some(prefix) = input.get(emitted..i) {
                    buf.push_str(prefix);
                }
                buf.push_str(REDACTED);
                emitted = end;
                i = end;
                continue;
            }
            // Skip the entire non-matching token run in one jump so interior bytes are never re-tested.
            while i < bytes.len() && is_token_char(bytes[i]) {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    match out {
        Some(mut buf) => {
            if let Some(tail) = input.get(emitted..) {
                buf.push_str(tail);
            }
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}
