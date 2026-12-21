//! Shared actions and recovery instructions for Anvil clients.

mod refusal;
pub use agents::CLOSING_GUARD_ENV_VAR;
pub use refusal::{COMMON_MISTAKES, Refusal, RefusalKind};

pub mod add;
pub mod agents;
pub mod apply;
pub mod backend;
pub mod changed_tests;
pub mod checks;
pub mod claims;
pub mod closing;
pub mod delivery_metrics;
pub mod delivery_runs;
pub mod findings;
pub mod judge;
pub mod observations;
pub mod plan;
pub mod pr_status;
pub mod questions;
pub mod release;
pub mod stats;
pub mod submit;
pub mod timeline;
pub mod workspace;

const MAX_FALLBACK_FIELD_CHARS: usize = 256;

/// Return `true` when the supplied environment lookup marks a closing-review process
/// (`ANVIL_RS_CLOSING`, `T109`).
///
/// Any non-empty value other than `"0"`, `"false"`, `"no"`, or `"off"` (ASCII case-insensitive)
/// activates the fail-closed guard. Non-empty non-UTF-8 values also activate the guard.
#[must_use]
pub fn is_closing_process_env_os<F>(env_get: F) -> bool
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    env_get(CLOSING_GUARD_ENV_VAR).is_some_and(|raw| {
        let Some(text) = raw.to_str() else {
            return !raw.is_empty();
        };
        let trimmed = text.trim();
        !trimmed.is_empty()
            && trimmed != "0"
            && !trimmed.eq_ignore_ascii_case("false")
            && !trimmed.eq_ignore_ascii_case("no")
            && !trimmed.eq_ignore_ascii_case("off")
    })
}

/// Return `true` when the current process environment carries `ANVIL_RS_CLOSING` (`T109`).
#[must_use]
pub fn is_closing_process() -> bool {
    is_closing_process_env_os(|key| std::env::var_os(key))
}

/// Reject a state-mutating Anvil action when running inside a closing-review process (`T109`).
pub fn require_not_closing_process(action: &str) -> Result<(), Refusal> {
    if is_closing_process() {
        return Err(
            Refusal::new(RefusalKind::ClosingReviewReadOnly).with_detail(format!(
                "refused `{action}` because {CLOSING_GUARD_ENV_VAR} is set; closing reviewers may run tests and write their report in the review copy without mutating Anvil state"
            )),
        );
    }
    Ok(())
}

pub(crate) fn sanitize_notice_fallback_field(raw: &str, max_chars: usize) -> String {
    let single_line = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let cleaned: String = single_line
        .chars()
        .filter(|&c| !c.is_control() && !anvil_core::is_bidi_control(c))
        .collect();
    let redacted = anvil_core::redact_text(&cleaned);
    let safe = if anvil_core::contains_disallowed_secret_input(&redacted) {
        anvil_core::REDACTED.to_owned()
    } else {
        redacted
    };
    safe.chars().take(max_chars).collect()
}

fn format_notice_fallback_warning(
    source: &str,
    code: &str,
    loss: &str,
    err: &dyn std::fmt::Display,
) -> String {
    let safe_source = sanitize_notice_fallback_field(source, 64);
    let safe_code = sanitize_notice_fallback_field(code, 64);
    let safe_loss = sanitize_notice_fallback_field(loss, MAX_FALLBACK_FIELD_CHARS);
    let safe_err = sanitize_notice_fallback_field(&err.to_string(), MAX_FALLBACK_FIELD_CHARS);
    format!(
        "[anvil-rs] {safe_source} notice ({safe_code}): {safe_loss} (notice write failed: {safe_err})"
    )
}

/// Record a notice or emit a sanitized, bounded fallback warning to stderr if `notices.jsonl` cannot be written.
pub(crate) fn record_notice_or_warn(
    state_dir: &std::path::Path,
    input: anvil_core::NoticeInput,
    now: anvil_core::Timestamp,
) {
    let code = input.code.clone();
    let source = input.source.clone();
    let loss = input.loss.clone();
    if let Err(err) = anvil_core::record_notice(state_dir, input, now) {
        eprintln!(
            "{}",
            format_notice_fallback_warning(&source, &code, &loss, &err)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_fallback_warning_sanitizes_controls_bidi_multiline_secrets_and_bounds_length() {
        let long_tail = "x".repeat(400);
        let msg = format_notice_fallback_warning(
            "apply:reject\nsecond-line",
            "code\x1b[31m\u{202E}bad",
            &format!("first line\x1b[2J\u{202E} {long_tail}\nsecond line"),
            &"truncated PRIVATE KEY----- material",
        );
        assert!(!msg.contains('\n') && !msg.contains('\r'));
        assert!(!msg.contains('\x1b'));
        assert!(!msg.contains('\u{202E}'));
        assert!(!msg.contains("second-line") && !msg.contains("second line"));
        assert!(!msg.contains("PRIVATE KEY-----"));
        assert!(msg.contains(anvil_core::REDACTED));
        assert!(msg.chars().count() < 450);
    }

    #[test]
    fn closing_process_guard_env_parser_is_fail_closed() {
        use std::ffi::OsString;

        for truthy in ["1", "true", "TRUE", "yes", "on", "review-1", " 1 "] {
            assert!(
                is_closing_process_env_os(|k| {
                    (k == CLOSING_GUARD_ENV_VAR).then(|| OsString::from(truthy))
                }),
                "expected `{truthy}` to activate closing guard"
            );
        }
        for falsy in ["", "   ", "0", "false", "FALSE", "no", "off", " OFF "] {
            assert!(
                !is_closing_process_env_os(|k| {
                    (k == CLOSING_GUARD_ENV_VAR).then(|| OsString::from(falsy))
                }),
                "expected `{falsy}` to leave closing guard inactive"
            );
        }
        assert!(!is_closing_process_env_os(|_| None));
    }
}
