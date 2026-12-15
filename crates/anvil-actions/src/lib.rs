//! Shared actions and recovery instructions for Anvil clients.

mod refusal;
pub use refusal::{COMMON_MISTAKES, Refusal, RefusalKind};

pub mod add;
pub mod agents;
pub mod apply;
pub mod changed_tests;
pub mod checks;
pub mod claims;
pub mod closing;
pub mod judge;
pub mod plan;
pub mod release;
pub mod submit;
pub mod workspace;

const MAX_FALLBACK_FIELD_CHARS: usize = 256;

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
}
