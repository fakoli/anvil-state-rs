//! Shared actions and recovery instructions for Anvil clients.

mod refusal;
pub use refusal::{COMMON_MISTAKES, Refusal, RefusalKind};

pub mod add;
pub mod agents;
pub mod apply;
pub mod changed_tests;
pub mod checks;
pub mod claims;
pub mod judge;
pub mod plan;
pub mod release;
pub mod submit;
pub mod workspace;

/// Record a notice or emit a redacted fallback warning to stderr if `notices.jsonl` cannot be written.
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
            anvil_core::redact_text(&format!(
                "[anvil-rs] {source} notice ({code}): {loss} (notice write failed: {err})"
            ))
        );
    }
}
