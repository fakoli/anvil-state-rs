//! Store-independent plain-text notice persistence and targeted delivery.
//!
//! Notices live in `<state_dir>/notices.jsonl` (locked via `<state_dir>/notices.lock`)
//! completely independent of SQLite `state.db` and `events.jsonl`, so callers can record,
//! consume, inspect, and clear operational notices even when the store is unavailable or
//! corrupted.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ids::is_bidi_control;
use crate::redact::{REDACTED, contains_disallowed_secret_input, redact_text};
use crate::time::Timestamp;

/// Plain-text line-per-entry notice file inside `<state_dir>`.
pub const NOTICES_FILENAME: &str = "notices.jsonl";
/// Dedicated sidecar lockfile for notice mutations (separate from store DB/log locks).
pub const NOTICES_LOCK_FILENAME: &str = "notices.lock";
/// Hard byte cap on `<state_dir>/notices.jsonl` to prevent unbounded growth.
pub const MAX_NOTICE_FILE_BYTES: usize = 64 * 1024;
/// Maximum bytes read from `notices.jsonl` during inspection/mutation (2× write cap).
const MAX_NOTICE_READ_BYTES: usize = MAX_NOTICE_FILE_BYTES * 2;
/// Retention window for delivered one-time notices in `doctor` inspection (7 days).
pub const NOTICE_HISTORY_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;
/// Maximum UTF-8 byte length of a notice `code`.
pub const MAX_NOTICE_CODE_BYTES: usize = 96;
/// Maximum UTF-8 byte length of a notice `source`.
pub const MAX_NOTICE_SOURCE_BYTES: usize = 96;
/// Maximum UTF-8 byte length of a notice `audience`.
pub const MAX_NOTICE_AUDIENCE_BYTES: usize = 128;
/// Maximum UTF-8 byte length of a notice `loss` summary.
pub const MAX_NOTICE_LOSS_BYTES: usize = 256;
/// Maximum UTF-8 byte length of a notice `next_command`.
pub const MAX_NOTICE_NEXT_COMMAND_BYTES: usize = 256;
/// Maximum distinct actors remembered for print-once footer delivery on one lasting fault.
pub const MAX_PRINTED_ACTORS_PER_NOTICE: usize = 64;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Lifecycle classification of a notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeKind {
    /// Stays open until explicitly cleared via [`clear_lasting_notices`], while command-footer
    /// delivery prints it once per actor.
    LastingFault,
    /// Disappears from the open list once delivered via [`consume_notices_for_actor`], while
    /// remaining visible to [`inspect_doctor_notices`] for 7 days.
    OneTimeEvent,
}

/// Caller-supplied fields for recording a notice via [`record_notice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeInput {
    /// Whether this notice is a lasting fault or a one-time event.
    pub kind: NoticeKind,
    /// Stable machine-readable notice code (for example, `"hook_write_failed"`).
    pub code: String,
    /// Short single-line summary of what was lost or skipped (never raw command output).
    pub loss: String,
    /// Single-line next command or recovery step for the operator/agent.
    pub next_command: String,
    /// Subsystem that emitted the notice (for example, `"hook:post-edit"` or `"mcp"`).
    pub source: String,
    /// Target audience: `None` = project-wide (owner + agents); `Some(actor)` = targeted agent only.
    pub audience: Option<String>,
}

/// Persisted plain-text JSONL notice record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeRecord {
    /// Lasting fault vs. one-time event.
    pub kind: NoticeKind,
    /// Stable machine-readable notice code.
    pub code: String,
    /// Single-line redacted summary of what was lost or skipped.
    pub loss: String,
    /// Single-line redacted next step / command.
    pub next_command: String,
    /// Subsystem that emitted the notice.
    pub source: String,
    /// `None` for project-wide notices, or `Some(actor)` for targeted delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Deduplicated occurrence count for this open `(kind, code, audience)` cause.
    pub count: u64,
    /// First time this notice instance was observed.
    pub first_seen_at: Timestamp,
    /// Most recent time this notice instance was observed.
    pub last_seen_at: Timestamp,
    /// Timestamp when a `OneTimeEvent` was delivered via [`consume_notices_for_actor`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<Timestamp>,
    /// Timestamp when a `LastingFault` was cleared via [`clear_lasting_notices`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared_at: Option<Timestamp>,
    /// Actors that have already seen this `LastingFault` once in a command footer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub printed_for_actors: Vec<String>,
}

impl NoticeRecord {
    /// Whether this notice is currently open (uncleared, and for one-time events, undelivered).
    #[must_use]
    pub fn is_open(&self) -> bool {
        if self.cleared_at.is_some() {
            return false;
        }
        match self.kind {
            NoticeKind::LastingFault => true,
            NoticeKind::OneTimeEvent => self.delivered_at.is_none(),
        }
    }

    /// Whether `actor` is authorized to see this notice (`audience == None` or `Some(actor)`).
    #[must_use]
    pub fn matches_actor(&self, actor: &str) -> bool {
        match self.audience.as_deref() {
            None => true,
            Some(target) => target == actor,
        }
    }
}

/// Typed fail-closed errors returned by the notice subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NoticeError {
    /// A required field was empty, malformed, or contained disallowed content.
    #[error("invalid notice field '{field}': {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Safe static explanation (never echoing secrets).
        reason: &'static str,
    },
    /// Target state directory, lockfile, or notice file is a symlink or non-regular file.
    #[error("refused unsafe notice path '{name}': {reason}")]
    UnsafePath {
        /// File or directory name.
        name: String,
        /// Explanation.
        reason: &'static str,
    },
    /// Filesystem I/O failed while reading, locking, or atomically writing notices.
    #[error("notice {operation} failed: {detail}")]
    Io {
        /// Operation name.
        operation: &'static str,
        /// Redacted error detail.
        detail: String,
    },
    /// JSON serialization failed.
    #[error("notice serialization failed: {detail}")]
    Serialize {
        /// Redacted error detail.
        detail: String,
    },
}

/// Path to `<state_dir>/notices.jsonl`.
#[must_use]
pub fn notices_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(NOTICES_FILENAME)
}

/// Record a notice under `<state_dir>/notices.jsonl`, deduplicating open entries with the same
/// `(kind, code, audience)` by incrementing `count` and refreshing `last_seen_at` and summary
/// fields without adding duplicate lines.
///
/// Always enforces `0600` permissions (Unix), refuses symlinks, strips control/bidi characters
/// and multiline command output, scrubs secrets with [`redact_text`], and enforces
/// [`MAX_NOTICE_FILE_BYTES`].
pub fn record_notice(
    state_dir: &Path,
    input: NoticeInput,
    now: Timestamp,
) -> Result<NoticeRecord, NoticeError> {
    let sanitized = sanitize_notice_input(input)?;
    let _lock = acquire_notices_lock(state_dir)?;

    let mut records = read_notices_lossy(&notices_file_path(state_dir))?;
    let updated = if let Some(existing) = records.iter_mut().find(|r| {
        r.is_open()
            && r.kind == sanitized.kind
            && r.code == sanitized.code
            && r.audience == sanitized.audience
    }) {
        existing.count = existing.count.saturating_add(1);
        existing.last_seen_at = now;
        existing.loss = sanitized.loss;
        existing.next_command = sanitized.next_command;
        existing.source = sanitized.source;
        existing.clone()
    } else {
        let created = NoticeRecord {
            kind: sanitized.kind,
            code: sanitized.code,
            loss: sanitized.loss,
            next_command: sanitized.next_command,
            source: sanitized.source,
            audience: sanitized.audience,
            count: 1,
            first_seen_at: now,
            last_seen_at: now,
            delivered_at: None,
            cleared_at: None,
            printed_for_actors: Vec::new(),
        };
        records.push(created.clone());
        created
    };

    prune_and_bound(&mut records, now)?;
    write_notices_atomic(state_dir, &records)?;
    Ok(updated)
}

/// Consume newly deliverable notices for `actor` (`audience == None` or `audience == Some(actor)`).
///
/// - Never returns or mutates notices targeted at a different actor.
/// - Marks returned [`NoticeKind::OneTimeEvent`] entries with `delivered_at = Some(now)` so they
///   leave the open list while remaining visible to [`inspect_doctor_notices`] for 7 days.
/// - Marks returned [`NoticeKind::LastingFault`] entries as printed-once for `actor` so command
///   footers do not repeat them on every invocation, while keeping them open in
///   [`inspect_open_notices`] until cleared via [`clear_lasting_notices`].
pub fn consume_notices_for_actor(
    state_dir: &Path,
    actor: &str,
    now: Timestamp,
) -> Result<Vec<NoticeRecord>, NoticeError> {
    let actor_norm = sanitize_actor_arg(actor)?;
    if !ensure_dir_not_symlink_if_exists(state_dir)? {
        return Ok(Vec::new());
    }
    let notices_path = notices_file_path(state_dir);
    if !path_exists_no_follow(&notices_path)? {
        return Ok(Vec::new());
    }

    let _lock = acquire_notices_lock(state_dir)?;
    let mut records = read_notices_lossy(&notices_path)?;
    let mut delivered = Vec::new();
    let mut changed = false;

    for record in &mut records {
        if !record.is_open() || !record.matches_actor(&actor_norm) {
            continue;
        }
        match record.kind {
            NoticeKind::OneTimeEvent => {
                record.delivered_at = Some(now);
                delivered.push(record.clone());
                changed = true;
            }
            NoticeKind::LastingFault => {
                if !record.printed_for_actors.iter().any(|a| a == &actor_norm) {
                    if record.printed_for_actors.len() >= MAX_PRINTED_ACTORS_PER_NOTICE {
                        record.printed_for_actors.remove(0);
                    }
                    record.printed_for_actors.push(actor_norm.clone());
                    delivered.push(record.clone());
                    changed = true;
                }
            }
        }
    }

    if changed {
        prune_and_bound(&mut records, now)?;
        write_notices_atomic(state_dir, &records)?;
    }

    Ok(delivered)
}

/// Strictly read-only inspection of currently open notices (`LastingFault` not cleared +
/// `OneTimeEvent` not yet delivered).
///
/// Works on read-only directories and when `state.db` / `events.jsonl` are missing or corrupted.
/// - When `include_all_audiences` is `true`, returns all open notices regardless of audience.
/// - Otherwise, when `actor_filter` is `Some(actor)`, returns notices with `audience == None` or
///   `audience == Some(actor)`.
/// - Otherwise (`actor_filter == None` and `!include_all_audiences`), returns only project-wide
///   open notices (`audience == None`).
pub fn inspect_open_notices(
    state_dir: &Path,
    actor_filter: Option<&str>,
    include_all_audiences: bool,
) -> Result<Vec<NoticeRecord>, NoticeError> {
    let actor_norm = match actor_filter {
        Some(raw) => Some(sanitize_actor_arg(raw)?),
        None => None,
    };
    if !ensure_dir_not_symlink_if_exists(state_dir)? {
        return Ok(Vec::new());
    }
    let records = read_notices_lossy(&notices_file_path(state_dir))?;
    let mut out = Vec::new();
    for record in records {
        if !record.is_open() {
            continue;
        }
        let visible = if include_all_audiences {
            true
        } else if let Some(ref actor) = actor_norm {
            record.matches_actor(actor)
        } else {
            record.audience.is_none()
        };
        if visible {
            out.push(record);
        }
    }
    Ok(out)
}

/// Strictly read-only `doctor` inspection: returns all open notices plus delivered
/// [`NoticeKind::OneTimeEvent`] entries within the 7-day retention window
/// ([`NOTICE_HISTORY_RETENTION_SECS`]).
pub fn inspect_doctor_notices(
    state_dir: &Path,
    now: Timestamp,
) -> Result<Vec<NoticeRecord>, NoticeError> {
    if !ensure_dir_not_symlink_if_exists(state_dir)? {
        return Ok(Vec::new());
    }
    let records = read_notices_lossy(&notices_file_path(state_dir))?;
    let mut out = Vec::new();
    for record in records {
        if record.is_open() {
            out.push(record);
            continue;
        }
        if record.kind == NoticeKind::OneTimeEvent
            && let Some(delivered_at) = record.delivered_at
            && is_within_retention(delivered_at, now)
        {
            out.push(record);
        }
    }
    Ok(out)
}

/// Clear all open [`NoticeKind::LastingFault`] entries matching `(code, audience)` using the
/// current UTC timestamp. Returns the number of cleared notices.
pub fn clear_lasting_notices(
    state_dir: &Path,
    code: &str,
    audience: Option<&str>,
) -> Result<usize, NoticeError> {
    clear_lasting_notices_at(state_dir, code, audience, Timestamp::now())
}

/// Deterministic-timestamp variant of [`clear_lasting_notices`].
pub fn clear_lasting_notices_at(
    state_dir: &Path,
    code: &str,
    audience: Option<&str>,
    now: Timestamp,
) -> Result<usize, NoticeError> {
    let code_norm = sanitize_identifier_field(code, "code", MAX_NOTICE_CODE_BYTES)?;
    let audience_norm = match audience {
        Some(raw) => Some(sanitize_actor_arg(raw)?),
        None => None,
    };
    if !ensure_dir_not_symlink_if_exists(state_dir)? {
        return Ok(0);
    }
    let notices_path = notices_file_path(state_dir);
    if !path_exists_no_follow(&notices_path)? {
        return Ok(0);
    }

    let _lock = acquire_notices_lock(state_dir)?;
    let mut records = read_notices_lossy(&notices_path)?;
    let mut cleared = 0usize;

    for record in &mut records {
        if record.kind == NoticeKind::LastingFault
            && record.cleared_at.is_none()
            && record.code == code_norm
            && record.audience == audience_norm
        {
            record.cleared_at = Some(now);
            cleared = cleared.saturating_add(1);
        }
    }

    if cleared > 0 {
        prune_and_bound(&mut records, now)?;
        write_notices_atomic(state_dir, &records)?;
    }

    Ok(cleared)
}

// ---------------------------------------------------------------------------
// Sanitization & validation helpers
// ---------------------------------------------------------------------------

struct SanitizedNoticeInput {
    kind: NoticeKind,
    code: String,
    loss: String,
    next_command: String,
    source: String,
    audience: Option<String>,
}

fn sanitize_notice_input(input: NoticeInput) -> Result<SanitizedNoticeInput, NoticeError> {
    let code = sanitize_identifier_field(&input.code, "code", MAX_NOTICE_CODE_BYTES)?;
    let source = sanitize_identifier_field(&input.source, "source", MAX_NOTICE_SOURCE_BYTES)?;
    let audience = match input.audience {
        Some(raw) => Some(sanitize_actor_arg(&raw)?),
        None => None,
    };
    let loss = sanitize_single_line_text(&input.loss, "loss", MAX_NOTICE_LOSS_BYTES)?;
    let next_command = sanitize_single_line_text(
        &input.next_command,
        "next_command",
        MAX_NOTICE_NEXT_COMMAND_BYTES,
    )?;

    Ok(SanitizedNoticeInput {
        kind: input.kind,
        code,
        loss,
        next_command,
        source,
        audience,
    })
}

fn sanitize_identifier_field(
    raw: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<String, NoticeError> {
    if contains_disallowed_secret_input(raw) {
        return Err(NoticeError::InvalidField {
            field,
            reason: "cannot contain secret literals",
        });
    }
    let first_line = first_non_empty_line(raw);
    let cleaned = strip_controls_and_bidi(first_line);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err(NoticeError::InvalidField {
            field,
            reason: "cannot be empty",
        });
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(NoticeError::InvalidField {
            field,
            reason: "cannot contain whitespace",
        });
    }
    let scrubbed = scrub_and_guard(trimmed);
    Ok(truncate_utf8_bytes(&scrubbed, max_bytes))
}

fn sanitize_actor_arg(raw: &str) -> Result<String, NoticeError> {
    sanitize_identifier_field(raw, "audience", MAX_NOTICE_AUDIENCE_BYTES)
}

fn sanitize_single_line_text(
    raw: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<String, NoticeError> {
    // Take only the first non-empty line so multiline stdout/stderr command output can never be
    // persisted or returned, then strip controls/bidi and scrub secrets.
    let first_line = first_non_empty_line(raw);
    let no_ctrl = strip_controls_and_bidi(first_line);
    let trimmed = no_ctrl.trim();
    if trimmed.is_empty() {
        return Err(NoticeError::InvalidField {
            field,
            reason: "cannot be empty",
        });
    }
    let scrubbed = scrub_and_guard(trimmed);
    Ok(truncate_utf8_bytes(&scrubbed, max_bytes))
}

fn sanitize_record_on_read(mut record: NoticeRecord) -> Option<NoticeRecord> {
    record.code = sanitize_identifier_field(&record.code, "code", MAX_NOTICE_CODE_BYTES).ok()?;
    record.source =
        sanitize_identifier_field(&record.source, "source", MAX_NOTICE_SOURCE_BYTES).ok()?;
    record.audience = match record.audience {
        Some(ref raw) => Some(sanitize_actor_arg(raw).ok()?),
        None => None,
    };
    record.loss = sanitize_single_line_text(&record.loss, "loss", MAX_NOTICE_LOSS_BYTES).ok()?;
    record.next_command = sanitize_single_line_text(
        &record.next_command,
        "next_command",
        MAX_NOTICE_NEXT_COMMAND_BYTES,
    )
    .ok()?;
    record.printed_for_actors = record
        .printed_for_actors
        .into_iter()
        .filter_map(|a| sanitize_actor_arg(&a).ok())
        .take(MAX_PRINTED_ACTORS_PER_NOTICE)
        .collect();
    if record.count == 0 {
        record.count = 1;
    }
    Some(record)
}

fn first_non_empty_line(raw: &str) -> &str {
    for line in raw.split(['\n', '\r']) {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    ""
}

fn strip_controls_and_bidi(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .collect()
}

fn scrub_and_guard(text: &str) -> String {
    let scrubbed = redact_text(text);
    if contains_disallowed_secret_input(&scrubbed) {
        REDACTED.to_owned()
    } else {
        scrubbed
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn is_within_retention(ts: Timestamp, now: Timestamp) -> bool {
    let delta = now.as_datetime().signed_duration_since(ts.as_datetime());
    delta.num_seconds() <= NOTICE_HISTORY_RETENTION_SECS
}

// ---------------------------------------------------------------------------
// Pruning & size-cap enforcement
// ---------------------------------------------------------------------------

fn prune_and_bound(records: &mut Vec<NoticeRecord>, now: Timestamp) -> Result<(), NoticeError> {
    // 1. Always drop closed/delivered history older than 7 days.
    records.retain(|r| {
        if r.is_open() {
            return true;
        }
        if r.kind == NoticeKind::OneTimeEvent
            && let Some(delivered_at) = r.delivered_at
        {
            return is_within_retention(delivered_at, now);
        }
        false
    });

    // 2. Enforce hard MAX_NOTICE_FILE_BYTES cap, evicting oldest closed history first, then
    //    oldest open one-time events, then oldest open lasting faults.
    while serialized_size(records)? > MAX_NOTICE_FILE_BYTES && records.len() > 1 {
        if let Some(idx) = oldest_index(records, |r| !r.is_open()) {
            records.remove(idx);
        } else if let Some(idx) = oldest_index(records, |r| r.kind == NoticeKind::OneTimeEvent) {
            records.remove(idx);
        } else if let Some(idx) = oldest_index(records, |_| true) {
            records.remove(idx);
        } else {
            break;
        }
    }
    Ok(())
}

fn oldest_index(records: &[NoticeRecord], pred: impl Fn(&NoticeRecord) -> bool) -> Option<usize> {
    records
        .iter()
        .enumerate()
        .filter(|(_, r)| pred(r))
        .min_by_key(|(_, r)| r.last_seen_at)
        .map(|(idx, _)| idx)
}

fn serialized_size(records: &[NoticeRecord]) -> Result<usize, NoticeError> {
    let mut total = 0usize;
    for rec in records {
        let line = serde_json::to_string(rec).map_err(|err| NoticeError::Serialize {
            detail: redact_text(&err.to_string()),
        })?;
        total = total.saturating_add(line.len().saturating_add(1));
    }
    Ok(total)
}

// ---------------------------------------------------------------------------
// Filesystem locking, symlink refusal, and atomic 0600 I/O
// ---------------------------------------------------------------------------

fn ensure_dir_not_symlink_if_exists(dir: &Path) -> Result<bool, NoticeError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NoticeError::UnsafePath {
                    name: "state_dir".to_owned(),
                    reason: "state directory must not be a symlink",
                });
            }
            if !meta.is_dir() {
                return Err(NoticeError::UnsafePath {
                    name: "state_dir".to_owned(),
                    reason: "state path must be a directory",
                });
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(NoticeError::Io {
            operation: "stat state_dir",
            detail: redact_text(&err.to_string()),
        }),
    }
}

fn ensure_dir_not_symlink(dir: &Path) -> Result<(), NoticeError> {
    let meta = fs::symlink_metadata(dir).map_err(|err| NoticeError::Io {
        operation: "stat state_dir",
        detail: redact_text(&err.to_string()),
    })?;
    if meta.file_type().is_symlink() {
        return Err(NoticeError::UnsafePath {
            name: "state_dir".to_owned(),
            reason: "state directory must not be a symlink",
        });
    }
    if !meta.is_dir() {
        return Err(NoticeError::UnsafePath {
            name: "state_dir".to_owned(),
            reason: "state path must be a directory",
        });
    }
    Ok(())
}

fn path_exists_no_follow(path: &Path) -> Result<bool, NoticeError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NoticeError::UnsafePath {
                    name: NOTICES_FILENAME.to_owned(),
                    reason: "notices file must not be a symlink",
                });
            }
            if !meta.is_file() {
                return Err(NoticeError::UnsafePath {
                    name: NOTICES_FILENAME.to_owned(),
                    reason: "notices path must be a regular file",
                });
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(NoticeError::Io {
            operation: "stat notices.jsonl",
            detail: redact_text(&err.to_string()),
        }),
    }
}

struct NoticesLockGuard {
    _file: File,
}

fn acquire_notices_lock(state_dir: &Path) -> Result<NoticesLockGuard, NoticeError> {
    ensure_dir_not_symlink(state_dir)?;
    let lock_path = state_dir.join(NOTICES_LOCK_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(NoticeError::UnsafePath {
            name: NOTICES_LOCK_FILENAME.to_owned(),
            reason: "notices lockfile must be a regular file, not a symlink",
        });
    }

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(&lock_path).map_err(|err| NoticeError::Io {
        operation: "open notices.lock",
        detail: redact_text(&err.to_string()),
    })?;
    let meta = file.metadata().map_err(|err| NoticeError::Io {
        operation: "fstat notices.lock",
        detail: redact_text(&err.to_string()),
    })?;
    if !meta.is_file() {
        return Err(NoticeError::UnsafePath {
            name: NOTICES_LOCK_FILENAME.to_owned(),
            reason: "notices lockfile must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| NoticeError::Io {
                operation: "chmod notices.lock",
                detail: redact_text(&err.to_string()),
            })?;
    }
    file.lock().map_err(|err| NoticeError::Io {
        operation: "lock notices.lock",
        detail: redact_text(&err.to_string()),
    })?;
    Ok(NoticesLockGuard { _file: file })
}

fn read_notices_lossy(path: &Path) -> Result<Vec<NoticeRecord>, NoticeError> {
    if !path_exists_no_follow(path)? {
        return Ok(Vec::new());
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(NoticeError::Io {
                operation: "open notices.jsonl",
                detail: redact_text(&err.to_string()),
            });
        }
    };

    let meta = file.metadata().map_err(|err| NoticeError::Io {
        operation: "fstat notices.jsonl",
        detail: redact_text(&err.to_string()),
    })?;
    if !meta.is_file() {
        return Err(NoticeError::UnsafePath {
            name: NOTICES_FILENAME.to_owned(),
            reason: "notices path must be a regular file",
        });
    }

    let mut buf = Vec::new();
    let mut limited = file.take((MAX_NOTICE_READ_BYTES + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|err| NoticeError::Io {
            operation: "read notices.jsonl",
            detail: redact_text(&err.to_string()),
        })?;
    if buf.len() > MAX_NOTICE_READ_BYTES {
        buf.truncate(MAX_NOTICE_READ_BYTES);
    }

    let text = String::from_utf8_lossy(&buf);
    let mut records = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<NoticeRecord>(trimmed)
            && let Some(clean) = sanitize_record_on_read(parsed)
        {
            records.push(clean);
        }
    }
    Ok(records)
}

fn write_notices_atomic(state_dir: &Path, records: &[NoticeRecord]) -> Result<(), NoticeError> {
    ensure_dir_not_symlink(state_dir)?;
    let target = notices_file_path(state_dir);
    let _ = path_exists_no_follow(&target)?;

    let mut payload = String::new();
    for rec in records {
        let line = serde_json::to_string(rec).map_err(|err| NoticeError::Serialize {
            detail: redact_text(&err.to_string()),
        })?;
        payload.push_str(&line);
        payload.push('\n');
    }

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".notices.{}.{seq}.tmp", std::process::id());
    let tmp_path = state_dir.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut tmp_file = opts.open(&tmp_path).map_err(|err| NoticeError::Io {
        operation: "create temp notices file",
        detail: redact_text(&err.to_string()),
    })?;

    let write_res = (|| -> Result<(), NoticeError> {
        #[cfg(unix)]
        {
            tmp_file
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| NoticeError::Io {
                    operation: "chmod temp notices file",
                    detail: redact_text(&err.to_string()),
                })?;
        }
        tmp_file
            .write_all(payload.as_bytes())
            .map_err(|err| NoticeError::Io {
                operation: "write temp notices file",
                detail: redact_text(&err.to_string()),
            })?;
        tmp_file.sync_all().map_err(|err| NoticeError::Io {
            operation: "fsync temp notices file",
            detail: redact_text(&err.to_string()),
        })?;
        Ok(())
    })();

    drop(tmp_file);

    if let Err(err) = write_res {
        if let Err(_cleanup_err) = fs::remove_file(&tmp_path) {}
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, &target) {
        if let Err(_cleanup_err) = fs::remove_file(&tmp_path) {}
        return Err(NoticeError::Io {
            operation: "rename notices.jsonl",
            detail: redact_text(&err.to_string()),
        });
    }

    Ok(())
}
