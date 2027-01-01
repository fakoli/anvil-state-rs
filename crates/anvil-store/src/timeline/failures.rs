use super::*;
use TimelineUnavailableReason::*;
use thiserror::Error;

pub(super) const INSPECT: &str = "Inspect projection integrity with `anvil-rs doctor`.";
pub(super) const REPLAY: &str =
    "Rebuild the SQLite projection from `events.jsonl` via `anvil-rs doctor --repair`.";

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case")]
pub enum TimelineUnavailableReason {
    #[error("state_missing")]
    StateMissing,
    #[error("index_missing")]
    IndexMissing,
    #[error("projection_stale")]
    ProjectionStale,
    #[error("store_busy")]
    StoreBusy,
    #[error("projection_damaged")]
    ProjectionDamaged,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case")]
pub enum TimelineCursorErrorKind {
    #[error("malformed")]
    Malformed,
    #[error("version_mismatch")]
    VersionMismatch,
    #[error("project_mismatch")]
    ProjectMismatch,
    #[error("filter_mismatch")]
    FilterMismatch,
    #[error("obsolete_history")]
    ObsoleteHistory,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TimelineReadError {
    #[error("timeline unavailable ({reason}): {detail} (hint: {recovery_hint})")]
    Unavailable {
        reason: TimelineUnavailableReason,
        detail: String,
        recovery_hint: String,
    },
    #[error("invalid timeline query field `{field}`: {detail} (hint: {recovery_hint})")]
    InvalidQuery {
        field: &'static str,
        detail: String,
        recovery_hint: String,
    },
    #[error(
        "timeline entry at seq={seq}, sub_index={sub_index} ({event_id}) requires {encoded_bytes} bytes, exceeding budget {max_encoded_bytes} (hint: {recovery_hint})"
    )]
    OversizedEntry {
        seq: u64,
        sub_index: u32,
        event_id: EventId,
        encoded_bytes: usize,
        max_encoded_bytes: usize,
        recovery_hint: String,
    },
    #[error(
        "timeline snapshot at high_water_seq={high_water_seq} unavailable: {detail} (hint: {recovery_hint})"
    )]
    SnapshotNotFound {
        high_water_seq: u64,
        detail: String,
        recovery_hint: String,
    },
    #[error("invalid timeline cursor ({kind}): {detail} (hint: {recovery_hint})")]
    InvalidCursor {
        kind: TimelineCursorErrorKind,
        detail: String,
        recovery_hint: String,
    },
}

impl TimelineReadError {
    #[must_use]
    pub fn recovery_hint(&self) -> &str {
        use TimelineReadError::*;
        match self {
            InvalidCursor { recovery_hint, .. }
            | InvalidQuery { recovery_hint, .. }
            | Unavailable { recovery_hint, .. }
            | SnapshotNotFound { recovery_hint, .. }
            | OversizedEntry { recovery_hint, .. } => recovery_hint,
        }
    }
    #[must_use]
    pub const fn unavailable_reason(&self) -> Option<TimelineUnavailableReason> {
        if let Self::Unavailable { reason, .. } = self {
            Some(*reason)
        } else {
            None
        }
    }
}

pub(super) fn invalid_query(
    field: &'static str,
    detail: impl Into<String>,
    hint: impl Into<String>,
) -> TimelineReadError {
    TimelineReadError::InvalidQuery {
        field,
        detail: detail.into(),
        recovery_hint: hint.into(),
    }
}
pub(super) fn unavailable(
    reason: TimelineUnavailableReason,
    detail: impl Into<String>,
    hint: &str,
) -> TimelineReadError {
    TimelineReadError::Unavailable {
        reason,
        detail: detail.into(),
        recovery_hint: hint.into(),
    }
}
pub(super) fn damage(detail: impl Into<String>, hint: &str) -> TimelineReadError {
    unavailable(ProjectionDamaged, detail, hint)
}
pub(super) fn rebuild(detail: String) -> TimelineReadError {
    damage(
        detail,
        "Rebuild the SQLite projection via `anvil-rs doctor --repair`.",
    )
}

pub(super) trait Context<T> {
    fn context(self, label: &str) -> ReadResult<T>;
}
impl<T, E: Into<StoreError>> Context<T> for Result<T, E> {
    fn context(self, label: &str) -> ReadResult<T> {
        self.map_err(|e| map_store_error_to_unavailable(e.into(), label))
    }
}

#[must_use]
pub fn map_store_error_to_unavailable(err: StoreError, context: &str) -> TimelineReadError {
    use StoreError::*;
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked};
    let (reason, message, hint) = match err {
        NotInitialized(text) => (
            StateMissing,
            text,
            "Initialize or select a valid Anvil state directory first.",
        ),
        Io(e) if e.kind() == std::io::ErrorKind::NotFound => (
            StateMissing,
            e.to_string(),
            "Initialize or select a valid Anvil state directory first.",
        ),
        Sqlite(e) if matches!(e.sqlite_error_code(), Some(DatabaseBusy | DatabaseLocked)) => (
            StoreBusy,
            format!("SQLite database is locked or busy ({e})"),
            "Retry after the active writer finishes; read-only timeline queries never force-unlock or repair the store.",
        ),
        Sqlite(e) => (
            ProjectionDamaged,
            e.to_string(),
            "Run `anvil-rs doctor` to inspect projection health and rebuild from `events.jsonl` if needed.",
        ),
        LogDbDivergence {
            reason,
            log_seq,
            db_seq,
            ..
        } if db_seq < log_seq => (
            ProjectionStale,
            format!("{reason} (log_seq={log_seq}, db_seq={db_seq})"),
            "Wait for projection catch-up or run `anvil-rs doctor --repair`.",
        ),
        UnsupportedSchemaVersion { found, expected } if expected < found => (
            ProjectionDamaged,
            format!(
                "SQLite projection schema version {found} is newer than supported version {expected}"
            ),
            "Upgrade `anvil-rs` to a version supporting this state schema before reading timeline history.",
        ),
        UnsupportedSchemaVersion { found, expected } => (
            ProjectionDamaged,
            format!("unsupported SQLite projection schema version {found}; expected {expected}"),
            "Run `anvil-rs doctor --repair` (or replay from `events.jsonl`) to rebuild the v2 SQLite projection.",
        ),
        e => (
            ProjectionDamaged,
            e.to_string(),
            "Run `anvil-rs doctor` to inspect projection integrity and rebuild from `events.jsonl` if needed.",
        ),
    };
    let detail = if context.is_empty() {
        message
    } else {
        format!("{context}: {message}")
    };
    unavailable(reason, detail, hint)
}
