//! Strictly read-only, indexed, bounded native timeline range reads (`R001`, `R002`, `R003`, `R010`).
//!
//! Queries `timeline_refs` by `(prd_id, task_id, [generation,] seq, sub_index)` or
//! `(claim_id, seq, sub_index)` up to a fixed high-water sequence without constructing a project
//! snapshot or decoding unrelated task payloads. Every failure mode (missing state, unindexed
//! projection, stale projection, locked/busy database, or damaged files) fails closed with a
//! typed [`TimelineReadError`] and an actionable recovery hint while triggering zero writes,
//! repairs, lease renewals, or background work.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use anvil_core::{
    ActorId, ClaimId, DEFAULT_TIMELINE_LIMIT, DOMAIN_TIMELINE_CURSOR, EligibilityObservation,
    Event, EventId, MAX_TIMELINE_LIMIT, MAX_TIMELINE_RESPONSE_BYTES, PrdId, ProjectId,
    QualifiedTaskRef, TIMELINE_SCHEMA_ID, TIMELINE_SCHEMA_VERSION, TaskId, TimelineAttemptRef,
    TimelineBlockerKind, TimelineBlockerRef, TimelineCandidateRef, TimelineEvidenceKind,
    TimelineEvidenceRef, TimelineItem, TimelineItemKind, TimelineSourceId, Timestamp,
    UnknownReason, WorktreeKind, canonical_json_bytes, validate_safe_timeline_ref_id,
};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::error::StoreError;
use crate::projection;
use crate::schema::{self, BUSY_TIMEOUT_MS, SCHEMA_VERSION};
use crate::snapshot::TimelineRefView;
use crate::store::{
    EVENTS_LOG_FILENAME, MAX_EVENT_LINE_BYTES, RegularOpenMode, STATE_DB_FILENAME,
    inspect_regular_file, inspect_sqlite_files, load_project_id, open_regular_file,
    read_last_event_line,
};

const TIMELINE_REF_COLS: &str = "seq, sub_index, event_id, prd_id, task_id, claim_id, generation, \
    approved_prd_revision, item_kind, actor, recorded_at, base_sha, candidate_sha, \
    evidence_kind, evidence_id, outcome, reused_from_id, related_task_id";

/// Typed reason why a strictly read-only timeline read could not access a consistent projection (`R010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineUnavailableReason {
    /// `state.db` or `events.jsonl` does not exist yet in the target state directory.
    StateMissing,
    /// Existing v2 projection lacks the `timeline_refs` secondary index (or predates indexing for this task).
    IndexMissing,
    /// `events.jsonl` has newer events that are not yet projected into `state.db`.
    ProjectionStale,
    /// SQLite database is currently busy or exclusively locked.
    StoreBusy,
    /// `state.db` or `events.jsonl` is corrupt, divergent, or uses an unsupported schema version.
    ProjectionDamaged,
}

impl fmt::Display for TimelineUnavailableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::StateMissing => "state_missing",
            Self::IndexMissing => "index_missing",
            Self::ProjectionStale => "projection_stale",
            Self::StoreBusy => "store_busy",
            Self::ProjectionDamaged => "projection_damaged",
        };
        f.write_str(label)
    }
}

/// Typed classification for invalid or stale continuation cursors (`R003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineCursorErrorKind {
    /// Cursor syntax, base64url encoding, JSON payload, or integrity MAC is invalid.
    Malformed,
    /// Cursor schema version does not match the supported timeline version.
    VersionMismatch,
    /// Cursor was issued for a different project identifier.
    ProjectMismatch,
    /// Cursor filter binding does not match the requested scope filter.
    FilterMismatch,
    /// Cursor refers to a rewritten, replaced, or unreachable history snapshot.
    ObsoleteHistory,
}

impl fmt::Display for TimelineCursorErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Malformed => "malformed",
            Self::VersionMismatch => "version_mismatch",
            Self::ProjectMismatch => "project_mismatch",
            Self::FilterMismatch => "filter_mismatch",
            Self::ObsoleteHistory => "obsolete_history",
        };
        f.write_str(label)
    }
}

/// Typed fail-closed error returned by strictly read-only timeline reads (`R003`, `R010`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TimelineReadError {
    /// Projection is missing, unindexed, stale, busy, or damaged (zero side effects performed).
    #[error("timeline unavailable ({reason}): {detail} (hint: {recovery_hint})")]
    Unavailable {
        /// Machine-readable unavailability reason.
        reason: TimelineUnavailableReason,
        /// Safe diagnostic detail.
        detail: String,
        /// Actionable operator recovery hint.
        recovery_hint: String,
    },
    /// Caller supplied an out-of-bounds query parameter (e.g. `limit = 0`, `limit > 200`, or `generation = 0`).
    #[error("invalid timeline query field `{field}`: {detail} (hint: {recovery_hint})")]
    InvalidQuery {
        /// Query parameter name.
        field: &'static str,
        /// Validation reason.
        detail: String,
        /// Actionable recovery hint.
        recovery_hint: String,
    },
    /// First matching indivisible record exceeds the configured encoded byte budget (`R003`).
    #[error(
        "timeline entry at seq={seq}, sub_index={sub_index} ({event_id}) requires {encoded_bytes} bytes, exceeding budget {max_encoded_bytes} (hint: {recovery_hint})"
    )]
    OversizedEntry {
        /// Source event sequence number of the indivisible record.
        seq: u64,
        /// Source tie-breaker index.
        sub_index: u32,
        /// Source event ID.
        event_id: EventId,
        /// Exact encoded UTF-8 byte count required (including reserved envelope overhead).
        encoded_bytes: usize,
        /// Maximum encoded byte limit in force.
        max_encoded_bytes: usize,
        /// Actionable recovery hint.
        recovery_hint: String,
    },
    /// Requested snapshot boundary or anchor does not match the current history.
    #[error(
        "timeline snapshot at high_water_seq={high_water_seq} unavailable: {detail} (hint: {recovery_hint})"
    )]
    SnapshotNotFound {
        /// Requested snapshot high-water sequence.
        high_water_seq: u64,
        /// Diagnostic detail.
        detail: String,
        /// Actionable recovery hint.
        recovery_hint: String,
    },
    /// Continuation cursor is malformed, mismatched, tampered, or obsolete (`R003`).
    #[error("invalid timeline cursor ({kind}): {detail} (hint: {recovery_hint})")]
    InvalidCursor {
        /// Machine-readable cursor rejection reason.
        kind: TimelineCursorErrorKind,
        /// Diagnostic detail.
        detail: String,
        /// Actionable recovery hint.
        recovery_hint: String,
    },
}

impl TimelineReadError {
    /// Return the actionable recovery hint attached to this error.
    #[must_use]
    pub fn recovery_hint(&self) -> &str {
        match self {
            Self::Unavailable { recovery_hint, .. }
            | Self::InvalidQuery { recovery_hint, .. }
            | Self::OversizedEntry { recovery_hint, .. }
            | Self::SnapshotNotFound { recovery_hint, .. }
            | Self::InvalidCursor { recovery_hint, .. } => recovery_hint,
        }
    }

    /// Return the unavailability classification when this error is [`Self::Unavailable`].
    #[must_use]
    pub const fn unavailable_reason(&self) -> Option<TimelineUnavailableReason> {
        match self {
            Self::Unavailable { reason, .. } => Some(*reason),
            _ => None,
        }
    }
}

/// Stable sequence position inside a pinned timeline snapshot (`(seq, sub_index)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelinePosition {
    /// Monotonic 1-based event sequence number.
    pub seq: u64,
    /// Deterministic per-event sub-index tie-breaker (`0` default).
    pub sub_index: u32,
}

/// Scoped filter selecting one qualified task and optionally one claim generation or claim ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineScopeFilter {
    /// Owning PRD identifier (`PRD-...`), isolating tasks across PRDs that share local IDs.
    pub prd_id: PrdId,
    /// Canonical stored task identifier (`TaskId`).
    pub task_id: TaskId,
    /// Optional claim generation filter (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// Optional explicit claim identifier filter (`CLM-...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
}

/// Immutable snapshot boundary anchoring a timeline read or continuation page (`R003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineSnapshotAnchor {
    /// Project identifier owning this history.
    pub project_id: ProjectId,
    /// Genesis event ID (`seq == 1`), identifying this history lineage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_id: Option<EventId>,
    /// Inclusive high-water event sequence pinned for this read.
    pub high_water_seq: u64,
    /// Event ID recorded at `high_water_seq` (when `high_water_seq >= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_water_event_id: Option<EventId>,
}

/// Explicit reason why a bounded range scan stopped (`R003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineRangeStopReason {
    /// All matching rows up to `high_water_seq` have been returned.
    EndOfSnapshot,
    /// Stopped after reaching the configured item limit with additional matching rows remaining.
    ItemLimitReached,
    /// Stopped before adding the next item because the encoded UTF-8 byte budget was reached.
    ByteBudgetReached,
}

/// Parameters for a strictly read-only, bounded, indexed range scan over `timeline_refs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineRangeQuery {
    /// Qualified task / generation / claim scope filter.
    pub filter: TimelineScopeFilter,
    /// Optional fixed inclusive high-water sequence boundary (defaults to current consistent head).
    pub high_water_seq: Option<u64>,
    /// Optional expected `EventId` at `high_water_seq` (guarding against replaced history).
    pub expected_high_water_event_id: Option<EventId>,
    /// Optional expected genesis `EventId` at `seq == 1` (guarding against replaced history).
    pub expected_history_id: Option<EventId>,
    /// Exclusive lower bound `(seq, sub_index)` from which to resume scanning.
    pub after: Option<TimelinePosition>,
    /// Maximum items to return (`1..=MAX_TIMELINE_LIMIT`, defaults to `DEFAULT_TIMELINE_LIMIT = 50`).
    pub limit: Option<usize>,
    /// Maximum encoded UTF-8 bytes allowed (`1..=MAX_TIMELINE_RESPONSE_BYTES`, defaults to `262_144`).
    pub max_encoded_bytes: Option<usize>,
    /// Additional framing/envelope bytes reserved within `max_encoded_bytes` by callers (for example page envelopes).
    pub reserved_envelope_bytes: usize,
}

impl TimelineRangeQuery {
    /// Create a default range query scoped to `(prd_id, task_id)`.
    #[must_use]
    pub const fn for_task(prd_id: PrdId, task_id: TaskId) -> Self {
        Self {
            filter: TimelineScopeFilter {
                prd_id,
                task_id,
                generation: None,
                claim_id: None,
            },
            high_water_seq: None,
            expected_high_water_event_id: None,
            expected_history_id: None,
            after: None,
            limit: None,
            max_encoded_bytes: None,
            reserved_envelope_bytes: 0,
        }
    }

    /// Narrow this range query to a single claim generation (`>= 1`).
    #[must_use]
    pub const fn with_generation(mut self, generation: u64) -> Self {
        self.filter.generation = Some(generation);
        self
    }

    /// Narrow this range query to a single claim identifier.
    #[must_use]
    pub fn with_claim_id(mut self, claim_id: ClaimId) -> Self {
        self.filter.claim_id = Some(claim_id);
        self
    }

    /// Pin this range query to an explicit inclusive high-water sequence.
    #[must_use]
    pub const fn with_high_water_seq(mut self, high_water_seq: u64) -> Self {
        self.high_water_seq = Some(high_water_seq);
        self
    }

    /// Resume strictly after the given `(seq, sub_index)` position.
    #[must_use]
    pub const fn with_after(mut self, after: TimelinePosition) -> Self {
        self.after = Some(after);
        self
    }

    /// Override the item count limit (`1..=MAX_TIMELINE_LIMIT`).
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Override the maximum encoded byte budget (`1..=MAX_TIMELINE_RESPONSE_BYTES`).
    #[must_use]
    pub const fn with_max_encoded_bytes(mut self, max_encoded_bytes: usize) -> Self {
        self.max_encoded_bytes = Some(max_encoded_bytes);
        self
    }
}

/// Instrumentation counters proving bounded indexed reads never decode unrelated history (`T102`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineReadTelemetry {
    /// Number of indexed rows fetched from `timeline_refs` (at most `limit + 1`).
    pub indexed_rows_scanned: usize,
    /// Number of timeline items returned in this range result.
    pub items_returned: usize,
    /// Number of distinct `claims` rows fetched by primary key for returned items.
    pub claims_loaded: usize,
    /// Number of distinct `(prd_id, approved_prd_revision)` requirement sets loaded for returned items.
    pub requirement_revisions_loaded: usize,
    /// Number of unrelated task payloads decoded (always `0` on scoped indexed reads).
    pub unrelated_task_payloads_decoded: usize,
    /// Whether a full project snapshot was constructed (always `false` on scoped indexed reads).
    pub project_snapshot_constructed: bool,
    /// Exact encoded UTF-8 byte length of the serialized `items` JSON array.
    pub items_encoded_bytes: usize,
}

/// Output of a bounded, read-only, indexed range scan over native timeline history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineRangeResult {
    /// Immutable snapshot anchor pinned for this read.
    pub snapshot: TimelineSnapshotAnchor,
    /// Scope filter evaluated by this read.
    pub filter: TimelineScopeFilter,
    /// Ordered native timeline items within the item count and encoded byte limits.
    pub items: Vec<TimelineItem>,
    /// Position of the final returned item, if any.
    pub last_position: Option<TimelinePosition>,
    /// `true` when at least one additional matching item exists at or below `snapshot.high_water_seq`.
    pub has_more: bool,
    /// Exact reason why the range scan stopped.
    pub stop_reason: TimelineRangeStopReason,
    /// Execution instrumentation counters for audit and testing.
    pub telemetry: TimelineReadTelemetry,
}

/// Minimal header deserialized from boundary lines of `events.jsonl` without decoding any task payload.
#[derive(Debug, Deserialize)]
struct EventBoundaryHeader {
    seq: u64,
    id: EventId,
    #[serde(default)]
    parent_id: Option<EventId>,
}

/// Compact claim metadata fetched strictly by `claim_id` PK for returned timeline items.
#[derive(Debug, Clone)]
struct ClaimLookup {
    claim_id: ClaimId,
    generation: u64,
    holder: ActorId,
    harness_name: Option<String>,
    session_tag: Option<String>,
    worktree_kind: Option<WorktreeKind>,
    branch: Option<String>,
}

/// RAII guard for a SQLite `SAVEPOINT` on a read-only `&Connection` so both standalone
/// `ReadOnlyStore::open` and transaction-scoped `ReadOnlyStore::open_consistent_read`
/// observe one atomic MVCC snapshot without mutating the database.
struct ReadonlySavepoint<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> ReadonlySavepoint<'a> {
    fn enter(conn: &'a Connection) -> Result<Self, TimelineReadError> {
        conn.execute_batch("SAVEPOINT anvil_timeline_read;")
            .map_err(|err| map_sqlite_error(err, "failed to pin read-only timeline snapshot"))?;
        Ok(Self { conn, active: true })
    }

    fn release(mut self) -> Result<(), TimelineReadError> {
        if self.active {
            self.active = false;
            self.conn
                .execute_batch("RELEASE SAVEPOINT anvil_timeline_read;")
                .map_err(|err| {
                    map_sqlite_error(err, "failed to release read-only timeline snapshot")
                })?;
        }
        Ok(())
    }
}

impl Drop for ReadonlySavepoint<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Err(_err) = self
                .conn
                .execute_batch("RELEASE SAVEPOINT anvil_timeline_read;")
            {}
        }
    }
}

/// Open `state_dir` strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`)
/// and execute a bounded, indexed timeline range query with the default SQLite busy timeout.
///
/// Never creates files, repairs projections, acquires `state.lock`, renews leases, consumes
/// notices, or spawns background work (`R010`).
pub fn read_timeline_range_readonly(
    state_dir: impl AsRef<Path>,
    query: &TimelineRangeQuery,
) -> Result<TimelineRangeResult, TimelineReadError> {
    read_timeline_range_readonly_with_timeout(
        state_dir,
        query,
        Duration::from_millis(u64::from(BUSY_TIMEOUT_MS)),
    )
}

/// Open `state_dir` strictly read-only with an explicit SQLite `busy_timeout` and execute a
/// bounded, indexed timeline range query (`R010`).
pub fn read_timeline_range_readonly_with_timeout(
    state_dir: impl AsRef<Path>,
    query: &TimelineRangeQuery,
    busy_timeout: Duration,
) -> Result<TimelineRangeResult, TimelineReadError> {
    let dir = state_dir.as_ref();
    crate::prd_store::validate_native_state_path(dir).map_err(|err| {
        TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("invalid state directory path: {err}"),
            recovery_hint: "Verify the Anvil state directory path and retry.".to_owned(),
        }
    })?;

    let events_path = dir.join(EVENTS_LOG_FILENAME);
    let db_path = dir.join(STATE_DB_FILENAME);

    let events_exists = inspect_regular_file(&events_path)
        .map_err(|err| map_store_error_to_unavailable(err, "inspect events.jsonl"))?;
    let db_exists = inspect_sqlite_files(&db_path)
        .map_err(|err| map_store_error_to_unavailable(err, "inspect state.db"))?;
    if !events_exists || !db_exists {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::StateMissing,
            detail: format!(
                "required state files missing in {} (events.jsonl={}, state.db={})",
                dir.display(),
                events_exists,
                db_exists
            ),
            recovery_hint: "Initialize or point to a valid Anvil state directory before reading timeline history.".to_owned(),
        });
    }

    let conn = open_readonly_timeline_connection(&db_path, busy_timeout)?;
    read_timeline_range_on_conn(&events_path, &conn, query)
}

/// Open `db_path` strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`)
/// with a bounded `busy_timeout`, verifying v2 schema version and required core tables without
/// creating files or mutating state.
pub(crate) fn open_readonly_timeline_connection(
    db_path: &Path,
    busy_timeout: Duration,
) -> Result<Connection, TimelineReadError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags)
        .map_err(|err| map_sqlite_error(err, "open state.db read-only"))?;
    conn.busy_timeout(busy_timeout)
        .map_err(|err| map_sqlite_error(err, "configure SQLite busy_timeout"))?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|err| map_sqlite_error(err, "enable PRAGMA foreign_keys"))?;
    conn.pragma_update(None, "query_only", "ON")
        .map_err(|err| map_sqlite_error(err, "enable PRAGMA query_only"))?;

    let deadline = Instant::now() + busy_timeout;
    loop {
        let check: Result<(), StoreError> = (|| {
            let version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
            if version != SCHEMA_VERSION {
                return Err(StoreError::UnsupportedSchemaVersion {
                    found: version,
                    expected: SCHEMA_VERSION,
                });
            }
            schema::verify_required_tables_readonly(&conn)?;
            Ok(())
        })();

        match check {
            Ok(()) => return Ok(conn),
            Err(StoreError::Sqlite(ref err))
                if is_sqlite_busy(err) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => {
                return Err(map_store_error_to_unavailable(
                    err,
                    "validate read-only SQLite v2 schema",
                ));
            }
        }
    }
}

/// Execute a bounded, indexed timeline range query against an already-open read-only SQLite
/// connection and its sibling `events.jsonl` path (`T102`).
pub(crate) fn read_timeline_range_on_conn(
    events_path: &Path,
    conn: &Connection,
    query: &TimelineRangeQuery,
) -> Result<TimelineRangeResult, TimelineReadError> {
    let (limit, max_encoded_bytes) = validate_range_query(query)?;

    // Pin one atomic SQLite MVCC read snapshot before comparing with `events.jsonl` boundaries.
    let savepoint = ReadonlySavepoint::enter(conn)?;

    // Verify `timeline_refs` secondary index exists and is populated before scanning.
    ensure_timeline_index_available(conn, &query.filter)?;

    // Verify O(1) log-boundary vs projection parity (reads ONLY line 1 and final line of
    // `events.jsonl` — zero unrelated task payloads decoded).
    let (db_head_seq, db_head_event_id, history_id) =
        verify_readonly_projection_parity(events_path, conn)?;

    let project_id = load_project_id(conn)
        .map_err(|err| map_store_error_to_unavailable(err, "load meta.project_id"))?;

    // Resolve and validate snapshot high-water boundary & history lineage guards.
    if let Some(ref expected_hist) = query.expected_history_id
        && history_id.as_ref() != Some(expected_hist)
    {
        return Err(TimelineReadError::SnapshotNotFound {
            high_water_seq: query.high_water_seq.unwrap_or(db_head_seq),
            detail: format!(
                "history lineage changed: expected genesis {}, observed {:?}",
                expected_hist, history_id
            ),
            recovery_hint:
                "Restart the timeline query from the beginning without the old snapshot anchor."
                    .to_owned(),
        });
    }

    let high_water_seq = match query.high_water_seq {
        Some(requested) => {
            if requested > db_head_seq {
                return Err(TimelineReadError::SnapshotNotFound {
                    high_water_seq: requested,
                    detail: format!(
                        "requested high_water_seq {requested} exceeds consistent store head {db_head_seq}"
                    ),
                    recovery_hint:
                        "Restart the timeline query without a stale high-water sequence.".to_owned(),
                });
            }
            requested
        }
        None => db_head_seq,
    };

    let high_water_event_id = if high_water_seq == 0 {
        None
    } else if high_water_seq == db_head_seq {
        db_head_event_id
    } else {
        load_event_id_at_seq(conn, high_water_seq)?
    };

    if let Some(ref expected_hw) = query.expected_high_water_event_id
        && high_water_event_id.as_ref() != Some(expected_hw)
    {
        return Err(TimelineReadError::SnapshotNotFound {
            high_water_seq,
            detail: format!(
                "snapshot anchor at seq={high_water_seq} changed: expected {}, observed {:?}",
                expected_hw, high_water_event_id
            ),
            recovery_hint: "Restart the timeline query from a fresh snapshot.".to_owned(),
        });
    }

    let snapshot = TimelineSnapshotAnchor {
        project_id: project_id.clone(),
        history_id,
        high_water_seq,
        high_water_event_id,
    };

    // Fetch at most `limit + 1` indexed rows strictly within `(filter, after, high_water_seq)`.
    let fetch_limit = limit.saturating_add(1);
    let mut rows = fetch_indexed_timeline_refs(
        conn,
        &query.filter,
        high_water_seq,
        query.after,
        fetch_limit,
    )?;
    let indexed_rows_scanned = rows.len();

    let fetched_more_than_limit = rows.len() > limit;
    if fetched_more_than_limit {
        rows.truncate(limit);
    }

    // Hydrate compact claim and revision-locked requirement metadata strictly for the candidate rows.
    let claims_map = load_claims_for_refs(conn, &rows)?;
    let reqs_map = load_requirements_for_refs(conn, &rows)?;
    let claims_loaded = claims_map.len();
    let requirement_revisions_loaded = reqs_map.len();

    // Release the SQLite read snapshot promptly once all indexed reads finish.
    savepoint.release()?;

    // Materialize `TimelineItem`s and enforce the exact UTF-8 JSON encoded byte budget (`R003`).
    let mut items = Vec::with_capacity(rows.len());
    let mut items_encoded_bytes: usize = 2; // `[]`
    let mut hit_byte_budget = false;

    for row in rows {
        let item = build_timeline_item(&project_id, &row, &claims_map, &reqs_map)?;
        let item_json_len = serde_json::to_vec(&item)
            .map_err(|err| TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::ProjectionDamaged,
                detail: format!(
                    "failed to encode timeline item at seq={}, sub_index={}: {err}",
                    row.seq, row.sub_index
                ),
                recovery_hint: "Inspect projection integrity with `anvil-rs doctor`.".to_owned(),
            })?
            .len();

        let separator_bytes = usize::from(!items.is_empty());
        let candidate_items_bytes = items_encoded_bytes
            .saturating_add(separator_bytes)
            .saturating_add(item_json_len);
        let total_encoded_bytes = query
            .reserved_envelope_bytes
            .saturating_add(candidate_items_bytes);

        if total_encoded_bytes > max_encoded_bytes {
            if items.is_empty() {
                return Err(TimelineReadError::OversizedEntry {
                    seq: row.seq,
                    sub_index: row.sub_index,
                    event_id: row.event_id,
                    encoded_bytes: total_encoded_bytes,
                    max_encoded_bytes,
                    recovery_hint: format!(
                        "Increase `max_encoded_bytes` to at least {total_encoded_bytes} (up to {MAX_TIMELINE_RESPONSE_BYTES}) or inspect the single entry directly."
                    ),
                });
            }
            hit_byte_budget = true;
            break;
        }

        items_encoded_bytes = candidate_items_bytes;
        items.push(item);
    }

    let (has_more, stop_reason) = if hit_byte_budget {
        (true, TimelineRangeStopReason::ByteBudgetReached)
    } else if fetched_more_than_limit {
        (true, TimelineRangeStopReason::ItemLimitReached)
    } else {
        (false, TimelineRangeStopReason::EndOfSnapshot)
    };

    let last_position = items.last().map(|item| TimelinePosition {
        seq: item.source.seq,
        sub_index: item.source.sub_index,
    });

    let telemetry = TimelineReadTelemetry {
        indexed_rows_scanned,
        items_returned: items.len(),
        claims_loaded,
        requirement_revisions_loaded,
        unrelated_task_payloads_decoded: 0,
        project_snapshot_constructed: false,
        items_encoded_bytes,
    };

    Ok(TimelineRangeResult {
        snapshot,
        filter: query.filter.clone(),
        items,
        last_position,
        has_more,
        stop_reason,
        telemetry,
    })
}

fn validate_range_query(query: &TimelineRangeQuery) -> Result<(usize, usize), TimelineReadError> {
    if let Some(generation) = query.filter.generation
        && generation == 0
    {
        return Err(TimelineReadError::InvalidQuery {
            field: "generation",
            detail: "claim generation must be >= 1".to_owned(),
            recovery_hint: "Pass a 1-based claim generation (for example `generation = 1`)."
                .to_owned(),
        });
    }

    let limit = query.limit.unwrap_or(DEFAULT_TIMELINE_LIMIT);
    if limit == 0 || limit > MAX_TIMELINE_LIMIT {
        return Err(TimelineReadError::InvalidQuery {
            field: "limit",
            detail: format!(
                "requested limit {limit} is outside permitted range 1..={MAX_TIMELINE_LIMIT}"
            ),
            recovery_hint: format!(
                "Specify a timeline limit between 1 and {MAX_TIMELINE_LIMIT} (default {DEFAULT_TIMELINE_LIMIT})."
            ),
        });
    }

    let max_encoded_bytes = query
        .max_encoded_bytes
        .unwrap_or(MAX_TIMELINE_RESPONSE_BYTES);
    if max_encoded_bytes == 0 || max_encoded_bytes > MAX_TIMELINE_RESPONSE_BYTES {
        return Err(TimelineReadError::InvalidQuery {
            field: "max_encoded_bytes",
            detail: format!(
                "requested max_encoded_bytes {max_encoded_bytes} is outside permitted range 1..={MAX_TIMELINE_RESPONSE_BYTES}"
            ),
            recovery_hint: format!(
                "Specify `max_encoded_bytes` between 1 and {MAX_TIMELINE_RESPONSE_BYTES}."
            ),
        });
    }

    if query.reserved_envelope_bytes >= max_encoded_bytes {
        return Err(TimelineReadError::InvalidQuery {
            field: "max_encoded_bytes",
            detail: format!(
                "max_encoded_bytes ({max_encoded_bytes}) is too small for response envelope overhead ({} bytes)",
                query.reserved_envelope_bytes
            ),
            recovery_hint: format!(
                "Increase `max_encoded_bytes` above {} bytes (up to {MAX_TIMELINE_RESPONSE_BYTES}).",
                query.reserved_envelope_bytes
            ),
        });
    }

    Ok((limit, max_encoded_bytes))
}

fn ensure_timeline_index_available(
    conn: &Connection,
    filter: &TimelineScopeFilter,
) -> Result<(), TimelineReadError> {
    let has_table = projection::table_exists(conn, "timeline_refs")
        .map_err(|err| map_store_error_to_unavailable(err, "check timeline_refs table"))?;
    if !has_table {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::IndexMissing,
            detail: "SQLite projection predates the `timeline_refs` secondary index".to_owned(),
            recovery_hint: "Rebuild the local SQLite projection from `events.jsonl` (for example via `anvil-rs doctor --repair`) to populate the timeline index.".to_owned(),
        });
    }

    // Detect an empty index on a populated legacy projection without scanning all rows.
    let has_any_task: i64 = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM tasks LIMIT 1)", [], |row| {
            row.get(0)
        })
        .map_err(|err| map_sqlite_error(err, "check whether tasks table is populated"))?;
    if has_any_task != 0 {
        let has_any_ref: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM timeline_refs LIMIT 1)",
                [],
                |row| row.get(0),
            )
            .map_err(|err| map_sqlite_error(err, "check whether timeline_refs is populated"))?;
        if has_any_ref == 0 {
            return Err(TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::IndexMissing,
                detail: "SQLite projection has tasks but `timeline_refs` is empty (unindexed legacy projection)".to_owned(),
                recovery_hint: "Rebuild the SQLite projection from `events.jsonl` to backfill `timeline_refs`.".to_owned(),
            });
        }

        // Also detect a partially upgraded projection where the requested task predates indexing.
        let task_exists: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tasks WHERE task_id = ?1 AND prd_id = ?2)",
                params![filter.task_id.as_str(), filter.prd_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|err| map_sqlite_error(err, "check scoped task existence"))?;
        if task_exists != 0 {
            let has_task_ref: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM timeline_refs WHERE prd_id = ?1 AND task_id = ?2 LIMIT 1)",
                    params![filter.prd_id.as_str(), filter.task_id.as_str()],
                    |row| row.get(0),
                )
                .map_err(|err| map_sqlite_error(err, "check scoped task index coverage"))?;
            if has_task_ref == 0 {
                return Err(TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::IndexMissing,
                    detail: format!(
                        "task {} in {} exists in `tasks` but has no entries in `timeline_refs`",
                        filter.task_id, filter.prd_id
                    ),
                    recovery_hint: "Rebuild the SQLite projection from `events.jsonl` to backfill historical timeline references.".to_owned(),
                });
            }
        }
    }

    Ok(())
}

/// Verify O(1) parity between SQLite `meta`/`events_index` and the first/last lines of
/// `events.jsonl` without decoding any unrelated task payloads.
fn verify_readonly_projection_parity(
    events_path: &Path,
    conn: &Connection,
) -> Result<(u64, Option<EventId>, Option<EventId>), TimelineReadError> {
    let (db_seq, db_event_id) = projection::load_head(conn)
        .map_err(|err| map_store_error_to_unavailable(err, "load state.db meta head"))?;
    let (idx_seq, idx_event_id) = projection::load_events_index_head(conn)
        .map_err(|err| map_store_error_to_unavailable(err, "load events_index head"))?;

    if (db_seq == 0) != db_event_id.is_none() || idx_seq != db_seq || idx_event_id != db_event_id {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!(
                "state.db meta head (seq={db_seq}, id={db_event_id:?}) disagrees with events_index head (seq={idx_seq}, id={idx_event_id:?})"
            ),
            recovery_hint: "Run `anvil-rs doctor` to inspect projection integrity and rebuild from `events.jsonl`.".to_owned(),
        });
    }

    let boundaries = read_log_boundary_headers(events_path)?;
    match boundaries {
        None => {
            if db_seq == 0 && db_event_id.is_none() {
                Ok((0, None, None))
            } else {
                Err(TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::ProjectionDamaged,
                    detail: format!(
                        "events.jsonl is empty while state.db reports head seq={db_seq}"
                    ),
                    recovery_hint:
                        "Inspect `events.jsonl` and restore or rebuild state via `anvil-rs doctor`."
                            .to_owned(),
                })
            }
        }
        Some((first, last)) => {
            if last.seq > db_seq {
                return Err(TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::ProjectionStale,
                    detail: format!(
                        "events.jsonl head (seq={}) is ahead of state.db projection (seq={db_seq})",
                        last.seq
                    ),
                    recovery_hint: "Wait for the active writer to finish or run a writable catch-up / `anvil-rs doctor --repair` before re-reading.".to_owned(),
                });
            }
            if last.seq < db_seq {
                return Err(TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::ProjectionDamaged,
                    detail: format!(
                        "events.jsonl head (seq={}) is behind state.db projection (seq={db_seq})",
                        last.seq
                    ),
                    recovery_hint: "Inspect state directory consistency with `anvil-rs doctor`."
                        .to_owned(),
                });
            }
            if db_event_id.as_ref() != Some(&last.id) {
                return Err(TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::ProjectionDamaged,
                    detail: format!(
                        "events.jsonl tail EventId ({}) disagrees with state.db head ({db_event_id:?})",
                        last.id
                    ),
                    recovery_hint: "Rebuild the SQLite projection from `events.jsonl` via `anvil-rs doctor --repair`.".to_owned(),
                });
            }

            let db_genesis = load_event_id_at_seq(conn, 1)?;
            if db_genesis.as_ref() != Some(&first.id) {
                return Err(TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::ProjectionDamaged,
                    detail: format!(
                        "events.jsonl genesis EventId ({}) disagrees with state.db seq=1 ({db_genesis:?})",
                        first.id
                    ),
                    recovery_hint: "Rebuild the SQLite projection from `events.jsonl` via `anvil-rs doctor --repair`.".to_owned(),
                });
            }

            Ok((db_seq, db_event_id, Some(first.id)))
        }
    }
}

/// Read and verify ONLY line 1 and the final line of `events.jsonl` in O(1) bounded I/O,
/// validating canonical `EventId` digests without decoding any unrelated task payloads.
fn read_log_boundary_headers(
    events_path: &Path,
) -> Result<Option<(EventBoundaryHeader, EventBoundaryHeader)>, TimelineReadError> {
    let first_line = read_first_event_line(events_path)?;
    let Some(first_raw) = first_line else {
        return Ok(None);
    };

    let last_raw = read_last_event_line(events_path)
        .map_err(|err| map_store_error_to_unavailable(err, "read events.jsonl tail line"))?
        .ok_or_else(|| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: "events.jsonl became empty while reading boundary lines".to_owned(),
            recovery_hint: "Inspect `events.jsonl` and retry.".to_owned(),
        })?;

    let first = verify_boundary_line(&first_raw, true)?;
    let last = verify_boundary_line(&last_raw, false)?;
    if first.seq == last.seq && first.id != last.id {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: "events.jsonl first and last lines disagree on single-event EventId".to_owned(),
            recovery_hint: "Inspect `events.jsonl` for corruption with `anvil-rs doctor`."
                .to_owned(),
        });
    }
    Ok(Some((first, last)))
}

fn read_first_event_line(events_path: &Path) -> Result<Option<String>, TimelineReadError> {
    let (file, _) = open_regular_file(events_path, RegularOpenMode::ReadOnly)
        .map_err(|err| map_store_error_to_unavailable(err, "open events.jsonl read-only"))?;
    let len = file
        .metadata()
        .map_err(|err| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("failed to stat events.jsonl: {err}"),
            recovery_hint: "Inspect filesystem permissions and `events.jsonl` health.".to_owned(),
        })?
        .len();
    if len == 0 {
        return Ok(None);
    }

    let max_bytes = u64::try_from(MAX_EVENT_LINE_BYTES).unwrap_or(u64::MAX);
    let mut reader = BufReader::new(file.take(max_bytes.saturating_add(1)));
    let mut buf = Vec::new();
    let read_len =
        reader
            .read_until(b'\n', &mut buf)
            .map_err(|err| TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::ProjectionDamaged,
                detail: format!("failed to read genesis line from events.jsonl: {err}"),
                recovery_hint: "Inspect `events.jsonl` with `anvil-rs doctor`.".to_owned(),
            })?;
    if read_len == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_EVENT_LINE_BYTES || buf.last() != Some(&b'\n') {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!(
                "events.jsonl genesis line is unterminated or exceeds {MAX_EVENT_LINE_BYTES} bytes"
            ),
            recovery_hint: "Inspect `events.jsonl` with `anvil-rs doctor`.".to_owned(),
        });
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    let line = String::from_utf8(buf).map_err(|err| TimelineReadError::Unavailable {
        reason: TimelineUnavailableReason::ProjectionDamaged,
        detail: format!("events.jsonl genesis line is not valid UTF-8: {err}"),
        recovery_hint: "Inspect `events.jsonl` with `anvil-rs doctor`.".to_owned(),
    })?;
    Ok(Some(line))
}

fn verify_boundary_line(
    line: &str,
    expect_genesis: bool,
) -> Result<EventBoundaryHeader, TimelineReadError> {
    let header: EventBoundaryHeader =
        serde_json::from_str(line).map_err(|err| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("malformed boundary event JSON in events.jsonl: {err}"),
            recovery_hint: "Inspect `events.jsonl` corruption with `anvil-rs doctor`.".to_owned(),
        })?;
    if header.seq == 0 {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: "boundary event has invalid seq 0".to_owned(),
            recovery_hint: "Inspect `events.jsonl` corruption with `anvil-rs doctor`.".to_owned(),
        });
    }
    if expect_genesis && header.seq != 1 {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!(
                "events.jsonl genesis line has seq {}, expected 1",
                header.seq
            ),
            recovery_hint: "Inspect `events.jsonl` corruption with `anvil-rs doctor`.".to_owned(),
        });
    }
    if (header.seq == 1) != header.parent_id.is_none() {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!(
                "boundary event seq={} has invalid parent_id linkage ({:?})",
                header.seq, header.parent_id
            ),
            recovery_hint: "Inspect `events.jsonl` hash chain with `anvil-rs doctor`.".to_owned(),
        });
    }
    let recomputed =
        Event::compute_id_from_stored_json(line).map_err(|err| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("failed to verify boundary EventId digest: {err}"),
            recovery_hint: "Inspect `events.jsonl` integrity with `anvil-rs doctor`.".to_owned(),
        })?;
    if recomputed != header.id {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!(
                "boundary EventId digest mismatch at seq={}: expected {}, got {}",
                header.seq, recomputed, header.id
            ),
            recovery_hint: "Inspect `events.jsonl` integrity with `anvil-rs doctor`.".to_owned(),
        });
    }
    Ok(header)
}

fn load_event_id_at_seq(conn: &Connection, seq: u64) -> Result<Option<EventId>, TimelineReadError> {
    let seq_i = i64::try_from(seq).map_err(|err| TimelineReadError::InvalidQuery {
        field: "high_water_seq",
        detail: format!("high_water_seq {seq} overflows SQLite INTEGER: {err}"),
        recovery_hint: "Provide a valid sequence number within range.".to_owned(),
    })?;
    let raw: Option<String> = conn
        .query_row(
            "SELECT event_id FROM events_index WHERE seq = ?1",
            params![seq_i],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| map_sqlite_error(err, "query events_index anchor"))?;
    raw.map(|id| {
        EventId::new(id).map_err(|err| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("invalid EventId in events_index at seq={seq}: {err}"),
            recovery_hint: "Rebuild the SQLite projection via `anvil-rs doctor --repair`."
                .to_owned(),
        })
    })
    .transpose()
}

fn fetch_indexed_timeline_refs(
    conn: &Connection,
    filter: &TimelineScopeFilter,
    high_water_seq: u64,
    after: Option<TimelinePosition>,
    fetch_limit: usize,
) -> Result<Vec<TimelineRefView>, TimelineReadError> {
    let hw_i = i64::try_from(high_water_seq).map_err(|err| TimelineReadError::InvalidQuery {
        field: "high_water_seq",
        detail: format!("high_water_seq {high_water_seq} overflows SQLite INTEGER: {err}"),
        recovery_hint: "Provide a valid high-water sequence.".to_owned(),
    })?;
    let limit_i = i64::try_from(fetch_limit).unwrap_or(i64::MAX);
    let (after_seq_i, after_sub_i) = match after {
        Some(pos) => (
            i64::try_from(pos.seq).map_err(|err| TimelineReadError::InvalidQuery {
                field: "after.seq",
                detail: format!("after.seq {} overflows SQLite INTEGER: {err}", pos.seq),
                recovery_hint: "Restart the query from a valid cursor.".to_owned(),
            })?,
            i64::from(pos.sub_index),
        ),
        None => (0i64, -1i64),
    };

    let mut out = Vec::new();
    match (&filter.claim_id, filter.generation) {
        (Some(claim_id), Some(generation)) => {
            let gen_i =
                i64::try_from(generation).map_err(|err| TimelineReadError::InvalidQuery {
                    field: "generation",
                    detail: format!("generation {generation} overflows SQLite INTEGER: {err}"),
                    recovery_hint: "Provide a valid claim generation.".to_owned(),
                })?;
            let sql = format!(
                "SELECT {TIMELINE_REF_COLS}
                 FROM timeline_refs
                 WHERE claim_id = ?1
                   AND prd_id = ?2
                   AND task_id = ?3
                   AND generation = ?4
                   AND seq <= ?5
                   AND (seq, sub_index) > (?6, ?7)
                 ORDER BY seq ASC, sub_index ASC
                 LIMIT ?8"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|err| map_sqlite_error(err, "prepare claim+gen timeline query"))?;
            let rows = stmt
                .query_map(
                    params![
                        claim_id.as_str(),
                        filter.prd_id.as_str(),
                        filter.task_id.as_str(),
                        gen_i,
                        hw_i,
                        after_seq_i,
                        after_sub_i,
                        limit_i,
                    ],
                    parse_timeline_ref_row,
                )
                .map_err(|err| map_sqlite_error(err, "execute claim+gen timeline query"))?;
            for row in rows {
                let parsed = row
                    .map_err(|err| map_sqlite_error(err, "read timeline_refs row"))?
                    .map_err(|err| {
                        map_store_error_to_unavailable(err, "decode timeline_refs row")
                    })?;
                out.push(parsed);
            }
        }
        (Some(claim_id), None) => {
            let sql = format!(
                "SELECT {TIMELINE_REF_COLS}
                 FROM timeline_refs
                 WHERE claim_id = ?1
                   AND prd_id = ?2
                   AND task_id = ?3
                   AND seq <= ?4
                   AND (seq, sub_index) > (?5, ?6)
                 ORDER BY seq ASC, sub_index ASC
                 LIMIT ?7"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|err| map_sqlite_error(err, "prepare claim timeline query"))?;
            let rows = stmt
                .query_map(
                    params![
                        claim_id.as_str(),
                        filter.prd_id.as_str(),
                        filter.task_id.as_str(),
                        hw_i,
                        after_seq_i,
                        after_sub_i,
                        limit_i,
                    ],
                    parse_timeline_ref_row,
                )
                .map_err(|err| map_sqlite_error(err, "execute claim timeline query"))?;
            for row in rows {
                let parsed = row
                    .map_err(|err| map_sqlite_error(err, "read timeline_refs row"))?
                    .map_err(|err| {
                        map_store_error_to_unavailable(err, "decode timeline_refs row")
                    })?;
                out.push(parsed);
            }
        }
        (None, Some(generation)) => {
            let gen_i =
                i64::try_from(generation).map_err(|err| TimelineReadError::InvalidQuery {
                    field: "generation",
                    detail: format!("generation {generation} overflows SQLite INTEGER: {err}"),
                    recovery_hint: "Provide a valid claim generation.".to_owned(),
                })?;
            let sql = format!(
                "SELECT {TIMELINE_REF_COLS}
                 FROM timeline_refs
                 WHERE prd_id = ?1
                   AND task_id = ?2
                   AND generation = ?3
                   AND seq <= ?4
                   AND (seq, sub_index) > (?5, ?6)
                 ORDER BY seq ASC, sub_index ASC
                 LIMIT ?7"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|err| map_sqlite_error(err, "prepare generation timeline query"))?;
            let rows = stmt
                .query_map(
                    params![
                        filter.prd_id.as_str(),
                        filter.task_id.as_str(),
                        gen_i,
                        hw_i,
                        after_seq_i,
                        after_sub_i,
                        limit_i,
                    ],
                    parse_timeline_ref_row,
                )
                .map_err(|err| map_sqlite_error(err, "execute generation timeline query"))?;
            for row in rows {
                let parsed = row
                    .map_err(|err| map_sqlite_error(err, "read timeline_refs row"))?
                    .map_err(|err| {
                        map_store_error_to_unavailable(err, "decode timeline_refs row")
                    })?;
                out.push(parsed);
            }
        }
        (None, None) => {
            let sql = format!(
                "SELECT {TIMELINE_REF_COLS}
                 FROM timeline_refs
                 WHERE prd_id = ?1
                   AND task_id = ?2
                   AND seq <= ?3
                   AND (seq, sub_index) > (?4, ?5)
                 ORDER BY seq ASC, sub_index ASC
                 LIMIT ?6"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|err| map_sqlite_error(err, "prepare task timeline query"))?;
            let rows = stmt
                .query_map(
                    params![
                        filter.prd_id.as_str(),
                        filter.task_id.as_str(),
                        hw_i,
                        after_seq_i,
                        after_sub_i,
                        limit_i,
                    ],
                    parse_timeline_ref_row,
                )
                .map_err(|err| map_sqlite_error(err, "execute task timeline query"))?;
            for row in rows {
                let parsed = row
                    .map_err(|err| map_sqlite_error(err, "read timeline_refs row"))?
                    .map_err(|err| {
                        map_store_error_to_unavailable(err, "decode timeline_refs row")
                    })?;
                out.push(parsed);
            }
        }
    }

    Ok(out)
}

fn parse_timeline_ref_row(row: &Row<'_>) -> rusqlite::Result<Result<TimelineRefView, StoreError>> {
    let seq_i: i64 = row.get(0)?;
    let sub_i: i64 = row.get(1)?;
    let event_id_raw: String = row.get(2)?;
    let prd_id_raw: String = row.get(3)?;
    let task_id_raw: String = row.get(4)?;
    let claim_id_raw: Option<String> = row.get(5)?;
    let gen_i: Option<i64> = row.get(6)?;
    let rev_i: Option<i64> = row.get(7)?;
    let item_kind_raw: String = row.get(8)?;
    let actor_raw: String = row.get(9)?;
    let ts_raw: String = row.get(10)?;
    let base_sha: Option<String> = row.get(11)?;
    let candidate_sha: Option<String> = row.get(12)?;
    let evidence_kind_raw: Option<String> = row.get(13)?;
    let evidence_id: Option<String> = row.get(14)?;
    let outcome: Option<String> = row.get(15)?;
    let reused_from_id: Option<String> = row.get(16)?;
    let related_task_raw: Option<String> = row.get(17)?;

    let parsed = (|| -> Result<TimelineRefView, StoreError> {
        let seq = u64::try_from(seq_i).map_err(|err| {
            StoreError::InvalidSchema(format!("invalid timeline_refs.seq: {err}"))
        })?;
        let sub_index = u32::try_from(sub_i).map_err(|err| {
            StoreError::InvalidSchema(format!("invalid timeline_refs.sub_index: {err}"))
        })?;
        let generation = gen_i
            .map(|g| {
                u64::try_from(g).map_err(|err| {
                    StoreError::InvalidSchema(format!("invalid timeline_refs.generation: {err}"))
                })
            })
            .transpose()?;
        let approved_prd_revision = rev_i
            .map(|r| {
                u64::try_from(r).map_err(|err| {
                    StoreError::InvalidSchema(format!(
                        "invalid timeline_refs.approved_prd_revision: {err}"
                    ))
                })
            })
            .transpose()?;
        let item_kind = TimelineItemKind::parse_str(&item_kind_raw).ok_or_else(|| {
            StoreError::InvalidSchema(format!(
                "unknown timeline_refs.item_kind: {item_kind_raw:?}"
            ))
        })?;
        let evidence_kind = evidence_kind_raw
            .map(|raw| {
                TimelineEvidenceKind::parse_str(&raw).ok_or_else(|| {
                    StoreError::InvalidSchema(format!(
                        "unknown timeline_refs.evidence_kind: {raw:?}"
                    ))
                })
            })
            .transpose()?;
        Ok(TimelineRefView {
            seq,
            sub_index,
            event_id: EventId::new(event_id_raw)?,
            prd_id: PrdId::new(prd_id_raw)?,
            task_id: TaskId::new(task_id_raw)?,
            claim_id: claim_id_raw.map(ClaimId::new).transpose()?,
            generation,
            approved_prd_revision,
            item_kind,
            actor: ActorId::new(actor_raw)?,
            recorded_at: Timestamp::parse_rfc3339_z(&ts_raw)?,
            base_sha,
            candidate_sha,
            evidence_kind,
            evidence_id,
            outcome,
            reused_from_id,
            related_task_id: related_task_raw.map(TaskId::new).transpose()?,
        })
    })();
    Ok(parsed)
}

fn load_claims_for_refs(
    conn: &Connection,
    refs: &[TimelineRefView],
) -> Result<BTreeMap<ClaimId, ClaimLookup>, TimelineReadError> {
    let mut distinct_ids = BTreeSet::new();
    for entry in refs {
        if let Some(ref cid) = entry.claim_id {
            distinct_ids.insert(cid.clone());
        }
    }
    if distinct_ids.is_empty() {
        return Ok(BTreeMap::new());
    }

    let claim_cols = schema::table_column_names(conn, "claims")
        .map_err(|err| map_store_error_to_unavailable(err, "inspect claims columns"))?;
    let branch_expr = if claim_cols.contains("branch") {
        "branch"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT claim_id, generation, holder, harness_name, session_tag, worktree_kind, {branch_expr}
         FROM claims
         WHERE claim_id = ?1"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| map_sqlite_error(err, "prepare claim lookup by PK"))?;

    let mut out = BTreeMap::new();
    for cid in distinct_ids {
        let row_opt = stmt
            .query_row(params![cid.as_str()], |row| {
                let claim_id_raw: String = row.get(0)?;
                let gen_i: i64 = row.get(1)?;
                let holder_raw: String = row.get(2)?;
                let harness_name: Option<String> = row.get(3)?;
                let session_tag: Option<String> = row.get(4)?;
                let worktree_kind_raw: Option<String> = row.get(5)?;
                let branch: Option<String> = row.get(6)?;
                Ok((
                    claim_id_raw,
                    gen_i,
                    holder_raw,
                    harness_name,
                    session_tag,
                    worktree_kind_raw,
                    branch,
                ))
            })
            .optional()
            .map_err(|err| map_sqlite_error(err, "query claim by PK"))?;

        if let Some((
            claim_id_raw,
            gen_i,
            holder_raw,
            harness_name,
            session_tag,
            worktree_kind_raw,
            branch,
        )) = row_opt
        {
            let claim_id =
                ClaimId::new(claim_id_raw).map_err(|err| TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::ProjectionDamaged,
                    detail: format!("invalid claim_id in claims table: {err}"),
                    recovery_hint: "Rebuild the SQLite projection via `anvil-rs doctor --repair`."
                        .to_owned(),
                })?;
            let generation =
                u64::try_from(gen_i).map_err(|err| TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::ProjectionDamaged,
                    detail: format!("invalid claim generation for {claim_id}: {err}"),
                    recovery_hint: "Rebuild the SQLite projection via `anvil-rs doctor --repair`."
                        .to_owned(),
                })?;
            let holder =
                ActorId::new(holder_raw).map_err(|err| TimelineReadError::Unavailable {
                    reason: TimelineUnavailableReason::ProjectionDamaged,
                    detail: format!("invalid holder actor for {claim_id}: {err}"),
                    recovery_hint: "Rebuild the SQLite projection via `anvil-rs doctor --repair`."
                        .to_owned(),
                })?;
            let worktree_kind = worktree_kind_raw
                .map(|raw| {
                    WorktreeKind::parse_str(&raw).ok_or_else(|| TimelineReadError::Unavailable {
                        reason: TimelineUnavailableReason::ProjectionDamaged,
                        detail: format!("unknown worktree_kind {raw:?} for {claim_id}"),
                        recovery_hint:
                            "Rebuild the SQLite projection via `anvil-rs doctor --repair`."
                                .to_owned(),
                    })
                })
                .transpose()?;
            let safe_branch =
                branch.filter(|b| validate_safe_timeline_ref_id(b, "BranchRef").is_ok());
            out.insert(
                cid,
                ClaimLookup {
                    claim_id,
                    generation,
                    holder,
                    harness_name,
                    session_tag,
                    worktree_kind,
                    branch: safe_branch,
                },
            );
        }
    }

    Ok(out)
}

fn load_requirements_for_refs(
    conn: &Connection,
    refs: &[TimelineRefView],
) -> Result<BTreeMap<(PrdId, u64), Vec<String>>, TimelineReadError> {
    let mut distinct_pairs = BTreeSet::new();
    for entry in refs {
        if let Some(rev) = entry.approved_prd_revision {
            distinct_pairs.insert((entry.prd_id.clone(), rev));
        }
    }
    if distinct_pairs.is_empty() {
        return Ok(BTreeMap::new());
    }

    let mut rev_stmt = conn
        .prepare("SELECT 1 FROM prd_revisions WHERE prd_id = ?1 AND revision = ?2")
        .map_err(|err| map_sqlite_error(err, "prepare prd_revisions lookup"))?;
    let mut req_stmt = conn
        .prepare(
            "SELECT requirement_id
             FROM prd_requirements
             WHERE prd_id = ?1
               AND revision <= ?2
               AND (superseded_at_revision IS NULL OR superseded_at_revision > ?2)
             ORDER BY requirement_id ASC",
        )
        .map_err(|err| map_sqlite_error(err, "prepare prd_requirements historical lookup"))?;

    let mut out = BTreeMap::new();
    for (prd_id, rev) in distinct_pairs {
        let rev_i = i64::try_from(rev).map_err(|err| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("approved_prd_revision {rev} overflows SQLite INTEGER: {err}"),
            recovery_hint: "Rebuild the SQLite projection via `anvil-rs doctor --repair`."
                .to_owned(),
        })?;
        let rev_exists: Option<i64> = rev_stmt
            .query_row(params![prd_id.as_str(), rev_i], |row| row.get(0))
            .optional()
            .map_err(|err| map_sqlite_error(err, "query prd_revisions"))?;
        if rev_exists.is_none() {
            continue;
        }
        let rows = req_stmt
            .query_map(params![prd_id.as_str(), rev_i], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|err| map_sqlite_error(err, "query prd_requirements at revision"))?;
        let mut reqs = Vec::new();
        for row in rows {
            reqs.push(row.map_err(|err| map_sqlite_error(err, "read prd_requirements row"))?);
        }
        out.insert((prd_id, rev), reqs);
    }

    Ok(out)
}

fn build_timeline_item(
    project_id: &ProjectId,
    row: &TimelineRefView,
    claims_map: &BTreeMap<ClaimId, ClaimLookup>,
    reqs_map: &BTreeMap<(PrdId, u64), Vec<String>>,
) -> Result<TimelineItem, TimelineReadError> {
    let mut rev_reqs = BTreeMap::new();
    if let Some(rev) = row.approved_prd_revision
        && let Some(list) = reqs_map.get(&(row.prd_id.clone(), rev))
    {
        rev_reqs.insert(rev, list.clone());
    }

    let task = QualifiedTaskRef::from_historical_revision(
        row.prd_id.clone(),
        row.task_id.clone(),
        row.approved_prd_revision,
        &rev_reqs,
    )
    .map_err(|err| TimelineReadError::Unavailable {
        reason: TimelineUnavailableReason::ProjectionDamaged,
        detail: format!(
            "failed to build qualified task ref at seq={}: {err}",
            row.seq
        ),
        recovery_hint: "Rebuild the SQLite projection via `anvil-rs doctor --repair`.".to_owned(),
    })?;

    let claim_lookup = row.claim_id.as_ref().and_then(|cid| claims_map.get(cid));
    let attempt = match (&row.claim_id, claim_lookup) {
        (Some(_), Some(clm)) => Some(TimelineAttemptRef {
            claim_id: clm.claim_id.clone(),
            generation: row.generation.unwrap_or(clm.generation),
            holder: clm.holder.clone(),
            harness_name: clm.harness_name.clone(),
            session_tag: clm.session_tag.clone(),
            worktree_kind: clm.worktree_kind,
        }),
        (Some(cid), None) => Some(TimelineAttemptRef {
            claim_id: cid.clone(),
            generation: row.generation.unwrap_or(1),
            holder: row.actor.clone(),
            harness_name: None,
            session_tag: None,
            worktree_kind: None,
        }),
        (None, _) => None,
    };

    let candidate = build_candidate_ref(row, claim_lookup)?;

    let mut evidence = Vec::new();
    if let (Some(kind), Some(id)) = (row.evidence_kind, row.evidence_id.as_ref()) {
        let ev = TimelineEvidenceRef::new(
            kind,
            id.clone(),
            row.outcome.clone(),
            row.reused_from_id.clone(),
            row.related_task_id.clone(),
        )
        .map_err(|err| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("invalid evidence reference at seq={}: {err}", row.seq),
            recovery_hint: "Rebuild the SQLite projection via `anvil-rs doctor --repair`."
                .to_owned(),
        })?;
        evidence.push(ev);
    }

    let eligibility = build_eligibility_observation(row)?;

    Ok(TimelineItem {
        schema_version: TIMELINE_SCHEMA_VERSION,
        source: TimelineSourceId::with_sub_index(row.seq, row.sub_index, row.event_id.clone()),
        kind: row.item_kind,
        recorded_at: row.recorded_at,
        project_id: project_id.clone(),
        task,
        attempt,
        actor: row.actor.clone(),
        candidate,
        evidence,
        eligibility,
        reason: None,
    })
}

fn build_candidate_ref(
    row: &TimelineRefView,
    claim_lookup: Option<&ClaimLookup>,
) -> Result<TimelineCandidateRef, TimelineReadError> {
    let branch = claim_lookup.and_then(|c| c.branch.clone());
    let has_any_sha = row.base_sha.is_some() || row.candidate_sha.is_some();

    let (base_missing, candidate_missing) = match row.item_kind {
        TimelineItemKind::TaskCreated
        | TimelineItemKind::TaskRevised
        | TimelineItemKind::DependencyWait
        | TimelineItemKind::FileConflict
        | TimelineItemKind::Ready
        | TimelineItemKind::OwnerWait
        | TimelineItemKind::OwnerResponded
        | TimelineItemKind::Closed
        | TimelineItemKind::StatusChanged
            if !has_any_sha =>
        {
            return Ok(TimelineCandidateRef::not_applicable());
        }
        TimelineItemKind::Claimed => (
            UnknownReason::MissingInLegacyHistory,
            UnknownReason::MissingInLegacyHistory,
        ),
        TimelineItemKind::Checking
        | TimelineItemKind::CheckCompleted
        | TimelineItemKind::Refused
        | TimelineItemKind::Accepted
        | TimelineItemKind::Completed
        | TimelineItemKind::Landed
        | TimelineItemKind::Reconciled
        | TimelineItemKind::ClosingReview
        | TimelineItemKind::ClosingFinding => (
            UnknownReason::NotRecorded,
            UnknownReason::MissingInLegacyHistory,
        ),
        _ => (UnknownReason::NotRecorded, UnknownReason::NotRecorded),
    };

    TimelineCandidateRef::from_historical_shas(
        row.base_sha.clone(),
        base_missing,
        row.candidate_sha.clone(),
        candidate_missing,
        None,
        branch,
    )
    .map_err(|err| TimelineReadError::Unavailable {
        reason: TimelineUnavailableReason::ProjectionDamaged,
        detail: format!("invalid candidate Git ref at seq={}: {err}", row.seq),
        recovery_hint: "Rebuild the SQLite projection via `anvil-rs doctor --repair`.".to_owned(),
    })
}

fn build_eligibility_observation(
    row: &TimelineRefView,
) -> Result<Option<EligibilityObservation>, TimelineReadError> {
    match row.item_kind {
        // R002: A `ready` label alone never establishes a proven eligibility transition.
        TimelineItemKind::Ready => Ok(Some(EligibilityObservation::first_observed())),
        TimelineItemKind::DependencyWait => {
            let blocker = TimelineBlockerRef::new(
                TimelineBlockerKind::DependencyTask,
                row.related_task_id.clone(),
                None,
                None,
                None,
                "blocked on upstream dependency",
            )
            .map_err(|err| TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::ProjectionDamaged,
                detail: format!("invalid dependency blocker at seq={}: {err}", row.seq),
                recovery_hint: "Inspect projection integrity with `anvil-rs doctor`.".to_owned(),
            })?;
            Ok(Some(EligibilityObservation::blocked(vec![blocker])))
        }
        TimelineItemKind::FileConflict => {
            let blocker = TimelineBlockerRef::new(
                TimelineBlockerKind::FileConflict,
                row.related_task_id.clone(),
                None,
                None,
                row.claim_id.clone(),
                "blocked on active file conflict lock",
            )
            .map_err(|err| TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::ProjectionDamaged,
                detail: format!("invalid file conflict blocker at seq={}: {err}", row.seq),
                recovery_hint: "Inspect projection integrity with `anvil-rs doctor`.".to_owned(),
            })?;
            Ok(Some(EligibilityObservation::blocked(vec![blocker])))
        }
        TimelineItemKind::OwnerWait => {
            let kind = match row.evidence_kind {
                Some(TimelineEvidenceKind::TaskQuestion) => TimelineBlockerKind::OpenQuestion,
                _ => TimelineBlockerKind::OwnerDecision,
            };
            let reason = match kind {
                TimelineBlockerKind::OpenQuestion => "waiting on unanswered task question",
                _ => "waiting on owner review or decision",
            };
            let blocker = TimelineBlockerRef::new(
                kind,
                row.related_task_id.clone(),
                None,
                None,
                row.claim_id.clone(),
                reason,
            )
            .map_err(|err| TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::ProjectionDamaged,
                detail: format!("invalid owner-wait blocker at seq={}: {err}", row.seq),
                recovery_hint: "Inspect projection integrity with `anvil-rs doctor`.".to_owned(),
            })?;
            Ok(Some(EligibilityObservation::blocked(vec![blocker])))
        }
        _ => Ok(None),
    }
}

fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if matches!(
                ffi_err.code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
            )
    )
}

fn map_sqlite_error(err: rusqlite::Error, context: &'static str) -> TimelineReadError {
    if is_sqlite_busy(&err) {
        TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::StoreBusy,
            detail: format!("{context}: SQLite database is locked or busy ({err})"),
            recovery_hint: "Retry after the active writer finishes; read-only timeline queries never force-unlock or repair the store.".to_owned(),
        }
    } else {
        TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("{context}: {err}"),
            recovery_hint: "Run `anvil-rs doctor` to inspect projection health and rebuild from `events.jsonl` if needed.".to_owned(),
        }
    }
}

fn map_store_error_to_unavailable(err: StoreError, context: &'static str) -> TimelineReadError {
    match err {
        StoreError::NotInitialized(detail) => TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::StateMissing,
            detail: format!("{context}: {detail}"),
            recovery_hint: "Initialize or select a valid Anvil state directory first.".to_owned(),
        },
        StoreError::Sqlite(sql_err) => map_sqlite_error(sql_err, context),
        StoreError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::StateMissing,
                detail: format!("{context}: {io_err}"),
                recovery_hint: "Initialize or select a valid Anvil state directory first."
                    .to_owned(),
            }
        }
        StoreError::LogDbDivergence {
            log_seq,
            db_seq,
            reason,
            ..
        } if log_seq > db_seq => TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionStale,
            detail: format!("{context}: {reason} (log_seq={log_seq}, db_seq={db_seq})"),
            recovery_hint: "Wait for projection catch-up or run `anvil-rs doctor --repair`."
                .to_owned(),
        },
        other => TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("{context}: {other}"),
            recovery_hint: "Run `anvil-rs doctor` to inspect projection integrity and rebuild from `events.jsonl` if needed.".to_owned(),
        },
    }
}

const CURSOR_TOKEN_PREFIX: &str = "tlc1";
const CURSOR_TAG_BYTES: usize = 32;
const MAX_CURSOR_TOKEN_BYTES: usize = 4_096;

/// Paged read-only timeline query accepting an opaque continuation cursor (`R003`, `R010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelinePageQuery {
    /// Qualified task / generation / claim scope filter.
    pub filter: TimelineScopeFilter,
    /// Maximum items to return (`1..=MAX_TIMELINE_LIMIT`, defaults to `DEFAULT_TIMELINE_LIMIT = 50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Maximum encoded UTF-8 JSON bytes for the full [`TimelinePage`] envelope including `next_cursor`
    /// (`1..=MAX_TIMELINE_RESPONSE_BYTES`, defaults to `262_144`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_encoded_bytes: Option<usize>,
    /// Opaque continuation token returned by an earlier [`TimelinePage::next_cursor`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

impl TimelinePageQuery {
    /// Construct a default paged query scoped to `(prd_id, task_id)`.
    #[must_use]
    pub const fn for_task(prd_id: PrdId, task_id: TaskId) -> Self {
        Self {
            filter: TimelineScopeFilter {
                prd_id,
                task_id,
                generation: None,
                claim_id: None,
            },
            limit: None,
            max_encoded_bytes: None,
            cursor: None,
        }
    }

    /// Narrow this paged query to a single claim generation (`>= 1`).
    #[must_use]
    pub const fn with_generation(mut self, generation: u64) -> Self {
        self.filter.generation = Some(generation);
        self
    }

    /// Narrow this paged query to a single claim identifier.
    #[must_use]
    pub fn with_claim_id(mut self, claim_id: ClaimId) -> Self {
        self.filter.claim_id = Some(claim_id);
        self
    }

    /// Override the per-page item limit (`1..=MAX_TIMELINE_LIMIT`).
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Override the maximum encoded UTF-8 byte budget for the full response envelope.
    #[must_use]
    pub const fn with_max_encoded_bytes(mut self, max_encoded_bytes: usize) -> Self {
        self.max_encoded_bytes = Some(max_encoded_bytes);
        self
    }

    /// Continue from an opaque continuation cursor returned by a previous page.
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }
}

/// Wire-ready, versioned, bounded timeline page envelope (`R003`).
///
/// Its exact compact JSON serialization (`serde_json::to_vec(&page)?.len()`) is guaranteed not to
/// exceed the requested `max_encoded_bytes` (default `262_144`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelinePage {
    /// Canonical schema identifier (`"anvil.timeline.v1"`).
    pub schema_id: String,
    /// Numeric schema version (`1`).
    pub schema_version: u32,
    /// Fixed snapshot anchor bound to project, history lineage, and high-water sequence.
    pub snapshot: TimelineSnapshotAnchor,
    /// Scope filter bound to this page and its continuation cursor.
    pub filter: TimelineScopeFilter,
    /// Deterministically ordered native timeline items for this page.
    pub items: Vec<TimelineItem>,
    /// Opaque continuation token for the next page, or `None` when [`Self::has_more`] is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// `true` iff at least one additional matching item exists in the pinned snapshot.
    pub has_more: bool,
    /// Explicit reason why this page stopped (`end_of_snapshot`, `item_limit_reached`, or `byte_budget_reached`).
    pub stop_reason: TimelineRangeStopReason,
}

/// Paged timeline result pairing the wire-ready [`TimelinePage`] with exact byte size and
/// instrumentation telemetry (`R003`, `R010`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelinePageOutput {
    /// Bounded, wire-ready timeline page envelope.
    pub page: TimelinePage,
    /// Exact encoded UTF-8 JSON byte length of [`Self::page`] (always `<= max_encoded_bytes`).
    pub encoded_page_bytes: usize,
    /// Scoped-read instrumentation counters (`unrelated_task_payloads_decoded == 0`, etc.).
    pub telemetry: TimelineReadTelemetry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TimelineCursorPayload {
    v: u32,
    project_id: ProjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history_id: Option<EventId>,
    high_water_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    high_water_event_id: Option<EventId>,
    filter: TimelineScopeFilter,
    after: TimelinePosition,
}

/// Open `state_dir` strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`)
/// and read one bounded, cursor-paginated timeline page with the default SQLite busy timeout (`R003`, `R010`).
pub fn read_timeline_page_readonly(
    state_dir: impl AsRef<Path>,
    query: &TimelinePageQuery,
) -> Result<TimelinePageOutput, TimelineReadError> {
    read_timeline_page_readonly_with_timeout(
        state_dir,
        query,
        Duration::from_millis(u64::from(BUSY_TIMEOUT_MS)),
    )
}

/// Open `state_dir` strictly read-only with an explicit SQLite `busy_timeout` and read one
/// bounded, cursor-paginated timeline page (`R003`, `R010`).
pub fn read_timeline_page_readonly_with_timeout(
    state_dir: impl AsRef<Path>,
    query: &TimelinePageQuery,
    busy_timeout: Duration,
) -> Result<TimelinePageOutput, TimelineReadError> {
    let dir = state_dir.as_ref();
    crate::prd_store::validate_native_state_path(dir).map_err(|err| {
        TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("invalid state directory path: {err}"),
            recovery_hint: "Verify the Anvil state directory path and retry.".to_owned(),
        }
    })?;

    let events_path = dir.join(EVENTS_LOG_FILENAME);
    let db_path = dir.join(STATE_DB_FILENAME);

    let events_exists = inspect_regular_file(&events_path)
        .map_err(|err| map_store_error_to_unavailable(err, "inspect events.jsonl"))?;
    let db_exists = inspect_sqlite_files(&db_path)
        .map_err(|err| map_store_error_to_unavailable(err, "inspect state.db"))?;
    if !events_exists || !db_exists {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::StateMissing,
            detail: format!(
                "required state files missing in {} (events.jsonl={}, state.db={})",
                dir.display(),
                events_exists,
                db_exists
            ),
            recovery_hint: "Initialize or point to a valid Anvil state directory before reading timeline history.".to_owned(),
        });
    }

    let conn = open_readonly_timeline_connection(&db_path, busy_timeout)?;
    read_timeline_page_on_conn(&events_path, &conn, query)
}

/// Execute a strictly read-only, bounded, cursor-paginated timeline read on an open read-only
/// connection (`R003`, `R010`).
pub(crate) fn read_timeline_page_on_conn(
    events_path: &Path,
    conn: &Connection,
    query: &TimelinePageQuery,
) -> Result<TimelinePageOutput, TimelineReadError> {
    let (limit, max_encoded_bytes) = validate_page_query(query)?;

    // Decode & verify cursor syntax, MAC integrity, and schema version before touching SQLite.
    let decoded_cursor = match query.cursor.as_deref() {
        Some(raw) => Some(decode_timeline_cursor(raw)?),
        None => None,
    };

    // Pin one atomic SQLite MVCC read snapshot and verify index + O(1) log-boundary parity.
    let savepoint = ReadonlySavepoint::enter(conn)?;
    ensure_timeline_index_available(conn, &query.filter)?;
    let (db_head_seq, db_head_event_id, live_history_id) =
        verify_readonly_projection_parity(events_path, conn)?;
    let live_project_id = load_project_id(conn)
        .map_err(|err| map_store_error_to_unavailable(err, "load meta.project_id"))?;

    // Resolve snapshot anchor and `after` position, validating every cursor binding strictly.
    let (snapshot, after) = match decoded_cursor {
        Some(cursor) => {
            if cursor.project_id != live_project_id {
                return Err(TimelineReadError::InvalidCursor {
                    kind: TimelineCursorErrorKind::ProjectMismatch,
                    detail: format!(
                        "cursor belongs to project {}, but state directory owns {}",
                        cursor.project_id, live_project_id
                    ),
                    recovery_hint: "Restart pagination against the target project without reusing a cursor from another project.".to_owned(),
                });
            }
            if cursor.filter != query.filter {
                return Err(TimelineReadError::InvalidCursor {
                    kind: TimelineCursorErrorKind::FilterMismatch,
                    detail: "cursor scope filter does not match the requested prd_id/task_id/generation/claim_id".to_owned(),
                    recovery_hint: "Keep the same task/generation/claim filter across pages, or omit `cursor` to start a new query.".to_owned(),
                });
            }
            if cursor.history_id != live_history_id {
                return Err(TimelineReadError::InvalidCursor {
                    kind: TimelineCursorErrorKind::ObsoleteHistory,
                    detail: format!(
                        "cursor history lineage ({:?}) no longer matches current history ({:?})",
                        cursor.history_id, live_history_id
                    ),
                    recovery_hint: "History was replaced or reinitialized; restart pagination without the obsolete cursor.".to_owned(),
                });
            }
            if cursor.high_water_seq > db_head_seq {
                return Err(TimelineReadError::InvalidCursor {
                    kind: TimelineCursorErrorKind::ObsoleteHistory,
                    detail: format!(
                        "cursor high_water_seq ({}) exceeds current consistent store head ({db_head_seq})",
                        cursor.high_water_seq
                    ),
                    recovery_hint: "History was truncated or replaced; restart pagination without the obsolete cursor.".to_owned(),
                });
            }
            let live_hw_event_id = if cursor.high_water_seq == 0 {
                None
            } else if cursor.high_water_seq == db_head_seq {
                db_head_event_id
            } else {
                load_event_id_at_seq(conn, cursor.high_water_seq)?
            };
            if cursor.high_water_event_id != live_hw_event_id {
                return Err(TimelineReadError::InvalidCursor {
                    kind: TimelineCursorErrorKind::ObsoleteHistory,
                    detail: format!(
                        "cursor snapshot anchor at seq={} ({:?}) disagrees with current event ({:?})",
                        cursor.high_water_seq, cursor.high_water_event_id, live_hw_event_id
                    ),
                    recovery_hint: "History at the cursor snapshot changed; restart pagination without the obsolete cursor.".to_owned(),
                });
            }

            (
                TimelineSnapshotAnchor {
                    project_id: live_project_id.clone(),
                    history_id: cursor.history_id,
                    high_water_seq: cursor.high_water_seq,
                    high_water_event_id: cursor.high_water_event_id,
                },
                Some(cursor.after),
            )
        }
        None => (
            TimelineSnapshotAnchor {
                project_id: live_project_id.clone(),
                history_id: live_history_id,
                high_water_seq: db_head_seq,
                high_water_event_id: db_head_event_id,
            },
            None,
        ),
    };

    // Fetch at most `limit + 1` indexed rows from `timeline_refs`.
    let fetch_limit = limit.saturating_add(1);
    let mut rows = fetch_indexed_timeline_refs(
        conn,
        &query.filter,
        snapshot.high_water_seq,
        after,
        fetch_limit,
    )?;
    let indexed_rows_scanned = rows.len();
    let fetched_more_than_limit = rows.len() > limit;
    if fetched_more_than_limit {
        rows.truncate(limit);
    }

    // Hydrate compact claim and revision-locked requirement lookups strictly for candidate rows.
    let claims_map = load_claims_for_refs(conn, &rows)?;
    let reqs_map = load_requirements_for_refs(conn, &rows)?;
    let claims_loaded = claims_map.len();
    let requirement_revisions_loaded = reqs_map.len();

    savepoint.release()?;

    // Handle empty page: ensure the envelope itself fits within `max_encoded_bytes`.
    if rows.is_empty() {
        let empty_page = TimelinePage {
            schema_id: TIMELINE_SCHEMA_ID.to_owned(),
            schema_version: TIMELINE_SCHEMA_VERSION,
            snapshot,
            filter: query.filter.clone(),
            items: Vec::new(),
            next_cursor: None,
            has_more: false,
            stop_reason: TimelineRangeStopReason::EndOfSnapshot,
        };
        let encoded_page_bytes = encode_page_len(&empty_page)?;
        if encoded_page_bytes > max_encoded_bytes {
            return Err(TimelineReadError::InvalidQuery {
                field: "max_encoded_bytes",
                detail: format!(
                    "max_encoded_bytes ({max_encoded_bytes}) is smaller than the empty timeline envelope ({encoded_page_bytes} bytes)"
                ),
                recovery_hint: format!(
                    "Increase `max_encoded_bytes` to at least {encoded_page_bytes} (up to {MAX_TIMELINE_RESPONSE_BYTES})."
                ),
            });
        }
        return Ok(TimelinePageOutput {
            page: empty_page,
            encoded_page_bytes,
            telemetry: TimelineReadTelemetry {
                indexed_rows_scanned,
                items_returned: 0,
                claims_loaded,
                requirement_revisions_loaded,
                unrelated_task_payloads_decoded: 0,
                project_snapshot_constructed: false,
                items_encoded_bytes: 2,
            },
        });
    }

    // Add items one by one while accounting for the EXACT JSON byte length of the full
    // `TimelinePage` envelope INCLUDING `next_cursor` and `stop_reason` (`R003`).
    let mut items = Vec::with_capacity(rows.len());
    let mut items_inner_bytes: usize = 0; // bytes inside `items: [...]`, excluding `[` and `]`
    let mut accepted_next_cursor: Option<String> = None;
    let mut accepted_has_more = false;
    let mut accepted_stop_reason = TimelineRangeStopReason::EndOfSnapshot;

    let total_candidates = rows.len();
    for (idx, row) in rows.into_iter().enumerate() {
        let item = build_timeline_item(&live_project_id, &row, &claims_map, &reqs_map)?;
        let item_json_len = serde_json::to_vec(&item)
            .map_err(|err| TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::ProjectionDamaged,
                detail: format!(
                    "failed to encode timeline item at seq={}, sub_index={}: {err}",
                    row.seq, row.sub_index
                ),
                recovery_hint: "Inspect projection integrity with `anvil-rs doctor`.".to_owned(),
            })?
            .len();

        let separator = usize::from(!items.is_empty());
        let candidate_inner_bytes = items_inner_bytes
            .saturating_add(separator)
            .saturating_add(item_json_len);

        let pos = TimelinePosition {
            seq: row.seq,
            sub_index: row.sub_index,
        };
        let has_more_after_this = fetched_more_than_limit || (idx + 1 < total_candidates);
        let (candidate_cursor, candidate_stop_reason) = if has_more_after_this {
            let cursor_token = encode_timeline_cursor(&snapshot, &query.filter, pos)?;
            let reason = if idx + 1 < total_candidates {
                TimelineRangeStopReason::ByteBudgetReached
            } else {
                TimelineRangeStopReason::ItemLimitReached
            };
            (Some(cursor_token), reason)
        } else {
            (None, TimelineRangeStopReason::EndOfSnapshot)
        };

        let envelope_len = empty_page_envelope_len(
            &snapshot,
            &query.filter,
            candidate_cursor.clone(),
            has_more_after_this,
            candidate_stop_reason,
        )?;
        let exact_candidate_page_bytes = envelope_len.saturating_add(candidate_inner_bytes);

        if exact_candidate_page_bytes > max_encoded_bytes {
            if items.is_empty() {
                return Err(TimelineReadError::OversizedEntry {
                    seq: row.seq,
                    sub_index: row.sub_index,
                    event_id: row.event_id,
                    encoded_bytes: exact_candidate_page_bytes,
                    max_encoded_bytes,
                    recovery_hint: format!(
                        "Increase `max_encoded_bytes` to at least {exact_candidate_page_bytes} (up to {MAX_TIMELINE_RESPONSE_BYTES}) without advancing the cursor."
                    ),
                });
            }
            // Previously accepted `items` ALREADY verified fit with `ByteBudgetReached` + its `next_cursor`.
            break;
        }

        items.push(item);
        items_inner_bytes = candidate_inner_bytes;
        accepted_next_cursor = candidate_cursor;
        accepted_has_more = has_more_after_this;
        accepted_stop_reason = candidate_stop_reason;
    }

    let page = TimelinePage {
        schema_id: TIMELINE_SCHEMA_ID.to_owned(),
        schema_version: TIMELINE_SCHEMA_VERSION,
        snapshot,
        filter: query.filter.clone(),
        items,
        next_cursor: accepted_next_cursor,
        has_more: accepted_has_more,
        stop_reason: accepted_stop_reason,
    };
    let encoded_page_bytes = encode_page_len(&page)?;
    if encoded_page_bytes > max_encoded_bytes {
        return Err(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!(
                "encoded timeline page ({encoded_page_bytes} bytes) exceeded budget ({max_encoded_bytes} bytes)"
            ),
            recovery_hint: "Retry with a larger `max_encoded_bytes` budget.".to_owned(),
        });
    }

    let items_returned = page.items.len();
    Ok(TimelinePageOutput {
        page,
        encoded_page_bytes,
        telemetry: TimelineReadTelemetry {
            indexed_rows_scanned,
            items_returned,
            claims_loaded,
            requirement_revisions_loaded,
            unrelated_task_payloads_decoded: 0,
            project_snapshot_constructed: false,
            items_encoded_bytes: items_inner_bytes.saturating_add(2),
        },
    })
}

fn validate_page_query(query: &TimelinePageQuery) -> Result<(usize, usize), TimelineReadError> {
    if let Some(generation) = query.filter.generation
        && generation == 0
    {
        return Err(TimelineReadError::InvalidQuery {
            field: "generation",
            detail: "claim generation must be >= 1".to_owned(),
            recovery_hint: "Pass a 1-based claim generation (for example `generation = 1`)."
                .to_owned(),
        });
    }

    let limit = query.limit.unwrap_or(DEFAULT_TIMELINE_LIMIT);
    if limit == 0 || limit > MAX_TIMELINE_LIMIT {
        return Err(TimelineReadError::InvalidQuery {
            field: "limit",
            detail: format!(
                "requested limit {limit} is outside permitted range 1..={MAX_TIMELINE_LIMIT}"
            ),
            recovery_hint: format!(
                "Specify a timeline limit between 1 and {MAX_TIMELINE_LIMIT} (default {DEFAULT_TIMELINE_LIMIT})."
            ),
        });
    }

    let max_encoded_bytes = query
        .max_encoded_bytes
        .unwrap_or(MAX_TIMELINE_RESPONSE_BYTES);
    if max_encoded_bytes == 0 || max_encoded_bytes > MAX_TIMELINE_RESPONSE_BYTES {
        return Err(TimelineReadError::InvalidQuery {
            field: "max_encoded_bytes",
            detail: format!(
                "requested max_encoded_bytes {max_encoded_bytes} is outside permitted range 1..={MAX_TIMELINE_RESPONSE_BYTES}"
            ),
            recovery_hint: format!(
                "Specify `max_encoded_bytes` between 1 and {MAX_TIMELINE_RESPONSE_BYTES}."
            ),
        });
    }

    Ok((limit, max_encoded_bytes))
}

fn empty_page_envelope_len(
    snapshot: &TimelineSnapshotAnchor,
    filter: &TimelineScopeFilter,
    next_cursor: Option<String>,
    has_more: bool,
    stop_reason: TimelineRangeStopReason,
) -> Result<usize, TimelineReadError> {
    let skeleton = TimelinePage {
        schema_id: TIMELINE_SCHEMA_ID.to_owned(),
        schema_version: TIMELINE_SCHEMA_VERSION,
        snapshot: snapshot.clone(),
        filter: filter.clone(),
        items: Vec::new(),
        next_cursor,
        has_more,
        stop_reason,
    };
    encode_page_len(&skeleton)
}

fn encode_page_len(page: &TimelinePage) -> Result<usize, TimelineReadError> {
    serde_json::to_vec(page)
        .map(|buf| buf.len())
        .map_err(|err| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("failed to serialize timeline page envelope: {err}"),
            recovery_hint: "Inspect projection integrity with `anvil-rs doctor`.".to_owned(),
        })
}

fn encode_timeline_cursor(
    snapshot: &TimelineSnapshotAnchor,
    filter: &TimelineScopeFilter,
    after: TimelinePosition,
) -> Result<String, TimelineReadError> {
    let payload = TimelineCursorPayload {
        v: TIMELINE_SCHEMA_VERSION,
        project_id: snapshot.project_id.clone(),
        history_id: snapshot.history_id.clone(),
        high_water_seq: snapshot.high_water_seq,
        high_water_event_id: snapshot.high_water_event_id.clone(),
        filter: filter.clone(),
        after,
    };
    let canonical =
        canonical_json_bytes(&payload).map_err(|err| TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("failed to canonicalize timeline cursor payload: {err}"),
            recovery_hint: "Inspect projection integrity with `anvil-rs doctor`.".to_owned(),
        })?;
    let tag = compute_cursor_tag(&canonical);
    Ok(format!(
        "{CURSOR_TOKEN_PREFIX}.{}.{}",
        base64url_encode(&canonical),
        base64url_encode(&tag),
    ))
}

fn decode_timeline_cursor(raw: &str) -> Result<TimelineCursorPayload, TimelineReadError> {
    if raw.is_empty() || raw.len() > MAX_CURSOR_TOKEN_BYTES {
        return Err(TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: format!(
                "cursor token length ({}) is empty or exceeds {MAX_CURSOR_TOKEN_BYTES} bytes",
                raw.len()
            ),
            recovery_hint:
                "Omit `cursor` to restart pagination from the beginning of a fresh snapshot."
                    .to_owned(),
        });
    }

    let mut parts = raw.split('.');
    let prefix = parts.next();
    let payload_part = parts.next();
    let tag_part = parts.next();
    let extra = parts.next();
    if prefix != Some(CURSOR_TOKEN_PREFIX) || extra.is_some() {
        return Err(TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: "cursor token does not match expected `tlc1.<payload>.<tag>` format".to_owned(),
            recovery_hint: "Pass an unmodified `next_cursor` returned by a previous page, or omit `cursor` to restart.".to_owned(),
        });
    }
    let (Some(payload_b64), Some(tag_b64)) = (payload_part, tag_part) else {
        return Err(TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: "cursor token is missing payload or integrity tag".to_owned(),
            recovery_hint: "Pass an unmodified `next_cursor` returned by a previous page, or omit `cursor` to restart.".to_owned(),
        });
    };

    let payload_bytes = base64url_decode(payload_b64).ok_or_else(|| {
        TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: "cursor payload is not valid canonical base64url".to_owned(),
            recovery_hint: "Pass an unmodified `next_cursor` returned by a previous page, or omit `cursor` to restart.".to_owned(),
        }
    })?;
    let tag_bytes = base64url_decode(tag_b64).ok_or_else(|| TimelineReadError::InvalidCursor {
        kind: TimelineCursorErrorKind::Malformed,
        detail: "cursor integrity tag is not valid canonical base64url".to_owned(),
        recovery_hint: "Pass an unmodified `next_cursor` returned by a previous page, or omit `cursor` to restart.".to_owned(),
    })?;
    if tag_bytes.len() != CURSOR_TAG_BYTES {
        return Err(TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: format!(
                "cursor integrity tag length is {}, expected {CURSOR_TAG_BYTES}",
                tag_bytes.len()
            ),
            recovery_hint: "Pass an unmodified `next_cursor` returned by a previous page, or omit `cursor` to restart.".to_owned(),
        });
    }

    let expected_tag = compute_cursor_tag(&payload_bytes);
    if !constant_time_eq(&tag_bytes, &expected_tag) {
        return Err(TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: "cursor integrity digest verification failed (modified or tampered cursor)"
                .to_owned(),
            recovery_hint:
                "Do not modify continuation tokens; omit `cursor` to restart pagination.".to_owned(),
        });
    }

    // Check cursor version first so a validly tagged cursor from another version reports VersionMismatch.
    let value: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|err| TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: format!("cursor payload is not valid JSON: {err}"),
            recovery_hint: "Omit `cursor` to restart pagination from a fresh snapshot.".to_owned(),
        })?;
    if let Some(version_u64) = value.get("v").and_then(serde_json::Value::as_u64)
        && version_u64 != u64::from(TIMELINE_SCHEMA_VERSION)
    {
        return Err(TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::VersionMismatch,
            detail: format!(
                "cursor schema version {version_u64} does not match supported version {TIMELINE_SCHEMA_VERSION}"
            ),
            recovery_hint: "Restart pagination without the incompatible cursor token.".to_owned(),
        });
    }

    let payload: TimelineCursorPayload =
        serde_json::from_slice(&payload_bytes).map_err(|err| TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: format!("cursor payload schema invalid: {err}"),
            recovery_hint: "Omit `cursor` to restart pagination from a fresh snapshot.".to_owned(),
        })?;

    if payload.v != TIMELINE_SCHEMA_VERSION {
        return Err(TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::VersionMismatch,
            detail: format!(
                "cursor schema version {} does not match supported version {TIMELINE_SCHEMA_VERSION}",
                payload.v
            ),
            recovery_hint: "Restart pagination without the incompatible cursor token.".to_owned(),
        });
    }
    if payload.after.seq == 0 || payload.after.seq > payload.high_water_seq {
        return Err(TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            detail: format!(
                "cursor position seq={} is outside pinned snapshot 1..={}",
                payload.after.seq, payload.high_water_seq
            ),
            recovery_hint: "Omit `cursor` to restart pagination from a fresh snapshot.".to_owned(),
        });
    }

    Ok(payload)
}

fn compute_cursor_tag(payload_bytes: &[u8]) -> [u8; CURSOR_TAG_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_TIMELINE_CURSOR.as_bytes());
    hasher.update(payload_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; CURSOR_TAG_BYTES];
    out.copy_from_slice(&digest);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut idx = 0;
    while idx + 3 <= input.len() {
        let n = (u32::from(input[idx]) << 16)
            | (u32::from(input[idx + 1]) << 8)
            | u32::from(input[idx + 2]);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
        idx += 3;
    }
    match input.len() - idx {
        1 => {
            let n = u32::from(input[idx]) << 16;
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = (u32::from(input[idx]) << 16) | (u32::from(input[idx + 1]) << 8);
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn base64url_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let rem = bytes.len() % 4;
    if rem == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + rem.saturating_sub(1));
    let full = bytes.len() - rem;
    let mut idx = 0;
    while idx < full {
        let a = u32::from(base64url_val(bytes[idx])?);
        let b = u32::from(base64url_val(bytes[idx + 1])?);
        let c = u32::from(base64url_val(bytes[idx + 2])?);
        let d = u32::from(base64url_val(bytes[idx + 3])?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        idx += 4;
    }
    match rem {
        2 => {
            let a = u32::from(base64url_val(bytes[full])?);
            let b = u32::from(base64url_val(bytes[full + 1])?);
            if (b & 0x0f) != 0 {
                return None; // Non-canonical trailing bits rejected.
            }
            let n = (a << 18) | (b << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            let a = u32::from(base64url_val(bytes[full])?);
            let b = u32::from(base64url_val(bytes[full + 1])?);
            let c = u32::from(base64url_val(bytes[full + 2])?);
            if (c & 0x03) != 0 {
                return None; // Non-canonical trailing bits rejected.
            }
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => {}
    }
    Some(out)
}
