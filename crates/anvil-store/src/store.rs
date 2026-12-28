//! Event-sourced JSONL log + bundled SQLite WAL projection store (`R008`, `T006.2`).
//!
//! Write coordination invariants:
//! - Every mutating operation acquires an exclusive OS lock on the dedicated sidecar
//!   `state.lock` via `std::fs::File::lock()` (never locking `events.jsonl` directly).
//! - Head parity between `events.jsonl` and `state.db` is verified inside `state.lock`
//!   before evaluating mutations or assigning the next sequence number / `EventId`.
//! - Canonical events are appended and `fsync`ed (`File::sync_all()`) to `events.jsonl`
//!   **before** committing the SQLite `BEGIN IMMEDIATE` projection transaction.
//! - Rejections, idempotent no-ops, and post-log projection failures are routed to sibling
//!   `audit.jsonl` (never entering `events.jsonl` and never replayed into `state.db`).

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anvil_core::{
    AcceptanceProof, ActorId, ApprovalAuthority, CheckCompletedData, CheckQueuedData,
    ClaimGitContext, ClaimId, ClaimProgressRecordedData, ClaimReapedData, ClaimReleasedData,
    ClaimRenewedData, ClaimStatus, ClosingFindingRecordedData, ClosingFindingTestRecordedData,
    ClosingOwnerDecisionRecordedData, ClosingResultIdentity, ClosingReviewAttemptRecordedData,
    ClosingReviewRecordedData, ClosingReviewStatus, ClosureResolution, CommandProof, Event,
    EventId, EventPayload, EvidenceBundle, EvidenceGatePolicy, EvidenceSubmittedData,
    MAX_COMMAND_BYTES, MAX_TITLE_BYTES, MAX_VERIFICATION_COMMANDS, PendingCheckStatus,
    PrdApprovalLineage, PrdCreatedData, PrdId, PrdStatus, PrdStatusChangedData,
    ProgressAttestedData, ProjectId, ProjectInitializedData, TaskCheckAddedData, TaskClaimedData,
    TaskClosure, TaskCompletedData, TaskCompletionInput, TaskCreatedData, TaskId,
    TaskLabelRecordedData, TaskLandedRecordedData, TaskPriority, TaskQuestionAnsweredData,
    TaskQuestionAskedData, TaskReviewInput, TaskReviewedData, TaskRevisedData, TaskStatus,
    TaskStatusChangedData, TaskTransitionContext, Timestamp, TransitionError, VerificationContract,
    VerifiedProof, canonical_json_bytes, contains_disallowed_secret_input, redact_text,
    validate_evidence_submission, validate_prd_transition, validate_task_claim,
    validate_task_closure, validate_task_completion, validate_task_progress, validate_task_review,
    validate_task_status_transition,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::claims::{
    self, AttestProgressInput, ClaimIdentity, ConflictHolderDiagnostics, RenewalOutcome,
};
use crate::error::{EventLogCorruptionKind, StoreError};
use crate::prd_store::{
    PrdWriteBase, VerifiedPrdSource, check_prd_write_base, read_verified_prd_source_on_conn,
};
use crate::projection;
use crate::schema::{SCHEMA_V2_DDL, SCHEMA_VERSION, open_readonly_connection};
use crate::snapshot::{
    CanonicalStateSnapshot, CheckResultView, ClaimView, ClosingFindingTestView, ClosingFindingView,
    ClosingOwnerDecisionView, ClosingReviewAttemptView, ClosingReviewView, ConflictLockView,
    EvidenceAttemptView, PendingCheckView, PrdEligibility, PrdPrerequisiteGraph, PrdView,
    ProjectStatus, ReplayReport, TaskLabelView, TaskLandingView, TaskQuestionView, TaskView,
};

/// Event log filename inside a state directory.
pub const EVENTS_LOG_FILENAME: &str = "events.jsonl";
/// Sibling audit log filename for rejections, idempotent no-ops, and post-log failures.
pub const AUDIT_LOG_FILENAME: &str = "audit.jsonl";
/// SQLite projection database filename inside a state directory.
pub const STATE_DB_FILENAME: &str = "state.db";
/// Dedicated sidecar file locked with `std::fs::File::lock()` (never `events.jsonl`).
pub const STATE_LOCK_FILENAME: &str = "state.lock";

const SMALL_CHECK_HINT: &str = "Use a supported direct check such as cargo test or a project script such as ./scripts/check that exits nonzero on failure.";

/// Bounded chunk size when scanning the tail of `events.jsonl` in O(1).
const TAIL_SCAN_CHUNK_BYTES: usize = 8 * 1024;
/// Maximum allowed byte length for a single event line in `events.jsonl`.
/// Accommodates up to `MAX_PRD_ENCODED_JSON_BYTES` (`5 MiB - 64 KiB`) of JSON-escaped
/// `approved_markdown` plus `64 KiB` of envelope headroom, while ensuring a boundary-sized
/// `PrdCreated` event stored 3x (`prds`, `prd_revisions`, `events_index` <= `15 MiB`) stays
/// strictly below `CanonicalLimits::default().max_bytes` (`16 MiB`).
pub(crate) const MAX_EVENT_LINE_BYTES: usize = 5 * 1024 * 1024;
/// Maximum allowed byte length for a single diagnostic line in `audit.jsonl`.
const MAX_AUDIT_LINE_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 byte length stored in `AuditRecord::action`.
const MAX_AUDIT_ACTION_BYTES: usize = 128;
/// Maximum UTF-8 byte length stored in `AuditRecord::target_id`.
const MAX_AUDIT_TARGET_ID_BYTES: usize = 256;
/// Maximum UTF-8 byte length stored in an `AuditRecord::reason` field.
const MAX_AUDIT_REASON_BYTES: usize = 2_048;
/// Maximum UTF-8 byte length of a task description (`R007`).
pub const MAX_TASK_DESCRIPTION_BYTES: usize = 32 * 1024;
/// Maximum UTF-8 byte length of a task revision audit note (`R007`).
pub const MAX_TASK_REVISION_NOTE_BYTES: usize = 1_024;
/// Maximum number of acceptance criteria entries permitted on a task revision (`R007`).
pub const MAX_TASK_ACCEPTANCE_CRITERIA: usize = 128;
/// Maximum UTF-8 byte length of a single acceptance criterion entry (`R007`).
pub const MAX_TASK_CRITERION_BYTES: usize = 2_048;
/// Maximum number of likely/conflict file paths permitted on a task revision (`R007`).
pub const MAX_TASK_CONFLICT_FILES: usize = 256;

/// Category of sibling `audit.jsonl` diagnostic entry (never replayed into `state.db`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    /// Mutation rejected by domain, state-machine, conflict, lease, or divergence gate.
    Rejection,
    /// Legal idempotent no-op (for example, `reap_stale_claims` finding zero expired claims).
    IdempotentNoOp,
    /// Event was fsynced to `events.jsonl`, then SQLite projection commit failed.
    WriteFailedAfterLog,
}

/// Single canonical JSONL record appended to sibling `audit.jsonl`.
///
/// Never carries a synthetic event sequence number and is never replayed by
/// [`Store::replay_from_empty`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    /// Canonical RFC 3339 `Z` UTC timestamp.
    pub timestamp: Timestamp,
    /// Entry classification (`rejection`, `idempotent_no_op`, or `write_failed_after_log`).
    pub kind: AuditKind,
    /// Actor that attempted the operation.
    pub actor: ActorId,
    /// Attempted mutation action name.
    pub action: String,
    /// Target entity identifier (or `"*"` for collection-wide operations).
    pub target_id: String,
    /// Durable canonical `EventId` when `kind == AuditKind::WriteFailedAfterLog`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<EventId>,
    /// Concise, UTF-8-bounded diagnostic rationale.
    pub reason: String,
}

/// Input parameters for creating a task.
#[derive(Debug, Clone)]
pub struct CreateTaskInput {
    /// Unique task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Task title.
    pub title: String,
    /// Explicit acceptance criteria required before `drafted -> reviewed`.
    pub acceptance_criteria: Vec<String>,
    /// Repository-relative conflict-group file paths (normalized on write).
    pub conflict_files: Vec<String>,
    /// Optional cross-PRD conflict-group identifiers exclusively locked while claimed.
    pub conflict_groups: Vec<String>,
    /// Upstream dependencies that must be `done` before claiming.
    pub depends_on: Vec<TaskId>,
    /// Declarative verification contract.
    pub verification_contract: VerificationContract,
}

/// Input parameters for a single task status transition inside [`Store::transition_tasks_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionTaskInput {
    /// Target task ID.
    pub task_id: TaskId,
    /// Target task status.
    pub to: TaskStatus,
    /// Optional rationale (required for `blocked` and `closed` transitions).
    pub reason: Option<String>,
}

/// Input parameters for optimistically revising editable task metadata via [`Store::revise_task`] (`R007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviseTaskInput {
    /// Target task identifier.
    pub task_id: TaskId,
    /// Required optimistic-concurrency revision precondition (`>= 1`, must match current `task.revision`).
    pub expected_revision: u64,
    /// Optional optimistic-concurrency status precondition (when `Some`, must match `task.status`).
    pub expected_status: Option<TaskStatus>,
    /// Optional optimistic-concurrency timestamp precondition (when `Some`, must match `task.updated_at`).
    pub expected_updated_at: Option<Timestamp>,
    /// Optional updated task title (trimmed, non-empty, `<= MAX_TITLE_BYTES`).
    pub title: Option<String>,
    /// Optional updated task description (`<= MAX_TASK_DESCRIPTION_BYTES`).
    pub description: Option<String>,
    /// Optional updated task priority.
    pub priority: Option<TaskPriority>,
    /// Optional replacement acceptance criteria list.
    pub acceptance_criteria: Option<Vec<String>>,
    /// Optional replacement literal verification commands (`verification_contract.required_commands`).
    pub verification_commands: Option<Vec<String>>,
    /// Optional replacement likely/conflict file paths (normalized via `normalize_conflict_path`).
    pub likely_files: Option<Vec<String>>,
    /// Optional concise audit note persisted on the `TaskRevised` event.
    pub note: Option<String>,
}

/// Validated domain mutation eligible for atomic batched execution via [`Store::append_events_batch`].
///
/// Security-gated operations requiring cryptographic proofs, human approval authority,
/// or conflict-lock leases (`apply_review`, `complete_task`, `claim_task`, `transition_prd`)
/// are intentionally excluded so storage preserves zero bypass paths (`R002`, `R003`).
#[derive(Debug, Clone)]
pub enum BatchMutation {
    /// Create a new task in `drafted` state under an owning PRD.
    CreateTask(CreateTaskInput),
    /// Revise an existing task specification atomically as part of an approved PRD revision (`R006`, `T004`).
    ReviseTask(TaskRevisedData),
    /// Transition a task through the state machine.
    TransitionTask(TransitionTaskInput),
}

/// Explicit PRD revision and source digest verified inside the store write lock
/// before appending task-creation events during planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedPrdRevision {
    /// Expected monotonic PRD revision number.
    pub expected_revision: u64,
    /// Expected lowercase hex SHA-256 of the PRD source bytes.
    pub expected_source_sha256: String,
}

impl ExpectedPrdRevision {
    /// Construct a confirmation identity from an inspected [`PrdView`].
    #[must_use]
    pub fn from_prd(prd: &PrdView) -> Self {
        Self {
            expected_revision: prd.revision,
            expected_source_sha256: prd.content_sha256.clone(),
        }
    }
}

/// Parameters for reopening a `done` task as `claimed` for the submitting agent when a newer
/// submitted commit fails checks (`T103`, `T104`, `R013`).
#[derive(Debug, Clone)]
pub struct ReopenClaimInput {
    pub lease_ttl_secs: i64,
    pub max_age_secs: i64,
    pub session_id: Option<String>,
    pub branch: Option<String>,
    pub git_context: Option<ClaimGitContext>,
    pub host: Option<anvil_core::HostAttribution>,
}

fn validate_check_completed_data(data: &CheckCompletedData) -> Result<(), StoreError> {
    if data.result_id.trim().is_empty() {
        return Err(StoreError::InvalidCheckResult {
            reason: "result_id must be non-empty".to_owned(),
        });
    }
    if let Some(os) = data.os.as_deref() {
        anvil_core::validate_host_platform_label("HostOs", os)?;
    }
    if let Some(arch) = data.arch.as_deref() {
        anvil_core::validate_host_platform_label("HostArch", arch)?;
    }
    data.reuse_inputs
        .validate()
        .map_err(|reason| StoreError::InvalidCheckResult {
            reason: reason.to_owned(),
        })?;
    let expected_key = data.reuse_inputs.reuse_key()?;
    if data.reuse_key != expected_key {
        return Err(StoreError::InvalidCheckResult {
            reason: "reuse_key does not match canonical R004 reuse_inputs digest".to_owned(),
        });
    }
    Ok(())
}

enum PrdTransitionGuard<'a> {
    None,
    Inspected(&'a PrdView),
    ExpectedBase(&'a ExpectedPrdRevision),
}

enum BatchKind<'a> {
    Mixed,
    Manual,
    Plan {
        inspected: &'a PrdView,
        expected: &'a ExpectedPrdRevision,
        priorities: &'a [TaskPriority],
        task_types: &'a [anvil_core::TaskType],
        from_approved_snapshot: bool,
    },
    Transitions,
    Reopen {
        task: &'a TaskView,
        inspected: Option<&'a PrdView>,
    },
}

/// Input parameters for claiming a task lease.
#[derive(Debug, Clone)]
pub struct ClaimTaskInput {
    /// Target task ID.
    pub task_id: TaskId,
    /// Explicit claim ID (`CLM-...`).
    pub claim_id: ClaimId,
    /// Claim holder actor ID.
    pub holder: ActorId,
    /// Initial lease TTL in seconds.
    pub lease_ttl_secs: i64,
    /// Hard maximum claim age cutoff in seconds from acquisition (`<= 4x lease_ttl_secs`).
    pub max_claim_age_secs: i64,
    /// Persisted harness, session, and worktree identity metadata (`OQ001`, `R010`).
    pub identity: ClaimIdentity,
    /// Claim timestamp.
    pub now: Timestamp,
}

/// Input parameters for recording progress on an active claim.
#[derive(Debug, Clone)]
pub struct RecordProgressInput {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Claim holder actor ID.
    pub actor: ActorId,
    /// Optional expected generation for fail-fast `(task_id, generation)` discrimination.
    pub expected_generation: Option<u64>,
    /// Optional session ID for fail-fast session discrimination.
    pub session_id: Option<String>,
    /// Short phase label.
    pub phase: String,
    /// Progress summary text.
    pub summary: String,
    /// Repository-relative files touched (non-empty advances renewal eligibility; empty free-text notes never renew).
    pub files_touched: Vec<String>,
    /// Timestamp.
    pub now: Timestamp,
}

/// Input parameters for progress-gated claim renewal.
#[derive(Debug, Clone)]
pub struct RenewClaimInput {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claim holder actor ID.
    pub actor: ActorId,
    /// Optional expected generation for fail-fast `(task_id, generation)` discrimination.
    pub expected_generation: Option<u64>,
    /// Optional session ID for fail-fast session discrimination.
    pub session_id: Option<String>,
    /// Requested lease extension in seconds from `now`.
    pub lease_ttl_secs: i64,
    /// Renewal timestamp.
    pub now: Timestamp,
}

/// State matched by a caller's preview. A task-only preview tolerates
/// unrelated writes. A board preview also binds the log sequence and ID.
#[derive(Debug)]
pub struct ClaimPrecondition {
    pub task: TaskView,
    pub board_head: Option<(u64, Option<EventId>)>,
}

/// Exclusive per-task custody from Git inspection through lease creation or rollback.
/// This guard never holds the state writer lock during a network fetch.
#[derive(Debug)]
pub struct ClaimPreparation {
    _file: File,
    state_dir: PathBuf,
    task_id: TaskId,
    acknowledged_release: Option<ClaimId>,
    precondition: Option<ClaimPrecondition>,
    live: bool,
}

impl Drop for ClaimPreparation {
    fn drop(&mut self) {
        // A concurrent Unix `fork()` can keep this open file description alive until
        // `exec()`, so closing the parent's fd alone does not release `flock(LOCK_EX)`.
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort explicit unlock in Drop cannot propagate I/O errors"
        )]
        let _ = self._file.unlock();
    }
}

impl ClaimPreparation {
    /// Recheck preview state after Git preparation, under the writer lock.
    pub fn require_unchanged(&mut self, expected: ClaimPrecondition) {
        self.precondition = Some(expected);
    }

    /// A returning holder must explicitly acknowledge a forced handoff.
    /// The writer will verify this against the latest generation.
    pub fn acknowledge_release(&mut self, claim_id: ClaimId) {
        self.acknowledged_release = Some(claim_id);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RenewalPolicy {
    ActiveOnly,
    Explicit,
    Working,
}

enum PreparationLock {
    Wait,
    Try,
}

enum ClaimPlan {
    StateOnly,
    Prepared {
        expected_generation: u64,
        context: Option<ClaimGitContext>,
    },
    RefuseIfCleared,
}

pub(crate) struct SidecarLockGuard {
    _file: File,
}

impl Drop for SidecarLockGuard {
    fn drop(&mut self) {
        // A concurrent Unix `fork()` (e.g. `Command::process_group(0)` in another thread)
        // duplicates this open file description until `exec()`. Explicitly unlock before
        // closing the parent's fd so `flock(LOCK_EX)` releases immediately on Drop.
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort explicit unlock in Drop cannot propagate I/O errors"
        )]
        let _ = self._file.unlock();
    }
}

pub(crate) fn acquire_sidecar_lock(state_dir: &Path) -> Result<SidecarLockGuard, StoreError> {
    crate::prd_store::validate_native_state_path(state_dir)?;
    let lock_path = state_dir.join(STATE_LOCK_FILENAME);
    let (file, created) = open_regular_file(&lock_path, RegularOpenMode::ReadWriteOrCreate)?;
    if created {
        sync_dir(state_dir)?;
    }
    file.lock()?;
    Ok(SidecarLockGuard { _file: file })
}

/// Event-sourced storage handle owning a state directory
/// (`events.jsonl`, `audit.jsonl`, `state.db`, `state.lock`).
#[derive(Debug, Clone)]
pub struct Store {
    state_dir: PathBuf,
}

struct EvidenceCapture<'a> {
    generation: u64,
    session_id: Option<&'a str>,
    commit_sha: Option<String>,
    inspected: &'a PrdView,
}

impl Store {
    /// Initialize a brand-new v2 state directory (`events.jsonl`, `state.db`, `state.lock`).
    pub fn init(
        state_dir: impl AsRef<Path>,
        project_id: ProjectId,
        name: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
        policy: EvidenceGatePolicy,
    ) -> Result<Self, StoreError> {
        let dir = state_dir.as_ref().to_path_buf();
        crate::prd_store::validate_native_state_path(&dir)?;
        fs::create_dir_all(&dir)?;
        let lock = acquire_sidecar_lock(&dir)?;

        let events_path = dir.join(EVENTS_LOG_FILENAME);
        let audit_path = dir.join(AUDIT_LOG_FILENAME);
        let db_path = dir.join(STATE_DB_FILENAME);
        let events_exists = inspect_regular_file(&events_path)?;
        let db_exists = inspect_sqlite_files(&db_path)?;
        let _ = inspect_regular_file(&audit_path)?;
        if events_exists || db_exists {
            return Err(StoreError::AlreadyInitialized(dir.display().to_string()));
        }

        let mut conn = open_store_db(&db_path, true)?;
        let store = Self { state_dir: dir };
        let payload = EventPayload::ProjectInitialized(ProjectInitializedData {
            project_id,
            name: name.into(),
            policy,
        });
        let _ = store.append_and_project_locked(&lock, &mut conn, actor, now, payload)?;
        Ok(store)
    }

    /// Open an existing initialized v2 state directory.
    ///
    /// Automatically recovers under `state.lock` if `state.db` is missing or uses an older
    /// schema version (`0 < version < SCHEMA_VERSION`) when a verified `events.jsonl` exists.
    /// Refuses newer schema versions (`version > SCHEMA_VERSION`) fail-closed without mutating
    /// any file (`T007`).
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let dir = state_dir.as_ref().to_path_buf();
        crate::prd_store::validate_native_state_path(&dir)?;
        let events_path = dir.join(EVENTS_LOG_FILENAME);
        let audit_path = dir.join(AUDIT_LOG_FILENAME);
        let lock_path = dir.join(STATE_LOCK_FILENAME);
        let db_path = dir.join(STATE_DB_FILENAME);
        let events_exists = inspect_regular_file(&events_path)?;
        let db_exists = inspect_sqlite_files(&db_path)?;
        let _ = inspect_regular_file(&audit_path)?;
        let _ = inspect_regular_file(&lock_path)?;
        if !events_exists {
            return Err(StoreError::NotInitialized(dir.display().to_string()));
        }
        let store = Self { state_dir: dir };
        if !db_exists {
            let lock = acquire_sidecar_lock(&store.state_dir)?;
            let _ = store.ensure_store_recovered_locked(&lock, Timestamp::now(), false)?;
            return Ok(store);
        }
        match open_store_db(&db_path, false) {
            Ok(_conn) => Ok(store),
            Err(StoreError::UnsupportedSchemaVersion { found, expected })
                if found > 0 && found < expected =>
            {
                let lock = acquire_sidecar_lock(&store.state_dir)?;
                let _ = store.ensure_store_recovered_locked(&lock, Timestamp::now(), false)?;
                Ok(store)
            }
            Err(err) => Err(err),
        }
    }

    /// Run crash-recovery checks under `state.lock` (quarantining a truncated final log line,
    /// rebuilding an older or missing SQLite projection, or catching up a lagging projection
    /// from verified ahead `events.jsonl`). Returns `true` if any repair was performed.
    pub fn recover_if_needed(&self, now: Timestamp) -> Result<bool, StoreError> {
        let lock = acquire_sidecar_lock(&self.state_dir)?;
        let (_conn, repaired) = self.ensure_store_recovered_locked(&lock, now, true)?;
        Ok(repaired)
    }

    /// Perform an operator-approved repair under `state.lock`: reject newer schemas fail-closed,
    /// create a `0o700`/`0o600` non-symlink backup of all original state files under `state.lock`,
    /// quarantine any truncated final line in `events.jsonl`, and atomically rebuild `state.db`
    /// from the verified event log (`T110` / `R012`).
    pub fn repair_from_verified_log(
        state_dir: impl AsRef<Path>,
        now: Timestamp,
    ) -> Result<RepairReport, StoreError> {
        let dir = state_dir.as_ref().to_path_buf();
        crate::prd_store::validate_native_state_path(&dir)?;
        let events_path = dir.join(EVENTS_LOG_FILENAME);
        let db_path = dir.join(STATE_DB_FILENAME);
        if !inspect_regular_file(&events_path)? {
            return Err(StoreError::NotInitialized(dir.display().to_string()));
        }

        let lock = acquire_sidecar_lock(&dir)?;
        // Refuse newer schemas fail-closed BEFORE any backup, tail quarantine, or rebuild.
        if inspect_sqlite_files(&db_path)?
            && let Ok(found) = crate::schema::inspect_readonly_schema_version(&db_path)
            && found > SCHEMA_VERSION
        {
            return Err(StoreError::UnsupportedSchemaVersion {
                found,
                expected: SCHEMA_VERSION,
            });
        }

        // Create a lock-protected, symlink-safe 0700/0600 backup BEFORE any destructive change.
        let (backup_dir, backed_up_files) = create_repair_backup_locked(&dir, &lock, now)?;

        let scan = scan_and_verify_event_log(
            &events_path,
            ScanMode::RecoverTruncatedTail {
                state_dir: &dir,
                lock: &lock,
                now,
            },
        )?;
        let (mut conn, count) =
            rebuild_projection_from_events_locked(&dir, &db_path, &scan.events, &lock)?;
        let (last_event_seq, last_event_id) = verify_db_and_log_head(&events_path, &conn)?;
        let snapshot = projection::build_canonical_snapshot(&mut conn)?;

        record_store_notice_best_effort(
            &dir,
            "store_repaired",
            format!(
                "Repaired state.db projection from verified events.jsonl ({count} event(s), head seq={last_event_seq})."
            ),
            "anvil-rs doctor",
            now,
        );

        Ok(RepairReport {
            backup_dir,
            backed_up_files,
            events_replayed: count,
            last_event_seq,
            last_event_id: last_event_id.map(|id| id.to_string()),
            state_sha256: snapshot.state_sha256,
            quarantined_path: scan.quarantined_path,
        })
    }

    /// Return the root state directory path.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Return the path to `events.jsonl`.
    #[must_use]
    pub fn events_log_path(&self) -> PathBuf {
        self.state_dir.join(EVENTS_LOG_FILENAME)
    }

    /// Return the path to sibling `audit.jsonl`.
    #[must_use]
    pub fn audit_log_path(&self) -> PathBuf {
        self.state_dir.join(AUDIT_LOG_FILENAME)
    }

    /// Return the path to `state.db`.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join(STATE_DB_FILENAME)
    }

    /// Return the path to the sidecar `state.lock`.
    #[must_use]
    pub fn lock_path(&self) -> PathBuf {
        self.state_dir.join(STATE_LOCK_FILENAME)
    }

    /// Verify head parity between `events.jsonl` and `state.db` under `state.lock`.
    pub fn verify_head_parity(&self) -> Result<(u64, Option<EventId>), StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let conn = open_store_db(&self.db_path(), false)?;
        verify_db_and_log_head(&self.events_log_path(), &conn)
    }

    /// Read all diagnostic records from sibling `audit.jsonl` (returns empty if absent).
    pub fn read_audit_log(&self) -> Result<Vec<AuditRecord>, StoreError> {
        let audit_path = self.audit_log_path();
        if !inspect_regular_file(&audit_path)? {
            return Ok(Vec::new());
        }
        let (file, _) = open_regular_file(&audit_path, RegularOpenMode::ReadOnly)?;
        let mut reader = BufReader::new(file);
        let mut records = Vec::new();
        let mut line_no = 0usize;
        while let Some(line) = read_bounded_line(
            &mut reader,
            MAX_AUDIT_LINE_BYTES,
            "audit.jsonl",
            line_no + 1,
        )
        .map_err(|err| match err {
            StoreError::CorruptEventLog { line, reason, .. } => {
                StoreError::CorruptAuditLog { line, reason }
            }
            other => other,
        })? {
            line_no += 1;
            if line.trim().is_empty() {
                continue;
            }
            let record: AuditRecord =
                serde_json::from_str(&line).map_err(|e| StoreError::CorruptAuditLog {
                    line: line_no,
                    reason: format!("invalid audit.jsonl record: {e}"),
                })?;
            records.push(record);
        }
        Ok(records)
    }

    /// Explicitly record an idempotent no-op entry to sibling `audit.jsonl` under `state.lock`.
    ///
    /// Never writes to `events.jsonl` or mutates `state.db`.
    pub fn record_audit_noop(
        &self,
        actor: ActorId,
        action: impl Into<String>,
        target_id: impl Into<String>,
        reason: impl Into<String>,
        now: Timestamp,
    ) -> Result<AuditRecord, StoreError> {
        let action = sanitize_audit_text(&action.into(), MAX_AUDIT_ACTION_BYTES);
        let target_id = sanitize_audit_text(&target_id.into(), MAX_AUDIT_TARGET_ID_BYTES);
        if action.trim().is_empty() || target_id.trim().is_empty() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "audit action and target_id must be non-empty",
            )));
        }
        let lock = acquire_sidecar_lock(&self.state_dir)?;
        let record = AuditRecord {
            timestamp: now,
            kind: AuditKind::IdempotentNoOp,
            actor,
            action,
            target_id,
            event_id: None,
            reason: sanitize_audit_text(&reason.into(), MAX_AUDIT_REASON_BYTES),
        };
        self.append_audit_locked(&lock, &record)?;
        Ok(record)
    }

    /// Create a new PRD in `draft` state.
    pub fn create_prd(
        &self,
        prd_id: PrdId,
        title: impl Into<String>,
        content_sha256: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let target_id = prd_id.as_str().to_owned();
        let actor_ref = actor.clone();
        self.run_locked_mutation(&actor_ref, "prd_created", &target_id, now, |lock, conn| {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM prds WHERE prd_id = ?1",
                    params![prd_id.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Err(StoreError::AlreadyExists {
                    kind: "PRD",
                    id: prd_id.to_string(),
                });
            }

            let payload = EventPayload::PrdCreated(PrdCreatedData {
                prd_id,
                title: title.into(),
                content_sha256: content_sha256.into(),
            });
            self.append_and_project_locked(lock, conn, actor, now, payload)
        })
    }

    /// Transition an existing PRD status, enforcing explicit human approval authority
    /// for [`PrdStatus::Approved`].
    pub fn transition_prd(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.transition_prd_inner(
            prd_id,
            PrdTransitionGuard::None,
            to,
            note,
            authority,
            false,
            actor,
            now,
        )
    }

    /// Transition an existing PRD status only when the current persisted revision and source
    /// digest match `expected_base` under the store write lock (`T002`).
    ///
    /// Preserves all existing transition and human-approval authority checks.
    #[allow(clippy::too_many_arguments)]
    pub fn transition_prd_if_base(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        expected_base: &ExpectedPrdRevision,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.transition_prd_inner(
            prd_id,
            PrdTransitionGuard::ExpectedBase(expected_base),
            to,
            note,
            authority,
            false,
            actor,
            now,
        )
    }

    /// Approve exactly the inspected PRD with the normal transition, authority, and
    /// prerequisite-completion checks under `state.lock`.
    pub fn approve_inspected_prd(
        &self,
        inspected: &PrdView,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.approve_inspected_prd_with_options(inspected, note, authority, false, actor, now)
    }

    /// Approve exactly the inspected PRD under `state.lock`, with an explicit separate
    /// `force_prerequisites` flag (`R011`, `T109`).
    ///
    /// `force_prerequisites` bypasses ONLY the prerequisite-completion check; `check_inspected_prd`
    /// and `validate_prd_transition` (including `ApprovalAuthority`) are always enforced first.
    pub fn approve_inspected_prd_with_options(
        &self,
        inspected: &PrdView,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        force_prerequisites: bool,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.transition_prd_inner(
            &inspected.prd_id,
            PrdTransitionGuard::Inspected(inspected),
            PrdStatus::Approved,
            note,
            authority,
            force_prerequisites,
            actor,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn transition_prd_inner(
        &self,
        prd_id: &PrdId,
        guard: PrdTransitionGuard<'_>,
        to: PrdStatus,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        force_prerequisites: bool,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let actor_ref = actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "prd_status_changed",
            prd_id.as_str(),
            now,
            |lock, conn| {
                let existing = match projection::load_prd(conn, prd_id) {
                    Ok(prd) => Some(prd),
                    Err(StoreError::NotFound { kind: "PRD", .. }) => None,
                    Err(err) => return Err(err),
                };
                if let PrdTransitionGuard::ExpectedBase(expected) = guard {
                    check_prd_write_base(
                        prd_id,
                        &PrdWriteBase::Revision(expected.clone()),
                        existing.as_ref(),
                    )?;
                }
                let prd = existing.ok_or_else(|| StoreError::NotFound {
                    kind: "PRD",
                    id: prd_id.to_string(),
                })?;
                if let PrdTransitionGuard::Inspected(inspected) = guard {
                    self.check_inspected_prd(lock, inspected, &prd)?;
                }
                validate_prd_transition(prd.status, to, Some(&actor), authority)?;

                if to == PrdStatus::Approved
                    && !force_prerequisites
                    && !prd.prerequisites.is_empty()
                {
                    let eligibility = projection::compute_prd_eligibility(conn, prd_id)?;
                    if !eligibility.eligible {
                        let details: Vec<String> = eligibility
                            .unmet_prerequisites
                            .iter()
                            .map(|prereq| {
                                if prereq.missing {
                                    format!("{} (not submitted yet)", prereq.prd_id)
                                } else if prereq.open_task_count > 0 {
                                    let unit = if prereq.open_task_count == 1 {
                                        "task"
                                    } else {
                                        "tasks"
                                    };
                                    format!(
                                        "{} ({} open {unit})",
                                        prereq.prd_id, prereq.open_task_count
                                    )
                                } else if prereq.total_task_count == 0 {
                                    format!("{} (0 open tasks; not yet planned)", prereq.prd_id)
                                } else {
                                    match projection::load_prd(conn, &prereq.prd_id) {
                                        Ok(dep) if dep.status != PrdStatus::Approved => format!(
                                            "{} (status is {}; not approved)",
                                            prereq.prd_id, dep.status
                                        ),
                                        _ => format!(
                                            "{} (blocked by unmet prerequisites)",
                                            prereq.prd_id
                                        ),
                                    }
                                }
                            })
                            .collect();
                        return Err(StoreError::UnmetPrdPrerequisites {
                            prd_id: prd_id.to_string(),
                            unmet: eligibility.unmet_prerequisites,
                            reason: details.join(", "),
                        });
                    }
                }

                let (approved_markdown, approved_revision, approved_source_sha256) =
                    if to == PrdStatus::Approved && prd.material_sha256.is_some() {
                        let verified_md =
                            crate::prd_store::read_strict_verified_prd_copy_for_approval(
                                &self.state_dir,
                                &prd,
                            )?;
                        let parsed = anvil_core::parse_prd(&verified_md).map_err(|err| {
                            StoreError::PrdSourceUnavailable {
                                prd_id: prd.prd_id.to_string(),
                                revision: prd.revision,
                                expected_source_sha256: prd.content_sha256.clone(),
                                reason: format!(
                                    "verified PRD Markdown failed parsing before approval: {}",
                                    err.summary()
                                ),
                            }
                        })?;
                        let ineffective_tasks = anvil_core::tasks_without_effective_checks(&parsed);
                        if !ineffective_tasks.is_empty() {
                            let task_ids_display = ineffective_tasks
                                .iter()
                                .map(TaskId::as_str)
                                .collect::<Vec<_>>()
                                .join(", ");
                            return Err(StoreError::IneffectivePrdChecks {
                                prd_id: prd.prd_id.to_string(),
                                task_ids: ineffective_tasks,
                                task_ids_display,
                                hint: SMALL_CHECK_HINT,
                            });
                        }
                        (
                            Some(verified_md),
                            Some(prd.revision),
                            Some(prd.content_sha256.clone()),
                        )
                    } else {
                        (None, None, None)
                    };

                let payload = EventPayload::PrdStatusChanged(PrdStatusChangedData {
                    prd_id: prd_id.clone(),
                    from: prd.status,
                    to,
                    note,
                    approved_markdown,
                    approved_revision,
                    approved_source_sha256,
                });
                self.append_and_project_locked(lock, conn, actor, now, payload)
            },
        )
    }

    /// Inspect the current contract once before checking evidence. Only look up
    /// task origin when the approved Markdown has no entry for this task.
    pub fn inspect_evidence_source(
        &self,
        task: &TaskView,
        parsed: Option<&anvil_core::ParsedPrd>,
    ) -> Result<PrdView, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        let prd = projection::load_task_owner(&conn, &task.prd_id)?;
        let stale = |reason: &str| TransitionError::OwningPrdLineageMismatch {
            prd_id: task.prd_id.to_string(),
            reason: reason.to_owned(),
        };
        let Some(source) = parsed else {
            if prd.material_sha256.is_some() {
                return Err(
                    stale("Missing managed PRD. Restore the source or parse it again.").into(),
                );
            }
            return Ok(prd);
        };
        prd.validate_approval()?;
        if prd.content_sha256 != source.source_sha256
            || prd.material_sha256.as_ref() != Some(&source.material_sha256)
            || projection::load_prd_rich_context(&conn, prd.content_event_id.as_ref())?
                != source.rich_context
        {
            return Err(stale("Restore the managed PRD or parse it again.").into());
        }
        if !source
            .tasks
            .iter()
            .any(|entry| entry.id.as_str() == task.task_id.bare_part())
        {
            // Older logs and mixed batches have no origin. If the current
            // content predates creation, the missing task was never part of
            // this revision. A later revision makes that inference unsafe.
            let (origin, added_after_content): (Option<String>, bool) = conn.query_row(
                "SELECT json_extract(creation.payload_json, '$.data.origin'),
                        creation.seq > content.seq
                 FROM events_index AS creation JOIN events_index AS content
                   ON content.event_id = ?2
                 WHERE creation.action = 'task_created'
                   AND json_extract(creation.payload_json, '$.data.task_id') = ?1",
                params![
                    task.task_id.as_str(),
                    prd.content_event_id.as_ref().map(|id| id.as_str())
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let allowed_non_prd_origin =
                matches!(origin.as_deref(), Some("manual" | "closing_review"))
                    || (origin.is_none() && added_after_content);
            if !allowed_non_prd_origin {
                return Err(stale("The approved PRD omits a planned or historical task. Restore the task and approve the revised PRD before proceeding.").into());
            }
        }
        Ok(prd)
    }

    // Compare the snapshot and parsed source under the same lock as the append.
    // Metadata-only PRDs created without parsing have no managed Markdown file.
    fn check_evidence_source(
        &self,
        lock: &SidecarLockGuard,
        conn: &rusqlite::Connection,
        prd_id: &PrdId,
        inspected: &PrdView,
    ) -> Result<(), StoreError> {
        let current = projection::load_task_owner(conn, prd_id)?;
        if current.material_sha256.is_some() && current.approved_markdown.is_some() {
            if current != *inspected {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: current.prd_id.to_string(),
                    reason: "PRD state or source changed since inspection".to_owned(),
                }
                .into());
            }
            current.validate_approval()?;
            Self::check_inspected_approved_snapshot(inspected, &current)?;
        } else {
            self.check_inspected_prd(lock, inspected, &current)?;
            if current.material_sha256.is_some() {
                current.validate_approval()?;
            }
        }
        Ok(())
    }

    fn check_inspected_prd(
        &self,
        _lock: &SidecarLockGuard,
        inspected: &PrdView,
        current: &PrdView,
    ) -> Result<(), StoreError> {
        if current == inspected {
            if current.material_sha256.is_none() {
                return Ok(());
            }
            ensure_real_directory(&self.managed_prds_dir())?;
            let path = self.managed_prd_path(&current.prd_id);
            if crate::prd_store::read_managed_file_sha256(&path)? == current.content_sha256 {
                return Ok(());
            }
        }
        Err(TransitionError::OwningPrdLineageMismatch {
            prd_id: current.prd_id.to_string(),
            reason: "PRD state or source changed since inspection".to_owned(),
        }
        .into())
    }

    fn check_inspected_approved_snapshot(
        inspected: &PrdView,
        current: &PrdView,
    ) -> Result<(), StoreError> {
        if current == inspected
            && current.status == PrdStatus::Approved
            && current.approved_revision == Some(current.revision)
            && current.approved_content_sha256.as_deref() == Some(current.content_sha256.as_str())
            && current
                .approved_markdown
                .as_deref()
                .is_some_and(|md| anvil_core::sha256_hex(md.as_bytes()) == current.content_sha256)
        {
            return Ok(());
        }
        Err(TransitionError::OwningPrdLineageMismatch {
            prd_id: current.prd_id.to_string(),
            reason: "approved PRD snapshot changed or is unavailable".to_owned(),
        }
        .into())
    }

    /// Atomically allocate and publish a ready task. Its origin is part of the
    /// single durable event so replay never needs to infer approval or readiness.
    pub fn add_small_task(
        &self,
        title: &str,
        check: &str,
        files: &[String],
        actor: ActorId,
        now: Timestamp,
    ) -> Result<TaskId, StoreError> {
        self.add_small_task_with_type(
            title,
            check,
            files,
            anvil_core::TaskType::Feature,
            actor,
            now,
        )
    }

    /// Create an unplanned small task with explicit [`anvil_core::TaskType`].
    pub fn add_small_task_with_type(
        &self,
        title: &str,
        check: &str,
        files: &[String],
        task_type: anvil_core::TaskType,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<TaskId, StoreError> {
        let actor_ref = actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "task_created",
            TaskId::SMALL_LIST,
            now,
            |lock, conn| {
                let (task_id, payload) =
                    build_small_task_payload(conn, title, check, files, task_type)?;
                self.append_and_project_locked(lock, conn, actor, now, payload)?;
                Ok(task_id)
            },
        )
    }

    /// Atomically allocate and publish a ready corrective small task originating from a confirmed
    /// closing-review finding (`v0.6-delivery-closing:T104`, `R009`, `R010`).
    ///
    /// Carries the owning PRD's `prd_id` and explicit `priority`, is excluded from the unplanned
    /// count (`origin: Some(TaskOrigin::ClosingReview)`), and starts in `TaskStatus::Ready`
    /// without superseding the active closing review.
    #[allow(clippy::too_many_arguments)]
    pub fn add_closing_review_task(
        &self,
        prd_id: &PrdId,
        title: &str,
        description: &str,
        priority: anvil_core::TaskPriority,
        checks: &[String],
        files: &[String],
        actor: ActorId,
        now: Timestamp,
    ) -> Result<TaskId, StoreError> {
        let actor_ref = actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "task_created",
            prd_id.as_str(),
            now,
            |lock, conn| {
                let prd_exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM prds WHERE prd_id = ?1)",
                    params![prd_id.as_str()],
                    |row| row.get(0),
                )?;
                if !prd_exists {
                    return Err(StoreError::NotFound {
                        kind: "PRD",
                        id: prd_id.to_string(),
                    });
                }
                if projection::small_list_owner(conn)?.as_ref() == Some(prd_id) {
                    return Err(StoreError::InvalidTaskRevision {
                        task_id: prd_id.to_string(),
                        reason: "closing-review corrective task cannot belong to the unplanned small list"
                            .into(),
                    });
                }
                const CLOSING_REVIEW_TASK_ORDINAL_BASE: i64 = 9000;
                let mut ordinal: i64 = CLOSING_REVIEW_TASK_ORDINAL_BASE
                    + conn.query_row(
                        "SELECT COUNT(*) + 1 FROM tasks WHERE prd_id = ?1 AND closing_review = 1",
                        params![prd_id.as_str()],
                        |row| row.get::<_, i64>(0),
                    )?;
                let prd_slug = prd_id.as_str().strip_prefix("PRD-").unwrap_or(prd_id.as_str());
                let task_id = loop {
                    let candidate = TaskId::qualify(prd_slug, &format!("T{ordinal:03}"))?;
                    if !task_exists_in_db(conn, &candidate)? {
                        break candidate;
                    }
                    ordinal += 1;
                };
                let title =
                    validate_single_line_task_text(&task_id, "title", title, MAX_TITLE_BYTES)?;
                validate_safe_multiline_text_field("description", description, 4096, true)?;
                if checks.is_empty()
                    || checks.len() > anvil_core::verify::MAX_VERIFICATION_COMMANDS
                {
                    return Err(StoreError::InvalidTaskRevision {
                        task_id: task_id.to_string(),
                        reason: format!(
                            "closing-review task must declare 1..={} verification checks",
                            anvil_core::verify::MAX_VERIFICATION_COMMANDS
                        ),
                    });
                }
                let mut deduped_checks = Vec::with_capacity(checks.len());
                for raw_check in checks {
                    let check = validate_single_line_task_text(
                        &task_id,
                        "check",
                        raw_check,
                        MAX_COMMAND_BYTES,
                    )?;
                    if anvil_core::is_collect_only_test_command(&check) {
                        return Err(StoreError::InvalidTaskRevision {
                            task_id: task_id.to_string(),
                            reason: "collect-only or list-only commands cannot be closing-review checks"
                                .into(),
                        });
                    }
                    if !deduped_checks.contains(&check) {
                        deduped_checks.push(check);
                    }
                }
                if files.len() > MAX_TASK_CONFLICT_FILES
                    || files
                        .iter()
                        .any(|file| contains_disallowed_secret_input(file))
                {
                    return Err(StoreError::InvalidTaskRevision {
                        task_id: task_id.to_string(),
                        reason: "Too many file paths or a path contains a secret literal.".into(),
                    });
                }
                let files = files
                    .iter()
                    .map(|path| path.trim_end_matches('/').to_owned())
                    .collect::<Vec<_>>();
                let payload = EventPayload::TaskCreated(TaskCreatedData {
                    origin: Some(anvil_core::TaskOrigin::ClosingReview),
                    task_id: task_id.clone(),
                    prd_id: prd_id.clone(),
                    acceptance_criteria: vec![title.clone()],
                    title,
                    description: description.to_owned(),
                    priority: Some(priority),
                    conflict_files: projection::normalize_unique_paths(&files)?,
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: deduped_checks,
                        ..VerificationContract::default()
                    },
                    approved_prd_revision: None,
                    task_type: None,
                });
                self.append_and_project_locked(lock, conn, actor, now, payload)?;
                Ok(task_id)
            },
        )
    }

    /// Create a new task in `drafted` state under an owning PRD.
    pub fn create_task(
        &self,
        input: CreateTaskInput,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.create_task_inner(input, String::new(), None, None, actor, now)
    }

    /// Create a new task in `drafted` state with explicit description and priority metadata (`R007`).
    pub fn create_task_with_metadata(
        &self,
        input: CreateTaskInput,
        description: String,
        priority: TaskPriority,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.create_task_inner(input, description, Some(priority), None, actor, now)
    }

    /// Create a new task in `drafted` state with explicit description, priority, and task type metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn create_task_with_metadata_and_type(
        &self,
        input: CreateTaskInput,
        description: String,
        priority: TaskPriority,
        task_type: anvil_core::TaskType,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let stored_type = (task_type != anvil_core::TaskType::Feature).then_some(task_type);
        self.create_task_inner(input, description, Some(priority), stored_type, actor, now)
    }

    fn create_task_inner(
        &self,
        input: CreateTaskInput,
        description: String,
        priority: Option<TaskPriority>,
        task_type: Option<anvil_core::TaskType>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let target_id = input.task_id.as_str().to_owned();
        let actor_ref = actor.clone();
        self.run_locked_mutation(&actor_ref, "task_created", &target_id, now, |lock, conn| {
            let _ = projection::load_prd(conn, &input.prd_id)?;
            if task_creation_conflicts(conn, &input)? {
                return Err(StoreError::AlreadyExists {
                    kind: "Task",
                    id: input.task_id.to_string(),
                });
            }
            let conflict_files = projection::normalize_unique_paths(&input.conflict_files)?;
            let conflict_groups = claims::normalize_unique_conflict_groups(&input.conflict_groups)?;
            validate_task_creation_inputs(&input, &description)?;
            let payload = EventPayload::TaskCreated(TaskCreatedData {
                origin: Some(anvil_core::TaskOrigin::Manual),
                task_id: input.task_id,
                prd_id: input.prd_id,
                title: input.title,
                description,
                priority,
                acceptance_criteria: input.acceptance_criteria,
                conflict_files,
                conflict_groups,
                depends_on: input.depends_on,
                verification_contract: input.verification_contract,
                approved_prd_revision: None,
                task_type,
            });
            self.append_and_project_locked(lock, conn, actor, now, payload)
        })
    }

    /// Optimistically revise editable task metadata by appending a v2 `TaskRevised` event (`R007`).
    ///
    /// Enforces:
    /// - editable task status (`proposed`, `drafted`, `reviewed`, `ready`, `rejected`) without an active claim,
    /// - exact optimistic CAS preconditions (`expected_revision`, optional `expected_status`, and
    ///   optional `expected_updated_at`),
    /// - non-empty field patch with bounded, control/bidi/secret-free text and canonicalized
    ///   `likely_files`,
    /// - readiness-contract preservation when revising a `reviewed` or `ready` task (cannot empty
    ///   `acceptance_criteria` or `verification_commands`),
    /// - atomic `events.jsonl` fsync + `BEGIN IMMEDIATE` SQLite projection advancing `revision`.
    pub fn revise_task(
        &self,
        input: ReviseTaskInput,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let target_id = input.task_id.as_str().to_owned();
        let actor_ref = actor.clone();
        self.run_locked_mutation(&actor_ref, "task_revised", &target_id, now, |lock, conn| {
            let task = projection::load_task(conn, &input.task_id)?;

            if !task.status.is_editable() {
                return Err(StoreError::TaskNotEditable {
                    task_id: task.task_id.to_string(),
                    status: task.status.to_string(),
                    reason: "task cannot be edited while claimed, in progress, blocked, under review, accepted, or terminal".to_owned(),
                });
            }
            if let Some(ref cid) = task.active_claim_id {
                return Err(StoreError::TaskNotEditable {
                    task_id: task.task_id.to_string(),
                    status: task.status.to_string(),
                    reason: format!("release active claim {cid} before revising task specification"),
                });
            }

            if task.revision != input.expected_revision {
                return Err(StoreError::TaskRevisionConflict {
                    task_id: task.task_id.to_string(),
                    expected_revision: input.expected_revision,
                    actual_revision: task.revision,
                    reason: format!(
                        "expected revision {}, found {}",
                        input.expected_revision, task.revision
                    ),
                });
            }
            if let Some(expected_status) = input.expected_status
                && expected_status != task.status
            {
                return Err(StoreError::TaskRevisionConflict {
                    task_id: task.task_id.to_string(),
                    expected_revision: input.expected_revision,
                    actual_revision: task.revision,
                    reason: format!(
                        "expected status {expected_status}, found {}",
                        task.status
                    ),
                });
            }
            if let Some(expected_updated_at) = input.expected_updated_at
                && expected_updated_at != task.updated_at
            {
                return Err(StoreError::TaskRevisionConflict {
                    task_id: task.task_id.to_string(),
                    expected_revision: input.expected_revision,
                    actual_revision: task.revision,
                    reason: format!(
                        "expected updated_at {}, found {}",
                        expected_updated_at.to_rfc3339_z(),
                        task.updated_at.to_rfc3339_z()
                    ),
                });
            }

            if input.title.is_none()
                && input.description.is_none()
                && input.priority.is_none()
                && input.acceptance_criteria.is_none()
                && input.verification_commands.is_none()
                && input.likely_files.is_none()
            {
                return Err(StoreError::InvalidTaskRevision {
                    task_id: task.task_id.to_string(),
                    reason: "revision must specify at least one editable field".to_owned(),
                });
            }

            let title = match input.title {
                Some(raw) => Some(validate_single_line_task_text(
                    &task.task_id,
                    "title",
                    &raw,
                    MAX_TITLE_BYTES,
                )?),
                None => None,
            };

            let description = match input.description {
                Some(raw) => {
                    validate_multiline_task_text(
                        &task.task_id,
                        "description",
                        &raw,
                        MAX_TASK_DESCRIPTION_BYTES,
                    )?;
                    Some(raw)
                }
                None => None,
            };

            let acceptance_criteria = match input.acceptance_criteria {
                Some(items) => {
                    if items.len() > MAX_TASK_ACCEPTANCE_CRITERIA {
                        return Err(StoreError::InvalidTaskRevision {
                            task_id: task.task_id.to_string(),
                            reason: format!(
                                "acceptance_criteria count {} exceeds maximum {}",
                                items.len(),
                                MAX_TASK_ACCEPTANCE_CRITERIA
                            ),
                        });
                    }
                    let mut clean = Vec::with_capacity(items.len());
                    for item in items {
                        clean.push(validate_single_line_task_text(
                            &task.task_id,
                            "acceptance_criteria item",
                            &item,
                            MAX_TASK_CRITERION_BYTES,
                        )?);
                    }
                    Some(clean)
                }
                None => None,
            };

            let verification_commands = match input.verification_commands {
                Some(cmds) => {
                    if cmds.len() > MAX_VERIFICATION_COMMANDS {
                        return Err(StoreError::InvalidTaskRevision {
                            task_id: task.task_id.to_string(),
                            reason: format!(
                                "verification_commands count {} exceeds maximum {}",
                                cmds.len(),
                                MAX_VERIFICATION_COMMANDS
                            ),
                        });
                    }
                    let mut clean = Vec::with_capacity(cmds.len());
                    for cmd in cmds {
                        clean.push(validate_single_line_task_text(
                            &task.task_id,
                            "verification_commands item",
                            &cmd,
                            MAX_COMMAND_BYTES,
                        )?);
                    }
                    if task.unplanned
                        && (clean.is_empty()
                            || clean.iter().any(|cmd| !anvil_core::gates::is_effective_small_check(cmd)))
                    {
                        return Err(StoreError::InvalidTaskRevision {
                            task_id: task.task_id.to_string(),
                            reason: SMALL_CHECK_HINT.into(),
                        });
                    }
                    Some(clean)
                }
                None => None,
            };

            let conflict_files = match input.likely_files {
                Some(files) => {
                    if files.len() > MAX_TASK_CONFLICT_FILES {
                        return Err(StoreError::InvalidTaskRevision {
                            task_id: task.task_id.to_string(),
                            reason: format!(
                                "likely_files count {} exceeds maximum {}",
                                files.len(),
                                MAX_TASK_CONFLICT_FILES
                            ),
                        });
                    }
                    let normalized = projection::normalize_unique_paths(&files)?;
                    for path in &normalized {
                        if contains_disallowed_secret_input(path) {
                            return Err(StoreError::InvalidTaskRevision {
                                task_id: task.task_id.to_string(),
                                reason: "likely_files cannot contain secret literals".to_owned(),
                            });
                        }
                    }
                    Some(normalized)
                }
                None => None,
            };

            let note = match input.note {
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        validate_multiline_task_text(
                            &task.task_id,
                            "note",
                            trimmed,
                            MAX_TASK_REVISION_NOTE_BYTES,
                        )?;
                        Some(trimmed.to_owned())
                    }
                }
                None => None,
            };

            if matches!(task.status, TaskStatus::Reviewed | TaskStatus::Ready) {
                let effective_criteria = acceptance_criteria
                    .as_deref()
                    .unwrap_or(&task.acceptance_criteria);
                let effective_commands = verification_commands
                    .as_deref()
                    .unwrap_or(&task.verification_contract.required_commands);
                if effective_criteria.is_empty()
                    || effective_criteria.iter().any(|c| c.trim().is_empty())
                {
                    return Err(StoreError::InvalidTaskRevision {
                        task_id: task.task_id.to_string(),
                        reason: format!(
                            "cannot clear acceptance_criteria while task is in {} status",
                            task.status
                        ),
                    });
                }
                if effective_commands.is_empty()
                    || effective_commands.iter().any(|c| c.trim().is_empty())
                {
                    return Err(StoreError::InvalidTaskRevision {
                        task_id: task.task_id.to_string(),
                        reason: format!(
                            "cannot clear verification_commands while task is in {} status",
                            task.status
                        ),
                    });
                }
            }

            let next_revision = task
                .revision
                .checked_add(1)
                .filter(|&rev| i64::try_from(rev).is_ok())
                .ok_or_else(|| StoreError::InvalidTaskRevision {
                    task_id: task.task_id.to_string(),
                    reason: "task revision counter overflow".to_owned(),
                })?;

            let payload = EventPayload::TaskRevised(TaskRevisedData {
                task_id: task.task_id,
                revision: next_revision,
                title,
                description,
                priority: input.priority,
                task_type: None,
                acceptance_criteria,
                verification_commands,
                conflict_files,
                depends_on: None,
                approved_prd_revision: None,
                resubmission_required_revision: None,
                note,
            });
            self.append_and_project_locked(lock, conn, actor, now, payload)
        })
    }

    /// Atomically execute a batch of validated domain mutations under a single `state.lock`
    /// acquisition, a single head-parity check, one buffered `events.jsonl` write + `sync_all()`,
    /// and one SQLite `BEGIN IMMEDIATE` transaction (`R003`, `A003`).
    ///
    /// All domain invariants, duplicate checks, state-machine
    /// transitions, and event-line limits are validated in memory before any byte is written
    /// to `events.jsonl`. If any mutation in the batch fails validation, zero bytes are
    /// appended to `events.jsonl` and zero rows are written to `state.db`.
    ///
    /// Returns an empty `Vec` without touching disk if `mutations` is empty.
    pub fn append_events_batch(
        &self,
        mutations: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.run_batch_mutations(mutations, actor, now, BatchKind::Mixed)
    }

    /// Atomically append a batch of validated domain mutations only if the authoritative
    /// head event sequence equals `expected_seq` under `state.lock` (`R009`).
    ///
    /// Rejects any stale or future `expected_seq` with [`StoreError::SequenceConflict`]
    /// before writing any byte to `events.jsonl` or mutating `state.db`.
    pub fn append_events_cas(
        &self,
        expected_seq: u64,
        mutations: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.run_batch_mutations_with_cas(
            Some(expected_seq),
            mutations,
            actor,
            now,
            BatchKind::Mixed,
        )
    }

    /// Read and hash-chain-verify committed events strictly after `after_seq` (`seq > after_seq`),
    /// optionally bounded to at most `limit` events (`R009`).
    ///
    /// Bounds the scan lock-free to the committed `state.db` head `(seq, event_id)` read in a
    /// consistent WAL snapshot, verifying hash-chain and `EventId` parity up to that committed
    /// head while ignoring any uncommitted trailing bytes from a concurrent writer.
    pub fn read_events(
        &self,
        after_seq: u64,
        limit: Option<usize>,
    ) -> Result<Vec<Event>, StoreError> {
        let mut conn = open_store_db(&self.db_path(), false)?;
        read_committed_events_on_conn(&self.events_log_path(), &mut conn, after_seq, limit)
    }

    /// Atomically create multiple tasks in `drafted` state in a single lock, fsync, and SQLite
    /// transaction (`R003`).
    ///
    /// Rejects the entire batch with zero partial writes if any owning PRD is missing, any
    /// `task_id` already exists (in `state.db` or duplicated within `inputs`), or any
    /// conflict path/group fails normalization.
    pub fn create_tasks_batch(
        &self,
        inputs: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        let mutations = inputs.into_iter().map(BatchMutation::CreateTask).collect();
        self.run_batch_mutations(mutations, actor, now, BatchKind::Manual)
    }

    /// Persist a plan only while the inspected PRD and its approval are still current.
    pub fn create_planned_tasks(
        &self,
        inspected: &PrdView,
        inputs: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.create_plan_with_extras(inspected, inputs, Vec::new(), actor, now)
    }

    /// Commit Markdown tasks and independent additions in a single inspected plan.
    pub fn create_plan_with_extras(
        &self,
        inspected: &PrdView,
        planned: Vec<CreateTaskInput>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        let planned = planned
            .into_iter()
            .map(|task| (task, TaskPriority::default()))
            .collect();
        self.create_prioritized_plan(inspected, planned, extras, actor, now)
    }

    /// Validate and promote Markdown tasks in the same batch as creation.
    /// Advisory extras have no approved checks and remain manual drafts.
    pub fn create_prioritized_plan(
        &self,
        inspected: &PrdView,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        let expected = ExpectedPrdRevision::from_prd(inspected);
        self.create_prioritized_plan_for_revision(inspected, &expected, planned, extras, actor, now)
    }

    /// Validate and promote Markdown tasks in the same batch as creation, comparing
    /// `expected.expected_revision` and `expected.expected_source_sha256` inside the store
    /// write lock before appending any task-creation events.
    /// Advisory extras have no approved checks and remain manual drafts.
    #[allow(clippy::too_many_arguments)]
    pub fn create_prioritized_plan_for_revision(
        &self,
        inspected: &PrdView,
        expected: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.create_prioritized_plan_inner(inspected, expected, planned, extras, actor, now, false)
    }

    /// Atomically commit a planned task batch strictly from the stored `approved_markdown`
    /// snapshot (`R004`, `T104`), verifying the approved snapshot under the write lock without
    /// reading any editable file on disk.
    #[allow(clippy::too_many_arguments)]
    pub fn create_prioritized_plan_from_approved_revision(
        &self,
        inspected: &PrdView,
        expected: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.create_prioritized_plan_inner(inspected, expected, planned, extras, actor, now, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_prioritized_plan_inner(
        &self,
        inspected: &PrdView,
        expected: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
        from_approved_snapshot: bool,
    ) -> Result<Vec<Event>, StoreError> {
        if planned
            .iter()
            .map(|(task, _)| task)
            .chain(&extras)
            .any(|task| task.prd_id != inspected.prd_id)
        {
            return Err(TransitionError::OwningPrdLineageMismatch {
                prd_id: inspected.prd_id.to_string(),
                reason: "plan contains tasks for another PRD".to_owned(),
            }
            .into());
        }
        // Keep TaskCreated replaying to Drafted for historical plans. The
        // ordinary transitions validate the contract before any event is written.
        let mut priorities = Vec::with_capacity(planned.len());
        let mut mutations = Vec::with_capacity(planned.len() * 3 + extras.len());
        let mut promotions = Vec::with_capacity(planned.len() * 2);
        for (task, priority) in planned {
            priorities.push(priority);
            for to in [TaskStatus::Reviewed, TaskStatus::Ready] {
                promotions.push(BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: task.task_id.clone(),
                    to,
                    reason: None,
                }));
            }
            mutations.push(BatchMutation::CreateTask(task));
        }
        mutations.extend(extras.into_iter().map(BatchMutation::CreateTask));
        mutations.extend(promotions);
        let kind = BatchKind::Plan {
            inspected,
            expected,
            priorities: &priorities,
            task_types: &[],
            from_approved_snapshot,
        };
        self.run_batch_mutations(mutations, actor, now, kind)
    }

    /// Atomically apply an approved PRD revision to the task table in a single transaction (`R006`, `T004`):
    /// creates added tasks (and promotes them to `ready`), revises changed pre-claim tasks in place,
    /// marks changed active tasks as requiring a fresh submission while preserving active claims,
    /// withdraws removed pre-claim tasks, and records zero events when nothing changed.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_approved_revision_plan(
        &self,
        inspected: &PrdView,
        expected: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        revisions: Vec<TaskRevisedData>,
        withdrawals: Vec<TransitionTaskInput>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
        from_approved_snapshot: bool,
    ) -> Result<Vec<Event>, StoreError> {
        let typed = planned
            .into_iter()
            .map(|(task, priority)| (task, priority, anvil_core::TaskType::Feature))
            .collect();
        self.apply_approved_revision_plan_with_types(
            inspected,
            expected,
            typed,
            revisions,
            withdrawals,
            extras,
            actor,
            now,
            from_approved_snapshot,
        )
    }

    /// Atomically apply an approved PRD revision while preserving each planned task's parsed
    /// [`anvil_core::TaskType`] (`v0.7-central-hub:T005`, `F006`).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_approved_revision_plan_with_types(
        &self,
        inspected: &PrdView,
        expected: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority, anvil_core::TaskType)>,
        revisions: Vec<TaskRevisedData>,
        withdrawals: Vec<TransitionTaskInput>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
        from_approved_snapshot: bool,
    ) -> Result<Vec<Event>, StoreError> {
        if planned
            .iter()
            .map(|(task, _, _)| task)
            .chain(&extras)
            .any(|task| task.prd_id != inspected.prd_id)
        {
            return Err(TransitionError::OwningPrdLineageMismatch {
                prd_id: inspected.prd_id.to_string(),
                reason: "plan contains tasks for another PRD".to_owned(),
            }
            .into());
        }
        let mut priorities = Vec::with_capacity(planned.len());
        let mut task_types = Vec::with_capacity(planned.len());
        let mut mutations = Vec::with_capacity(
            planned.len() * 3 + revisions.len() + withdrawals.len() + extras.len(),
        );
        let mut promotions = Vec::with_capacity(planned.len() * 2);
        for (task, priority, task_type) in planned {
            priorities.push(priority);
            task_types.push(task_type);
            for to in [TaskStatus::Reviewed, TaskStatus::Ready] {
                promotions.push(BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: task.task_id.clone(),
                    to,
                    reason: None,
                }));
            }
            mutations.push(BatchMutation::CreateTask(task));
        }
        mutations.extend(extras.into_iter().map(BatchMutation::CreateTask));
        mutations.extend(promotions);
        mutations.extend(revisions.into_iter().map(BatchMutation::ReviseTask));
        mutations.extend(withdrawals.into_iter().map(BatchMutation::TransitionTask));
        let kind = BatchKind::Plan {
            inspected,
            expected,
            priorities: &priorities,
            task_types: &task_types,
            from_approved_snapshot,
        };
        self.run_batch_mutations(mutations, actor, now, kind)
    }

    /// Atomically apply multiple task status transitions in a single lock, fsync, and SQLite
    /// transaction (`R003`).
    ///
    /// Tracks intra-batch status progression so multi-step transitions for the same task
    /// (for example `drafted -> reviewed` followed by `reviewed -> ready`) execute atomically.
    /// Rejects the entire batch with zero partial writes if any transition violates the state
    /// machine, owning-PRD approval lineage, or readiness contract.
    pub fn transition_tasks_batch(
        &self,
        transitions: Vec<TransitionTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        let mutations = transitions
            .into_iter()
            .map(BatchMutation::TransitionTask)
            .collect();
        self.run_batch_mutations(mutations, actor, now, BatchKind::Transitions)
    }

    /// Only the inspected rejection can be returned to the ready queue.
    /// Validate the whole transition chain before recording any of it.
    pub fn reopen_rejected_task(
        &self,
        task: &TaskView,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(TransitionError::ReasonRequired {
                target: TaskStatus::Ready.to_string(),
            }
            .into());
        }
        validate_multiline_task_text(
            &task.task_id,
            "reason",
            reason,
            MAX_TASK_REVISION_NOTE_BYTES,
        )?;
        if task.status != TaskStatus::Rejected {
            return Err(TransitionError::InvalidTaskTransition {
                from: task.status.to_string(),
                to: TaskStatus::Ready.to_string(),
            }
            .into());
        }
        let inspected = (!task.unplanned)
            .then(|| self.get_prd(&task.prd_id))
            .transpose()?;
        let mutations = [TaskStatus::Drafted, TaskStatus::Reviewed, TaskStatus::Ready]
            .into_iter()
            .map(|to| {
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: task.task_id.clone(),
                    to,
                    reason: (to == TaskStatus::Drafted).then(|| reason.to_owned()),
                })
            })
            .collect();
        self.run_batch_mutations(
            mutations,
            actor,
            now,
            BatchKind::Reopen {
                task,
                inspected: inspected.as_ref(),
            },
        )?;
        Ok(())
    }

    fn run_batch_mutations(
        &self,
        mutations: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
        kind: BatchKind<'_>,
    ) -> Result<Vec<Event>, StoreError> {
        self.run_batch_mutations_with_cas(None, mutations, actor, now, kind)
    }

    fn run_batch_mutations_with_cas(
        &self,
        expected_seq: Option<u64>,
        mutations: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
        kind: BatchKind<'_>,
    ) -> Result<Vec<Event>, StoreError> {
        use anvil_core::TaskOrigin;
        let (audit_action, inspected_prd, expected_prd, from_approved_snapshot) = match kind {
            BatchKind::Mixed => ("events_batch", None, None, false),
            BatchKind::Manual => ("task_created_batch", None, None, false),
            BatchKind::Plan {
                inspected,
                expected,
                from_approved_snapshot,
                ..
            } => (
                "task_created_batch",
                Some(inspected),
                Some(expected),
                from_approved_snapshot,
            ),
            BatchKind::Transitions => ("task_status_changed_batch", None, None, false),
            BatchKind::Reopen { inspected, .. } => {
                ("task_status_changed_batch", inspected, None, false)
            }
        };
        if mutations.is_empty() && inspected_prd.is_none() && expected_seq.is_none() {
            return Ok(Vec::new());
        }
        let actor_ref = actor.clone();
        self.run_locked_mutation(&actor_ref, audit_action, "*", now, |lock, conn| {
            if let Some(expected) = expected_seq {
                let (actual_seq, _) = verify_db_and_log_head(&self.events_log_path(), conn)?;
                if actual_seq != expected {
                    return Err(StoreError::SequenceConflict {
                        expected_seq: expected,
                        actual_seq,
                    });
                }
            }
            if mutations.is_empty() && inspected_prd.is_none() {
                return Ok(Vec::new());
            }
            let mut prd_cache: HashMap<PrdId, (PrdView, PrdApprovalLineage)> = HashMap::new();
            if let Some(inspected) = inspected_prd {
                let prd = projection::load_prd(conn, &inspected.prd_id)?;
                if let Some(expected) = expected_prd
                    && (prd.revision != expected.expected_revision
                        || prd.content_sha256 != expected.expected_source_sha256)
                {
                    return Err(TransitionError::OwningPrdLineageMismatch {
                        prd_id: prd.prd_id.to_string(),
                        reason: format!(
                            "PRD revision or source digest changed before plan commit (expected revision={} sha256={}, actual revision={} sha256={})",
                            expected.expected_revision,
                            expected.expected_source_sha256,
                            prd.revision,
                            prd.content_sha256,
                        ),
                    }
                    .into());
                }
                if from_approved_snapshot {
                    Self::check_inspected_approved_snapshot(inspected, &prd)?;
                } else {
                    self.check_inspected_prd(lock, inspected, &prd)?;
                }
                let lineage = prd_approval_lineage_from_view(&prd);
                lineage.validate_approved(&prd.prd_id)?;
                prd_cache.insert(prd.prd_id.clone(), (prd, lineage));
            }
            let mut task_cache: HashMap<TaskId, SimulatedBatchTask> = HashMap::new();
            let mut revised_task_ids: std::collections::HashSet<TaskId> =
                std::collections::HashSet::new();
            let mut policy: Option<EvidenceGatePolicy> = None;
            let mut project_id: Option<ProjectId> = None;
            let mut payloads = Vec::with_capacity(mutations.len());

            let small_owner = projection::small_list_owner(conn)?;
            let mut small_local_ids = std::collections::HashSet::new();
            for (index, mutation) in mutations.into_iter().enumerate() {
                match mutation {
                    BatchMutation::CreateTask(input) => {
                        if small_owner.as_ref() == Some(&input.prd_id)
                            || !prd_cache.contains_key(&input.prd_id)
                        {
                            let prd = projection::load_prd(conn, &input.prd_id)?;
                            let lineage = prd_approval_lineage_from_view(&prd);
                            prd_cache.insert(input.prd_id.clone(), (prd, lineage));
                        }
                        if task_cache.contains_key(&input.task_id)
                            || (input.prd_id.as_str() == "PRD-small"
                                && !small_local_ids.insert(input.task_id.bare_part().to_owned()))
                            || task_creation_conflicts(conn, &input)?
                        {
                            return Err(StoreError::AlreadyExists {
                                kind: "Task",
                                id: input.task_id.to_string(),
                            });
                        }
                        let conflict_files =
                            projection::normalize_unique_paths(&input.conflict_files)?;
                        let conflict_groups =
                            claims::normalize_unique_conflict_groups(&input.conflict_groups)?;
                        validate_task_creation_inputs(&input, "")?;

                        task_cache.insert(
                            input.task_id.clone(),
                            SimulatedBatchTask {
                                unplanned: false,
                                prd_id: input.prd_id.clone(),
                                title: input.title.clone(),
                                status: TaskStatus::Drafted,
                                acceptance_criteria: input.acceptance_criteria.clone(),
                                verification_contract: input.verification_contract.clone(),
                                active_claim_id: None,
                                active_claim_holder: None,
                            },
                        );

                        let (origin, priority, task_type) = match kind {
                            BatchKind::Plan {
                                priorities,
                                task_types,
                                ..
                            } => match priorities.get(index) {
                                Some(priority) => {
                                    let stored_type = task_types
                                        .get(index)
                                        .copied()
                                        .filter(|t| *t != anvil_core::TaskType::Feature);
                                    (Some(TaskOrigin::Planned), Some(*priority), stored_type)
                                }
                                None => (Some(TaskOrigin::Manual), None, None),
                            },
                            BatchKind::Manual => (Some(TaskOrigin::Manual), None, None),
                            BatchKind::Mixed
                            | BatchKind::Transitions
                            | BatchKind::Reopen { .. } => (None, None, None),
                        };
                        payloads.push(EventPayload::TaskCreated(TaskCreatedData {
                            origin,
                            task_id: input.task_id,
                            prd_id: input.prd_id,
                            title: input.title,
                            description: String::new(),
                            priority,
                            acceptance_criteria: input.acceptance_criteria,
                            conflict_files,
                            conflict_groups,
                            depends_on: input.depends_on,
                            verification_contract: input.verification_contract,
                            approved_prd_revision: inspected_prd.map(|p| p.revision),
                            task_type,
                        }));
                    }
                    BatchMutation::ReviseTask(mut data) => {
                        if !revised_task_ids.insert(data.task_id.clone()) {
                            return Err(StoreError::InvalidTaskRevision {
                                task_id: data.task_id.to_string(),
                                reason: "duplicate task revision in batch".to_owned(),
                            });
                        }
                        let task = projection::load_task(conn, &data.task_id)?;
                        if let BatchKind::Plan { inspected, .. } = kind
                            && task.prd_id != inspected.prd_id
                        {
                            return Err(TransitionError::OwningPrdLineageMismatch {
                                prd_id: inspected.prd_id.to_string(),
                                reason: format!(
                                    "plan revision target {} belongs to PRD {}",
                                    data.task_id, task.prd_id
                                ),
                            }
                            .into());
                        }
                        if let Some(ref raw) = data.title {
                            data.title = Some(validate_single_line_task_text(
                                &task.task_id,
                                "title",
                                raw,
                                MAX_TITLE_BYTES,
                            )?);
                        }
                        if let Some(ref raw) = data.description {
                            validate_multiline_task_text(
                                &task.task_id,
                                "description",
                                raw,
                                MAX_TASK_DESCRIPTION_BYTES,
                            )?;
                        }
                        if let Some(ref items) = data.acceptance_criteria {
                            if items.len() > MAX_TASK_ACCEPTANCE_CRITERIA {
                                return Err(StoreError::InvalidTaskRevision {
                                    task_id: task.task_id.to_string(),
                                    reason: format!(
                                        "acceptance_criteria count {} exceeds maximum {}",
                                        items.len(),
                                        MAX_TASK_ACCEPTANCE_CRITERIA
                                    ),
                                });
                            }
                            let mut clean = Vec::with_capacity(items.len());
                            for item in items {
                                clean.push(validate_single_line_task_text(
                                    &task.task_id,
                                    "acceptance_criteria item",
                                    item,
                                    MAX_TASK_CRITERION_BYTES,
                                )?);
                            }
                            data.acceptance_criteria = Some(clean);
                        }
                        if let Some(ref cmds) = data.verification_commands {
                            if cmds.len() > MAX_VERIFICATION_COMMANDS {
                                return Err(StoreError::InvalidTaskRevision {
                                    task_id: task.task_id.to_string(),
                                    reason: format!(
                                        "verification_commands count {} exceeds maximum {}",
                                        cmds.len(),
                                        MAX_VERIFICATION_COMMANDS
                                    ),
                                });
                            }
                            let mut clean = Vec::with_capacity(cmds.len());
                            for cmd in cmds {
                                clean.push(validate_single_line_task_text(
                                    &task.task_id,
                                    "verification_commands item",
                                    cmd,
                                    MAX_COMMAND_BYTES,
                                )?);
                            }
                            if task.unplanned
                                && (clean.is_empty()
                                    || clean
                                        .iter()
                                        .any(|cmd| !anvil_core::gates::is_effective_small_check(cmd)))
                            {
                                return Err(StoreError::InvalidTaskRevision {
                                    task_id: task.task_id.to_string(),
                                    reason: SMALL_CHECK_HINT.into(),
                                });
                            }
                            data.verification_commands = Some(clean);
                        }
                        if let Some(ref raw_note) = data.note {
                            let trimmed = raw_note.trim();
                            if trimmed.is_empty() {
                                data.note = None;
                            } else {
                                validate_multiline_task_text(
                                    &task.task_id,
                                    "note",
                                    trimmed,
                                    MAX_TASK_REVISION_NOTE_BYTES,
                                )?;
                                data.note = Some(trimmed.to_owned());
                            }
                        }
                        if let Some(ref files) = data.conflict_files {
                            if files.len() > MAX_TASK_CONFLICT_FILES {
                                return Err(StoreError::InvalidTaskRevision {
                                    task_id: task.task_id.to_string(),
                                    reason: format!(
                                        "likely_files count {} exceeds maximum {}",
                                        files.len(),
                                        MAX_TASK_CONFLICT_FILES
                                    ),
                                });
                            }
                            let normalized = projection::normalize_unique_paths(files)?;
                            for path in &normalized {
                                if contains_disallowed_secret_input(path) {
                                    return Err(StoreError::InvalidTaskRevision {
                                        task_id: task.task_id.to_string(),
                                        reason: "likely_files cannot contain secret literals"
                                            .to_owned(),
                                    });
                                }
                            }
                            data.conflict_files = Some(normalized);
                        }
                        let effective_criteria = data
                            .acceptance_criteria
                            .as_ref()
                            .unwrap_or(&task.acceptance_criteria);
                        let effective_commands = data
                            .verification_commands
                            .as_ref()
                            .unwrap_or(&task.verification_contract.required_commands);
                        if matches!(
                            task.status,
                            TaskStatus::Reviewed
                                | TaskStatus::Ready
                                | TaskStatus::Claimed
                                | TaskStatus::InProgress
                                | TaskStatus::Blocked
                                | TaskStatus::NeedsReview
                        ) && (effective_criteria.is_empty() || effective_commands.is_empty())
                        {
                            return Err(StoreError::InvalidTaskRevision {
                                task_id: task.task_id.to_string(),
                                reason: format!(
                                    "cannot clear readiness contract in status {}",
                                    task.status
                                ),
                            });
                        }

                        let plan_inspected_rev = match kind {
                            BatchKind::Plan { inspected, .. } => Some(inspected.revision),
                            _ => None,
                        };
                        if plan_inspected_rev.is_none() && data.approved_prd_revision.is_some() {
                            return Err(StoreError::InvalidTaskRevision {
                                task_id: data.task_id.to_string(),
                                reason: "approved_prd_revision can only be set during approved PRD planning"
                                    .to_owned(),
                            });
                        }
                        let is_active_resubmit = plan_inspected_rev.is_some()
                            && data.approved_prd_revision == plan_inspected_rev
                            && data.resubmission_required_revision == plan_inspected_rev
                            && task.active_claim_id.is_some()
                            && matches!(
                                task.status,
                                TaskStatus::Claimed
                                    | TaskStatus::InProgress
                                    | TaskStatus::Blocked
                                    | TaskStatus::NeedsReview
                            );
                        if data.resubmission_required_revision.is_some() && !is_active_resubmit {
                            return Err(StoreError::InvalidTaskRevision {
                                task_id: data.task_id.to_string(),
                                reason: "resubmission_required_revision can only be set on active claimed tasks during approved PRD planning"
                                    .to_owned(),
                            });
                        }
                        let is_unclaimed_blocked_plan_revision = plan_inspected_rev.is_some()
                            && task.status == TaskStatus::Blocked
                            && task.active_claim_id.is_none()
                            && data.approved_prd_revision == plan_inspected_rev
                            && data.resubmission_required_revision.is_none();
                        if !is_active_resubmit
                            && !is_unclaimed_blocked_plan_revision
                            && (!task.status.is_editable() || task.active_claim_id.is_some())
                        {
                            return Err(StoreError::InvalidTaskRevision {
                                task_id: data.task_id.to_string(),
                                reason: format!(
                                    "cannot revise task in status {} (active_claim_id={:?})",
                                    task.status, task.active_claim_id
                                ),
                            });
                        }
                        let expected_rev = task.revision.checked_add(1).ok_or_else(|| {
                            StoreError::InvalidTaskRevision {
                                task_id: data.task_id.to_string(),
                                reason: "task revision counter overflow".to_owned(),
                            }
                        })?;
                        if data.revision != expected_rev {
                            return Err(StoreError::TaskRevisionConflict {
                                task_id: data.task_id.to_string(),
                                expected_revision: data.revision.saturating_sub(1),
                                actual_revision: task.revision,
                                reason: "task revision changed before batch commit".to_owned(),
                            });
                        }
                        let mut updated_contract = task.verification_contract.clone();
                        if let Some(ref cmds) = data.verification_commands {
                            updated_contract.required_commands = cmds.clone();
                        }
                        let active_claim_holder = match &task.active_claim_id {
                            Some(cid) => Some(projection::load_claim(conn, cid)?.holder),
                            None => None,
                        };
                        let next_status =
                            if is_active_resubmit && task.status == TaskStatus::NeedsReview {
                                TaskStatus::InProgress
                            } else {
                                task.status
                            };
                        task_cache.insert(
                            data.task_id.clone(),
                            SimulatedBatchTask {
                                unplanned: task.unplanned,
                                prd_id: task.prd_id.clone(),
                                title: data.title.clone().unwrap_or(task.title),
                                status: next_status,
                                acceptance_criteria: data
                                    .acceptance_criteria
                                    .clone()
                                    .unwrap_or(task.acceptance_criteria),
                                verification_contract: updated_contract,
                                active_claim_id: task.active_claim_id,
                                active_claim_holder,
                            },
                        );
                        if is_active_resubmit {
                            for row in projection::list_pending_checks(conn, Some(&data.task_id))? {
                                if matches!(
                                    row.status,
                                    PendingCheckStatus::Queued | PendingCheckStatus::Running
                                ) {
                                    payloads.push(EventPayload::CheckQueued(CheckQueuedData {
                                        check_id: row.check_id,
                                        task_id: row.task_id,
                                        claim_id: row.claim_id,
                                        commit_sha: row.commit_sha,
                                        tree_sha: row.tree_sha,
                                        commands: row.commands,
                                        status: PendingCheckStatus::Cancelled,
                                        worker_attempts: row.worker_attempts,
                                        worker_pid: row.worker_pid,
                                        fresh: row.fresh,
                                    }));
                                }
                            }
                        }
                        payloads.push(EventPayload::TaskRevised(data));
                    }
                    BatchMutation::TransitionTask(input) => {
                        if let Some(ref reason) = input.reason
                            && contains_disallowed_secret_input(reason)
                        {
                            return Err(StoreError::InvalidTaskRevision {
                                task_id: input.task_id.to_string(),
                                reason: "reason cannot contain secret literals".to_owned(),
                            });
                        }
                        let active_policy = match policy {
                            Some(p) => p,
                            None => {
                                let loaded = projection::load_policy(conn)?;
                                policy = Some(loaded);
                                loaded
                            }
                        };
                        let active_project_id = match project_id.as_ref() {
                            Some(pid) => pid.clone(),
                            None => {
                                let loaded = load_project_id(conn)?;
                                project_id = Some(loaded.clone());
                                loaded
                            }
                        };

                        if !task_cache.contains_key(&input.task_id) {
                            let task = projection::load_task(conn, &input.task_id)?;
                            if let BatchKind::Reopen { task: expected, .. } = kind
                                && expected != &task
                            {
                                return Err(StoreError::TaskRevisionConflict {
                                    task_id: task.task_id.to_string(),
                                    expected_revision: expected.revision,
                                    actual_revision: task.revision,
                                    reason: "task changed since rejection was inspected".to_owned(),
                                });
                            }
                            let active_claim_holder = match &task.active_claim_id {
                                Some(cid) => Some(projection::load_claim(conn, cid)?.holder),
                                None => None,
                            };
                            task_cache.insert(
                                input.task_id.clone(),
                                SimulatedBatchTask {
                                    unplanned: task.unplanned,
                                    prd_id: task.prd_id,
                                    title: task.title,
                                    status: task.status,
                                    acceptance_criteria: task.acceptance_criteria,
                                    verification_contract: task.verification_contract,
                                    active_claim_id: task.active_claim_id,
                                    active_claim_holder,
                                },
                            );
                        }

                        let sim =
                            task_cache
                                .get(&input.task_id)
                                .ok_or_else(|| StoreError::NotFound {
                                    kind: "Task",
                                    id: input.task_id.to_string(),
                                })?;

                        if let BatchKind::Plan { inspected, .. } = kind
                            && sim.prd_id != inspected.prd_id
                        {
                            return Err(TransitionError::OwningPrdLineageMismatch {
                                prd_id: inspected.prd_id.to_string(),
                                reason: format!(
                                    "plan transition target {} belongs to PRD {}",
                                    input.task_id, sim.prd_id
                                ),
                            }
                            .into());
                        }

                        if !prd_cache.contains_key(&sim.prd_id) {
                            let prd = projection::load_task_owner(conn, &sim.prd_id)?;
                            let lineage = prd_approval_lineage_from_view(&prd);
                            prd_cache.insert(sim.prd_id.clone(), (prd, lineage));
                        }
                        let prd_lineage = prd_cache
                            .get(&sim.prd_id)
                            .map(|(_, lineage)| lineage.clone())
                            .ok_or_else(|| StoreError::NotFound {
                                kind: "PRD",
                                id: sim.prd_id.to_string(),
                            })?;

                        let ctx = TaskTransitionContext {
                            unplanned: sim.unplanned,
                            project_id: active_project_id,
                            task_id: input.task_id.clone(),
                            prd_id: sim.prd_id.clone(),
                            prd_lineage,
                            title: sim.title.clone(),
                            status: sim.status,
                            acceptance_criteria: sim.acceptance_criteria.clone(),
                            verification_contract: sim.verification_contract.clone(),
                            active_claim_id: sim.active_claim_id.clone(),
                            active_claim_holder: sim.active_claim_holder.clone(),
                            unmet_dependencies: Vec::new(),
                        };
                        validate_task_status_transition(
                            &ctx,
                            input.to,
                            input.reason.as_deref(),
                            active_policy,
                        )?;

                        let from_status = ctx.status;
                        if let Some(sim_mut) = task_cache.get_mut(&input.task_id) {
                            sim_mut.status = input.to;
                            if input.to == TaskStatus::Closed {
                                sim_mut.active_claim_id = None;
                                sim_mut.active_claim_holder = None;
                            }
                        }

                        payloads.push(EventPayload::TaskStatusChanged(TaskStatusChangedData {
                            task_id: input.task_id,
                            from: from_status,
                            to: input.to,
                            reason: input.reason,
                            closure_resolution: None,
                        }));
                    }
                }
            }

            if payloads.is_empty() {
                return Ok(Vec::new());
            }
            self.append_and_project_batch_locked(lock, conn, actor, now, payloads)
        })
    }

    /// Transition a task's status (enforcing readiness gate & owning-PRD approval binding).
    pub fn transition_task(
        &self,
        task_id: &TaskId,
        to: TaskStatus,
        reason: Option<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.transition_task_inner(task_id, to, reason, None, actor, now)
    }

    /// Resume the inspected blocked task under its current lease. The browser
    /// cannot supply another client's session, even if the actors match.
    pub fn resume_claimed_task(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        actor: ActorId,
        session_id: Option<&str>,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.run_locked_mutation(
            &actor.clone(),
            "task_status_changed",
            task_id.as_str(),
            now,
            |lock, conn| {
                let ctx = projection::load_task_transition_context(conn, task_id)?;
                if ctx.active_claim_id.as_ref() != Some(claim_id)
                    || ctx.active_claim_holder.as_ref() != Some(&actor)
                {
                    return Err(StoreError::ClaimPreparationChanged);
                }
                let claim = projection::load_claim(conn, claim_id)?;
                claims::verify_claim_discriminator(
                    &claim,
                    None,
                    session_id.filter(|_| claim.session_id.is_some()),
                )?;
                let now = now.max(Timestamp::now());
                if now >= claim.lease_expires_at || now >= claim.max_expires_at {
                    return Err(StoreError::ClaimExpired {
                        claim_id: claim_id.to_string(),
                        expired_at: claim.lease_expires_at.to_rfc3339_z(),
                    });
                }
                let to = TaskStatus::InProgress;
                validate_task_status_transition(&ctx, to, None, projection::load_policy(conn)?)?;
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor,
                    now,
                    EventPayload::TaskStatusChanged(TaskStatusChangedData {
                        task_id: task_id.clone(),
                        from: ctx.status,
                        to,
                        reason: None,
                        closure_resolution: None,
                    }),
                )
            },
        )
    }

    /// Close a task into terminal `closed` status with an audited [`ClosureResolution`]
    /// disposition and mandatory non-empty rationale (`R002`, `R007`).
    pub fn close_task_with_resolution(
        &self,
        task_id: &TaskId,
        resolution: ClosureResolution,
        reason: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.transition_task_inner(
            task_id,
            TaskStatus::Closed,
            Some(reason),
            Some(resolution),
            actor,
            now,
        )
    }

    fn transition_task_inner(
        &self,
        task_id: &TaskId,
        to: TaskStatus,
        reason: Option<String>,
        closure_resolution: Option<ClosureResolution>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let actor_ref = actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "task_status_changed",
            task_id.as_str(),
            now,
            |lock, conn| {
                let policy = projection::load_policy(conn)?;
                if let Some(ref r) = reason
                    && contains_disallowed_secret_input(r)
                {
                    return Err(StoreError::InvalidTaskRevision {
                        task_id: task_id.to_string(),
                        reason: "reason cannot contain secret literals".to_owned(),
                    });
                }
                let ctx = projection::load_task_transition_context(conn, task_id)?;
                validate_task_status_transition(&ctx, to, reason.as_deref(), policy)?;
                if let Some(ref resolution) = closure_resolution {
                    let closure = TaskClosure {
                        resolution: resolution.clone(),
                        reason: reason.clone().unwrap_or_default(),
                        closed_by: actor.clone(),
                        closed_at: now,
                    };
                    validate_task_closure(&ctx, &closure)?;
                }

                let payload = EventPayload::TaskStatusChanged(TaskStatusChangedData {
                    task_id: task_id.clone(),
                    from: ctx.status,
                    to,
                    reason,
                    closure_resolution,
                });
                self.append_and_project_locked(lock, conn, actor, now, payload)
            },
        )
    }

    /// Atomically claim a ready task and acquire cross-PRD file & conflict-group locks.
    ///
    /// Automatically reaps stale expired/over-age claims at this coordination entry point
    /// (excluding `accepted`, `done`, and `closed` tasks), assigns a strictly monotonic
    /// `(task_id, generation)`, persists harness/session/worktree identity metadata, and
    /// returns rich structured conflict diagnostics on any contention refusal.
    pub fn claim_task(&self, input: ClaimTaskInput) -> Result<Event, StoreError> {
        self.claim_task_with_branch(input, None)
    }

    /// Atomically claim a ready task, optionally recording the Git branch name on the claim (`R007`).
    pub fn claim_task_with_branch(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
    ) -> Result<Event, StoreError> {
        self.claim_task_with_host(input, branch, anvil_core::HostAttribution::default())
    }

    /// Atomically claim a ready task with optional Git branch and validated satellite host
    /// attribution (`host_id`, `os`, `arch`; `v0.7-central-hub:T003`, `R002`).
    pub fn claim_task_with_host(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
        host: anvil_core::HostAttribution,
    ) -> Result<Event, StoreError> {
        host.validate()?;
        let preparation = self.lock_claim_preparation(&input.task_id)?;
        self.commit_claim(input, branch, ClaimPlan::StateOnly, &preparation, host)
    }

    /// Serialize Git work for one task, including rollback, outside the state lock.
    pub fn lock_claim_preparation(&self, task_id: &TaskId) -> Result<ClaimPreparation, StoreError> {
        self.acquire_claim_preparation(task_id, PreparationLock::Wait)
    }

    fn acquire_claim_preparation(
        &self,
        task_id: &TaskId,
        mode: PreparationLock,
    ) -> Result<ClaimPreparation, StoreError> {
        crate::prd_store::validate_native_state_path(&self.state_dir)?;
        let key = anvil_core::sha256_hex(task_id.as_str().as_bytes());
        // Never unlink a live lock file. A waiter might still hold the old inode.
        // At most 4096 stripes. Collisions only serialize the affected preparations.
        let path = self.state_dir.join(format!("claim-{key:.3}.lock"));
        let (file, _) = open_regular_file(&path, RegularOpenMode::ReadWriteOrCreate)?;
        match mode {
            PreparationLock::Wait => file.lock()?,
            PreparationLock::Try => file.try_lock().map_err(|error| match error {
                TryLockError::WouldBlock => StoreError::ClaimPreparationChanged,
                TryLockError::Error(error) => StoreError::from(error),
            })?,
        }
        Ok(ClaimPreparation {
            _file: file,
            state_dir: self.state_dir.clone(),
            task_id: task_id.clone(),
            acknowledged_release: None,
            precondition: None,
            live: false,
        })
    }

    /// Live clients start the lease only when the writer lock is held, after
    /// waiting for checkout preparation and any earlier writers.
    pub fn prepare_live_claim(&self, task_id: &TaskId) -> Result<ClaimPreparation, StoreError> {
        let mut guard = self.lock_claim_preparation(task_id)?;
        guard.live = true;
        Ok(guard)
    }

    /// Record exactly the checkout prepared from the observed prior generation.
    pub fn claim_prepared_task(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
        context: Option<ClaimGitContext>,
        expected_generation: u64,
        preparation: &ClaimPreparation,
    ) -> Result<Event, StoreError> {
        self.claim_prepared_task_with_host(
            input,
            branch,
            context,
            expected_generation,
            preparation,
            anvil_core::HostAttribution::default(),
        )
    }

    /// Record exactly the checkout prepared from the observed prior generation, tagged with
    /// optional satellite host attribution (`host_id`, `os`, `arch`; `v0.7-central-hub:T003`).
    pub fn claim_prepared_task_with_host(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
        context: Option<ClaimGitContext>,
        expected_generation: u64,
        preparation: &ClaimPreparation,
        host: anvil_core::HostAttribution,
    ) -> Result<Event, StoreError> {
        host.validate()?;
        self.commit_claim(
            input,
            branch,
            ClaimPlan::Prepared {
                expected_generation,
                context,
            },
            preparation,
            host,
        )
    }

    /// Surface the precise store refusal after preflight skipped Git. A disappearing
    /// conflict must never result in a lease without its required worktree.
    pub fn reject_unprepared_claim(
        &self,
        input: ClaimTaskInput,
        preparation: &ClaimPreparation,
    ) -> Result<Event, StoreError> {
        self.commit_claim(
            input,
            None,
            ClaimPlan::RefuseIfCleared,
            preparation,
            anvil_core::HostAttribution::default(),
        )
    }

    fn commit_claim(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
        plan: ClaimPlan,
        preparation: &ClaimPreparation,
        host: anvil_core::HostAttribution,
    ) -> Result<Event, StoreError> {
        host.validate()?;
        if preparation.task_id != input.task_id || preparation.state_dir != self.state_dir {
            return Err(StoreError::InvalidLease(
                "claim preparation belongs to a different task or project".to_owned(),
            ));
        }
        let actor_ref = input.holder.clone();
        let target_id = input.task_id.as_str().to_owned();
        let now = input.now;
        self.run_locked_mutation(&actor_ref, "task_claimed", &target_id, now, |lock, conn| {
            let now = if preparation.live {
                now.max(Timestamp::now())
            } else {
                now
            };
            claims::validate_lease_window(input.lease_ttl_secs, input.max_claim_age_secs)?;
            let identity = input.identity.validate_and_normalize()?;
            let normalized_branch = claims::normalize_optional_branch(branch.as_deref())?;

            let existing_claim: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM claims WHERE claim_id = ?1",
                    params![input.claim_id.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            if existing_claim.is_some() {
                return Err(StoreError::AlreadyExists {
                    kind: "Claim",
                    id: input.claim_id.to_string(),
                });
            }

            let initial_task = projection::load_task(conn, &input.task_id)?;
            // Reject stale preparations under the writer lock, before appending
            // even a stale-lease reap event.
            if let Some(expected) = &preparation.precondition {
                if expected.task != initial_task {
                    return Err(StoreError::ClaimPreparationChanged);
                }
                if let Some(head) = &expected.board_head
                    && *head != projection::load_events_index_head(conn)?
                {
                    return Err(StoreError::ClaimPreparationChanged);
                }
            }
            if matches!(
                initial_task.status,
                TaskStatus::Ready
                    | TaskStatus::Claimed
                    | TaskStatus::InProgress
                    | TaskStatus::NeedsReview
            ) {
                // Automatic stale-claim reaping at coordination entry point (`R010`, `T007`).
                let _ = self.reap_stale_claims_locked(lock, conn, &actor_ref, now, false)?;
            }

            let (prd_id, conflict_files, conflict_groups, generation, git_context) = {
                // Re-check same-task, expected_files overlap, and cross-PRD conflict-group
                // contention inside SQLite `BEGIN IMMEDIATE` before appending to `events.jsonl`
                // (`R010`, `T007`). The subsequent projection commit also enforces SQLite
                // uniqueness constraints inside `BEGIN IMMEDIATE`.
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let dup_claim: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM claims WHERE claim_id = ?1",
                        params![input.claim_id.as_str()],
                        |r| r.get(0),
                    )
                    .optional()?;
                if dup_claim.is_some() {
                    return Err(StoreError::AlreadyExists {
                        kind: "Claim",
                        id: input.claim_id.to_string(),
                    });
                }

                let task = projection::load_task(&tx, &input.task_id)?;
                if !matches!(
                    task.status,
                    TaskStatus::Ready
                        | TaskStatus::Claimed
                        | TaskStatus::InProgress
                        | TaskStatus::NeedsReview
                        | TaskStatus::Accepted
                ) {
                    let ctx = projection::load_task_transition_context(&tx, &input.task_id)?;
                    validate_task_claim(&ctx)?;
                }

                let conflict_files = projection::normalize_unique_paths(&task.conflict_files)?;
                let conflict_groups =
                    claims::normalize_unique_conflict_groups(&task.conflict_groups)?;

                // Check same-task, file-overlap, and cross-PRD conflict-group contention first so
                // any active-claim collision surfaces rich structured holder diagnostics.
                claims::check_claim_contention(&tx, &task, &conflict_files, &conflict_groups, now)?;

                let ctx = projection::load_task_transition_context(&tx, &input.task_id)?;
                validate_task_claim(&ctx)?;

                let generation = claims::next_task_generation(&tx, &input.task_id)?;
                if generation > 1 || preparation.acknowledged_release.is_some() {
                    claims::verify_handoff(
                        &tx,
                        &task,
                        &input.holder,
                        identity.session_id.as_deref(),
                        preparation.acknowledged_release.as_ref(),
                    )?;
                }
                let git_context = match plan {
                    ClaimPlan::RefuseIfCleared => return Err(StoreError::ClaimPreparationChanged),
                    ClaimPlan::StateOnly => None,
                    ClaimPlan::Prepared {
                        expected_generation,
                        context,
                    } => {
                        if generation != expected_generation {
                            return Err(StoreError::ClaimGenerationMismatch {
                                task_id: input.task_id.to_string(),
                                claim_id: input.claim_id.to_string(),
                                expected_generation,
                                actual_generation: generation,
                            });
                        }
                        if let Some(git) = &context {
                            projection::check_checkout_available(
                                &tx,
                                git,
                                normalized_branch.as_deref(),
                            )?;
                        }
                        context
                    }
                };
                tx.finish()?;
                (
                    task.prd_id,
                    conflict_files,
                    conflict_groups,
                    generation,
                    git_context,
                )
            };

            let lease_expires_at = now
                .checked_add_secs(input.lease_ttl_secs)
                .ok_or_else(|| StoreError::InvalidLease("lease_expires_at overflow".to_owned()))?;
            let max_expires_at = now
                .checked_add_secs(input.max_claim_age_secs)
                .ok_or_else(|| StoreError::InvalidLease("max_expires_at overflow".to_owned()))?;

            let holder = input.holder.clone();
            let payload = EventPayload::TaskClaimed(TaskClaimedData {
                claim_id: input.claim_id,
                task_id: input.task_id,
                prd_id,
                holder: input.holder,
                generation,
                harness_name: identity.harness_name,
                session_id: identity.session_id,
                session_tag: identity.session_tag,
                worktree_kind: identity.worktree_kind,
                branch: normalized_branch,
                git_context,
                host_id: host.host_id,
                os: host.os,
                arch: host.arch,
                lease_expires_at,
                max_expires_at,
                conflict_files,
                conflict_groups,
            });
            self.append_and_project_locked(lock, conn, holder, now, payload)
        })
    }

    /// Record progress on an active claim (`claimed -> in_progress` or stays `in_progress`).
    ///
    /// Observed file progress (`!files_touched.is_empty()`) authorizes one lease renewal;
    /// free-text progress notes (`files_touched.is_empty()`) update the heartbeat timestamp
    /// without authorizing renewal (`R010`, `T007`).
    pub fn record_progress(&self, input: RecordProgressInput) -> Result<Event, StoreError> {
        self.record_progress_inner(input, false)
    }

    /// Apply a live progress change only while the lease remains valid.
    pub fn record_live_progress(&self, input: RecordProgressInput) -> Result<Event, StoreError> {
        self.record_progress_inner(input, true)
    }

    fn record_progress_inner(
        &self,
        mut input: RecordProgressInput,
        live: bool,
    ) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.claim_id.as_str().to_owned();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "claim_progress_recorded",
            &target_id,
            now,
            |lock, conn| {
                if live {
                    input.now = input.now.max(Timestamp::now());
                }
                let claim = projection::load_claim(conn, &input.claim_id)?;
                if claim.status != ClaimStatus::Active {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "claim {} is {}, not active",
                                claim.claim_id, claim.status
                            ),
                        },
                    ));
                }
                if claim.task_id != input.task_id {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "claim {} belongs to task {}, not {}",
                                claim.claim_id, claim.task_id, input.task_id
                            ),
                        },
                    ));
                }
                claims::verify_claim_discriminator(
                    &claim,
                    input.expected_generation,
                    input.session_id.as_deref(),
                )?;
                if input.now >= claim.lease_expires_at || input.now >= claim.max_expires_at {
                    return Err(StoreError::ClaimExpired {
                        claim_id: claim.claim_id.to_string(),
                        expired_at: claim.lease_expires_at.to_rfc3339_z(),
                    });
                }

                let ctx = projection::load_task_transition_context(conn, &input.task_id)?;
                let _ = validate_task_progress(&ctx, &input.claim_id, &input.actor)?;
                let files_touched = projection::normalize_unique_paths(&input.files_touched)?;

                let payload = EventPayload::ClaimProgressRecorded(ClaimProgressRecordedData {
                    claim_id: input.claim_id,
                    task_id: input.task_id,
                    phase: input.phase,
                    summary: input.summary,
                    files_touched,
                });
                self.append_and_project_locked(lock, conn, input.actor, input.now, payload)
            },
        )
    }

    /// Record a generation-bound, consume-once `progress.attested` event authorizing one
    /// subsequent lease renewal (`R010`, `T007`).
    pub fn attest_progress(&self, input: AttestProgressInput) -> Result<Event, StoreError> {
        self.attest_progress_inner(input, false)
    }

    /// Apply a live progress change only while the lease remains valid.
    pub fn attest_live_progress(&self, input: AttestProgressInput) -> Result<Event, StoreError> {
        self.attest_progress_inner(input, true)
    }

    fn attest_progress_inner(
        &self,
        mut input: AttestProgressInput,
        live: bool,
    ) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.claim_id.as_str().to_owned();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "progress_attested",
            &target_id,
            now,
            |lock, conn| {
                if live {
                    input.now = input.now.max(Timestamp::now());
                }
                let (context_sha256, summary) = claims::validate_attestation_fields(
                    input.generation,
                    &input.context_sha256,
                    &input.summary,
                )?;
                let claim = projection::load_claim(conn, &input.claim_id)?;
                if claim.status != ClaimStatus::Active {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "claim {} is {}, not active",
                                claim.claim_id, claim.status
                            ),
                        },
                    ));
                }
                if claim.task_id != input.task_id {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "claim {} belongs to task {}, not {}",
                                claim.claim_id, claim.task_id, input.task_id
                            ),
                        },
                    ));
                }
                claims::verify_claim_discriminator(
                    &claim,
                    Some(input.generation),
                    input.session_id.as_deref(),
                )?;
                if input.now >= claim.lease_expires_at || input.now >= claim.max_expires_at {
                    return Err(StoreError::ClaimExpired {
                        claim_id: claim.claim_id.to_string(),
                        expired_at: claim.lease_expires_at.to_rfc3339_z(),
                    });
                }

                let ctx = projection::load_task_transition_context(conn, &input.task_id)?;
                let _ = validate_task_progress(&ctx, &input.claim_id, &input.actor)?;

                let payload = EventPayload::ProgressAttested(ProgressAttestedData {
                    claim_id: input.claim_id,
                    task_id: input.task_id,
                    generation: input.generation,
                    context_sha256,
                    summary,
                });
                self.append_and_project_locked(lock, conn, input.actor, input.now, payload)
            },
        )
    }

    /// Progress-gated claim renewal (`R010`, `T007`).
    ///
    /// - Refuses expired leases ([`StoreError::ClaimExpired`]), hard `4x` max-claim-age
    ///   cutoff ([`StoreError::MaxClaimAgeExceeded`]), non-active claims, wrong holder,
    ///   and mismatched `(task_id, generation)` or `session_id`.
    /// - Returns [`RenewalOutcome::NoOp`] (and routes an `idempotent_no_op` entry to sibling
    ///   `audit.jsonl` without touching `events.jsonl`) when no new observed file progress
    ///   or pending generation-bound `progress.attested` event exists (free-text notes never
    ///   authorize renewal).
    /// - Returns [`RenewalOutcome::Renewed`] and consumes the authorizing progress/attestation
    ///   sequence once when qualifying progress exists.
    pub fn renew_claim(&self, input: RenewClaimInput) -> Result<RenewalOutcome, StoreError> {
        self.renew_with_policy(input, RenewalPolicy::ActiveOnly)
    }

    /// Permit a returning holder to resume an expired lease, within its original
    /// age limit. Never allow an older generation to take over a newer lease.
    pub fn renew_or_resume_live_claim(
        &self,
        input: RenewClaimInput,
    ) -> Result<RenewalOutcome, StoreError> {
        self.renew_live_claim(input, PreparationLock::Wait, RenewalPolicy::Explicit)
    }

    /// Implicit recovery for progress and submission must never reopen review.
    pub fn resume_for_work(&self, input: RenewClaimInput) -> Result<RenewalOutcome, StoreError> {
        self.renew_live_claim(input, PreparationLock::Wait, RenewalPolicy::Working)
    }

    /// A Git hook may run inside checkout preparation. Waiting on that lock
    /// would deadlock the parent Git command.
    pub fn try_renew_from_hook(
        &self,
        input: RenewClaimInput,
    ) -> Result<RenewalOutcome, StoreError> {
        self.renew_live_claim(input, PreparationLock::Try, RenewalPolicy::Working)
    }

    fn renew_live_claim(
        &self,
        input: RenewClaimInput,
        mode: PreparationLock,
        policy: RenewalPolicy,
    ) -> Result<RenewalOutcome, StoreError> {
        // A competing claim must not refresh this checkout while we revive
        // its prior lease. Take the same lock order as claim preparation.
        let observed = self.get_claim(&input.claim_id)?;
        let _preparation = self.acquire_claim_preparation(&observed.task_id, mode)?;
        self.renew_with_policy(input, policy)
    }

    fn renew_with_policy(
        &self,
        input: RenewClaimInput,
        policy: RenewalPolicy,
    ) -> Result<RenewalOutcome, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.claim_id.as_str().to_owned();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "claim_renewed",
            &target_id,
            now,
            |lock, conn| {
                let mut input = input;
                if policy != RenewalPolicy::ActiveOnly {
                    // A live caller can wait for both the checkout and writer locks.
                    input.now = input.now.max(Timestamp::now());
                }
                self.renew_claim_locked(lock, conn, input, policy)
            },
        )
    }

    fn renew_claim_locked(
        &self,
        lock: &SidecarLockGuard,
        conn: &mut Connection,
        input: RenewClaimInput,
        policy: RenewalPolicy,
    ) -> Result<RenewalOutcome, StoreError> {
        if input.lease_ttl_secs <= 0 {
            return Err(StoreError::InvalidLease(
                "lease_ttl_secs must be positive".to_owned(),
            ));
        }

        let claim = projection::load_claim(conn, &input.claim_id)?;
        let resuming = policy != RenewalPolicy::ActiveOnly && input.now >= claim.lease_expires_at;
        if claim.status != ClaimStatus::Active
            && !(resuming && claim.status == ClaimStatus::Expired)
        {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!("claim {} is {}, not active", claim.claim_id, claim.status),
                },
            ));
        }
        let task = projection::load_task(conn, &claim.task_id)?;
        if claim.status == ClaimStatus::Active
            && task.active_claim_id.as_ref() != Some(&claim.claim_id)
        {
            return Err(StoreError::ClaimPreparationChanged);
        }
        if matches!(
            task.status,
            TaskStatus::Accepted | TaskStatus::Done | TaskStatus::Closed
        ) {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!(
                        "cannot renew claim {} while task {} is {}",
                        claim.claim_id, task.task_id, task.status
                    ),
                },
            ));
        }
        if claim.holder != input.actor {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!(
                        "actor {} cannot renew claim {} held by {}",
                        input.actor, claim.claim_id, claim.holder
                    ),
                },
            ));
        }
        claims::verify_claim_discriminator(
            &claim,
            input.expected_generation,
            input.session_id.as_deref(),
        )?;
        if policy == RenewalPolicy::ActiveOnly && input.now >= claim.lease_expires_at {
            return Err(StoreError::ClaimExpired {
                claim_id: claim.claim_id.to_string(),
                expired_at: claim.lease_expires_at.to_rfc3339_z(),
            });
        }
        if input.now >= claim.max_expires_at || claim.lease_expires_at >= claim.max_expires_at {
            return Err(StoreError::MaxClaimAgeExceeded {
                claim_id: claim.claim_id.to_string(),
                max_expires_at: claim.max_expires_at.to_rfc3339_z(),
            });
        }
        if policy == RenewalPolicy::Working {
            let status = if claim.status == ClaimStatus::Expired {
                projection::resumed_task_status(conn, &claim)?
            } else {
                task.status
            };
            if !matches!(status, TaskStatus::Claimed | TaskStatus::InProgress) {
                return Err(StoreError::Transition(
                    TransitionError::InvalidTaskTransition {
                        from: status.to_string(),
                        to: TaskStatus::InProgress.to_string(),
                    },
                ));
            }
        }
        if !resuming && claim.last_progress_seq <= claim.last_renewed_progress_seq {
            let reason = format!(
                "no observed file progress or pending generation-bound attestation since sequence {}",
                claim.last_renewed_progress_seq
            );
            self.append_audit_locked(
                lock,
                &AuditRecord {
                    timestamp: input.now,
                    kind: AuditKind::IdempotentNoOp,
                    actor: input.actor,
                    action: "claim_renewed".to_owned(),
                    target_id: claim.claim_id.as_str().to_owned(),
                    event_id: None,
                    reason: sanitize_audit_text(&reason, MAX_AUDIT_REASON_BYTES),
                },
            )?;
            return Ok(RenewalOutcome::NoOp {
                claim_id: claim.claim_id,
                lease_expires_at: claim.lease_expires_at,
                last_renewed_progress_seq: claim.last_renewed_progress_seq,
                reason,
            });
        }

        let requested = input
            .now
            .checked_add_secs(input.lease_ttl_secs)
            .ok_or_else(|| StoreError::InvalidLease("new_lease_expires_at overflow".to_owned()))?;
        let new_lease_expires_at = requested
            .max(claim.lease_expires_at)
            .min(claim.max_expires_at);
        let progress_seq = claim.last_progress_seq;
        let next_renewed_count = claim.renewed_count.saturating_add(1);

        let mut batch = if claim.status == ClaimStatus::Expired {
            Self::plan_resume(conn, &claim, &task, &input)?
        } else {
            Vec::new()
        };
        batch.push(EventPayload::ClaimRenewed(ClaimRenewedData {
            claim_id: claim.claim_id,
            task_id: claim.task_id,
            new_lease_expires_at,
            progress_seq,
        }));
        let event = self
            .append_and_project_batch_locked(lock, conn, input.actor, input.now, batch)?
            .pop()
            .ok_or(StoreError::ClaimPreparationChanged)?;
        Ok(RenewalOutcome::Renewed {
            event: Box::new(event),
            new_lease_expires_at,
            progress_seq,
            renewed_count: next_renewed_count,
        })
    }

    /// Simulate expiring just the blocking reservations. The projection sees
    /// the same events as replay, but no change survives a remaining conflict.
    fn plan_resume(
        conn: &mut Connection,
        claim: &ClaimView,
        task: &TaskView,
        input: &RenewClaimInput,
    ) -> Result<Vec<EventPayload>, StoreError> {
        claims::check_resume_eligibility(conn, claim, task)?;
        let mut blockers = std::collections::HashSet::new();
        claims::visit_claim_conflicts(
            conn,
            task,
            &claim.conflict_files,
            &claim.conflict_groups,
            input.now,
            |other| {
                if other.stale_reapable {
                    blockers.insert(other.claim_id);
                }
                Ok(())
            },
        )?;
        if blockers.is_empty() && claim.git_context.is_none() {
            claims::check_resume_reservations(conn, claim, task, input.now)?;
            return Ok(Vec::new());
        }
        let mut batch = Vec::new();
        for other in projection::find_stale_active_claims(conn, input.now)? {
            let checkout_conflict = claim
                .git_context
                .as_ref()
                .zip(other.git_context.as_ref())
                .is_some_and(|(git, active)| {
                    projection::checkout_overlaps(
                        &git.repository_id,
                        git.worktree_root.as_ref(),
                        claim.branch.as_deref(),
                        active,
                        other.branch.as_deref(),
                    )
                });
            if checkout_conflict || blockers.contains(&other.claim_id) {
                batch.push(Self::reap_payload(input.now, other));
            }
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut seq, mut previous) = projection::load_head(&tx)?;
        for payload in &batch {
            seq = seq
                .checked_add(1)
                .ok_or(StoreError::ClaimPreparationChanged)?;
            let event = Event::new(
                seq,
                previous,
                input.now,
                input.actor.clone(),
                payload.clone(),
            )?;
            projection::apply_event_to_tx(&tx, &event)?;
            previous = Some(event.id);
        }
        claims::check_resume_reservations(&tx, claim, task, input.now)?;
        tx.rollback()?;
        Ok(batch)
    }

    /// Let the holder voluntarily release an active claim and free its conflict locks.
    pub fn release_claim(
        &self,
        claim_id: &ClaimId,
        reason: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.release_with_policy(claim_id, reason.into(), actor, now, false)
    }

    /// Explicit operator override. The event records who acted, the time, and why.
    pub fn force_release_claim(
        &self,
        claim_id: &ClaimId,
        reason: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.release_with_policy(claim_id, reason.into(), actor, now, true)
    }

    fn release_with_policy(
        &self,
        claim_id: &ClaimId,
        reason: String,
        actor: ActorId,
        now: Timestamp,
        force: bool,
    ) -> Result<Event, StoreError> {
        let actor_ref = actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "claim_released",
            claim_id.as_str(),
            now,
            |lock, conn| {
                let claim = projection::load_claim(conn, claim_id)?;
                if claim.status != ClaimStatus::Active {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "claim {} is {}, not active",
                                claim.claim_id, claim.status
                            ),
                        },
                    ));
                }
                let task = projection::load_task(conn, &claim.task_id)?;
                if task.status == TaskStatus::Accepted {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "cannot release claim {} while task {} is accepted; complete the task instead",
                                claim.claim_id, task.task_id
                            ),
                        },
                    ));
                }
                if force {
                    claims::validate_forced_release_reason(&reason)?;
                } else if claim.holder != actor {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "actor {actor} cannot release claim {} held by {}",
                                claim.claim_id, claim.holder
                            ),
                        },
                    ));
                }

                let payload = EventPayload::ClaimReleased(ClaimReleasedData {
                    forced: force,
                    claim_id: claim.claim_id,
                    task_id: claim.task_id,
                    reason,
                });
                self.append_and_project_locked(lock, conn, actor, now, payload)
            },
        )
    }

    /// Reap all active claims whose lease or hard max-age cutoff has elapsed at `now`.
    ///
    /// When zero claims are stale, routes an `idempotent_no_op` record to sibling
    /// `audit.jsonl` without writing to `events.jsonl`.
    pub fn reap_stale_claims(
        &self,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        let actor_ref = actor.clone();
        self.run_locked_mutation(&actor_ref, "claim_reaped", "*", now, |lock, conn| {
            self.reap_stale_claims_locked(lock, conn, &actor, now, true)
        })
    }

    pub(crate) fn reap_stale_claims_locked(
        &self,
        lock: &SidecarLockGuard,
        conn: &mut Connection,
        actor: &ActorId,
        now: Timestamp,
        log_noop: bool,
    ) -> Result<Vec<Event>, StoreError> {
        let stale = projection::find_stale_active_claims(conn, now)?;
        if stale.is_empty() {
            if log_noop {
                self.append_audit_locked(
                    lock,
                    &AuditRecord {
                        timestamp: now,
                        kind: AuditKind::IdempotentNoOp,
                        actor: actor.clone(),
                        action: "claim_reaped".to_owned(),
                        target_id: "*".to_owned(),
                        event_id: None,
                        reason: "no stale active claims to reap".to_owned(),
                    },
                )?;
            }
            return Ok(Vec::new());
        }

        stale
            .into_iter()
            .map(|claim| {
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    Self::reap_payload(now, claim),
                )
            })
            .collect()
    }

    fn reap_payload(now: Timestamp, claim: ClaimView) -> EventPayload {
        let reason = if now >= claim.max_expires_at {
            format!(
                "hard max-claim-age cutoff reached ({})",
                claim.max_expires_at.to_rfc3339_z()
            )
        } else {
            format!("lease expired ({})", claim.lease_expires_at.to_rfc3339_z())
        };
        EventPayload::ClaimReaped(ClaimReapedData {
            claim_id: claim.claim_id,
            task_id: claim.task_id,
            reason,
        })
    }

    /// Submit completion evidence (`claimed | in_progress -> needs_review`) under the strict evidence gate.
    pub fn submit_evidence(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        evidence: EvidenceBundle,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.submit_evidence_with_attempts(task_id, claim_id, Vec::new(), evidence, actor, now)
    }

    /// Losslessly record all command capture attempts and submit completion evidence
    /// (`claimed | in_progress -> needs_review`) in a single locked, fsynced batch (`R003`, `R007`).
    ///
    /// When claim custody and attempt records are valid, a passing submission writes all
    /// `EvidenceAttemptRecorded` events plus the trailing `EvidenceSubmitted` event in one
    /// buffered `events.jsonl` write + single `sync_all()` + single SQLite `BEGIN IMMEDIATE`
    /// transaction. If `validate_evidence_submission` rejects with `EvidenceGateFailed`, the
    /// valid command capture attempts are still persisted atomically in one batch before
    /// returning the gate error so lossless attempt history (`R007`) is never lost.
    pub fn submit_evidence_with_attempts(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        attempts: Vec<crate::prd_store::RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.submit_evidence_inner(
            task_id,
            claim_id,
            attempts,
            evidence,
            None,
            anvil_core::HostAttribution::default(),
            actor,
            now,
        )
    }

    /// Submit completion evidence and optional command capture attempts with validated satellite
    /// host attribution (`host_id`, `os`, `arch`; `v0.7-central-hub:T003`, `R002`, `R004`).
    ///
    /// Enforces `(actor, host_id, claim_id)` custody whenever both the active claim and the
    /// submission specify a `host_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_evidence_with_host(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        attempts: Vec<crate::prd_store::RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        host: anvil_core::HostAttribution,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        host.validate()?;
        self.submit_evidence_inner(
            task_id, claim_id, attempts, evidence, None, host, actor, now,
        )
    }

    /// Bind the live submission to the checkout and session that ran the checks.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_captured_evidence(
        &self,
        inspected: &PrdView,
        claim: &ClaimView,
        session_id: Option<&str>,
        attempts: Vec<crate::prd_store::RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        commit_sha: Option<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.submit_captured_evidence_with_host(
            inspected,
            claim,
            session_id,
            attempts,
            evidence,
            commit_sha,
            anvil_core::HostAttribution::default(),
            actor,
            now,
        )
    }

    /// Bind the live submission to the checkout, session, and optional satellite host attribution
    /// (`host_id`, `os`, `arch`; `v0.7-central-hub:T003`, `R002`, `R004`).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_captured_evidence_with_host(
        &self,
        inspected: &PrdView,
        claim: &ClaimView,
        session_id: Option<&str>,
        attempts: Vec<crate::prd_store::RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        commit_sha: Option<String>,
        host: anvil_core::HostAttribution,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        host.validate()?;
        self.submit_evidence_inner(
            &claim.task_id,
            &claim.claim_id,
            attempts,
            evidence,
            Some(EvidenceCapture {
                generation: claim.generation,
                session_id,
                commit_sha,
                inspected,
            }),
            host,
            actor,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_evidence_inner(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        mut attempts: Vec<crate::prd_store::RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        capture: Option<EvidenceCapture<'_>>,
        host: anvil_core::HostAttribution,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        host.validate()?;
        for item in &attempts {
            if item.task_id != *task_id
                || item.claim_id != *claim_id
                || item.actor != actor
                || item.now != now
            {
                return Err(StoreError::Transition(
                    TransitionError::ClaimInvariantFailed {
                        reason: format!(
                            "batched evidence attempt {} does not match submit target ({task_id}/{claim_id}/{actor})",
                            item.attempt_id
                        ),
                    },
                ));
            }
        }
        let actor_ref = actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "evidence_submitted",
            task_id.as_str(),
            now,
            |lock, conn| {
                let policy = projection::load_policy(conn)?;
                let claim = projection::load_claim(conn, claim_id)?;
                if claim.task_id != *task_id {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "claim {} belongs to task {}, not {}",
                                claim.claim_id, claim.task_id, task_id
                            ),
                        },
                    ));
                }
                if claim.status != ClaimStatus::Active {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "claim {} is {}, not active",
                                claim.claim_id, claim.status
                            ),
                        },
                    ));
                }
                // Only the live path samples the wall clock. A command can wait
                // on the writer lock past its deadline. The lower-level event
                // API retains its explicit timestamp for deterministic replay.
                let (now, commit_sha) = match capture {
                    Some(EvidenceCapture {
                        generation,
                        session_id,
                        commit_sha,
                        inspected,
                    }) => {
                        self.check_evidence_source(lock, conn, &claim.prd_id, inspected)?;
                        claims::verify_claim_discriminator(
                            &claim,
                            Some(generation),
                            session_id.filter(|_| claim.session_id.is_some()),
                        )?;
                        let locked_at = now.max(Timestamp::now());
                        for attempt in &mut attempts {
                            attempt.now = locked_at;
                        }
                        (locked_at, commit_sha)
                    }
                    None => (now, None),
                };
                if now >= claim.lease_expires_at || now >= claim.max_expires_at {
                    return Err(StoreError::ClaimExpired {
                        claim_id: claim.claim_id.to_string(),
                        expired_at: claim.lease_expires_at.to_rfc3339_z(),
                    });
                }
                if let (Some(claim_host), Some(submit_host)) =
                    (claim.host_id.as_ref(), host.host_id.as_ref())
                    && claim_host != submit_host
                {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "host {submit_host} cannot submit evidence for claim {} bound to host {claim_host}",
                                claim.claim_id
                            ),
                        },
                    ));
                }
                let ctx = projection::load_task_transition_context(conn, task_id)?;
                let mut payloads = crate::prd_store::validate_and_build_attempt_payloads_locked(
                    conn,
                    attempts,
                    Some(&host),
                )?;

                match validate_evidence_submission(&ctx, claim_id, &actor, &evidence, policy) {
                    Ok(()) => {
                        payloads.push(EventPayload::EvidenceSubmitted(EvidenceSubmittedData {
                            task_id: task_id.clone(),
                            claim_id: claim_id.clone(),
                            commit_sha,
                            host_id: host.host_id.clone(),
                            os: host.os.clone(),
                            arch: host.arch.clone(),
                            evidence,
                        }));
                        let mut events =
                            self.append_and_project_batch_locked(lock, conn, actor, now, payloads)?;
                        events.pop().ok_or_else(|| {
                            StoreError::Io(std::io::Error::other(
                                "submit_evidence_with_attempts returned zero events",
                            ))
                        })
                    }
                    Err(transition_err) => {
                        if matches!(transition_err, TransitionError::EvidenceGateFailed { .. })
                            && !payloads.is_empty()
                        {
                            let _ = self.append_and_project_batch_locked(
                                lock, conn, actor, now, payloads,
                            )?;
                        }
                        Err(StoreError::Transition(transition_err))
                    }
                }
            },
        )
    }

    /// Apply an explicit `AcceptanceProof` decision (`needs_review -> accepted | rejected`) without keys.
    ///
    /// Approvals require passing local `check_results` rows for all required commands; legacy
    /// `evidence_bundles` / `verified_proofs` records alone never authorize an unchecked commit (`T108`).
    pub fn apply_review(
        &self,
        acceptance: AcceptanceProof,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.apply_inspected_review(None, acceptance, authority, actor, now)
    }

    /// Commit a decision only if the contract inspected by the reviewer is still current.
    ///
    /// Approvals require passing local `check_results` rows for all required commands; legacy
    /// `evidence_bundles` / `verified_proofs` records alone never authorize an unchecked commit (`T108`).
    pub fn apply_inspected_review(
        &self,
        inspected: Option<&PrdView>,
        acceptance: AcceptanceProof,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let target_id = acceptance.task_id.as_str().to_owned();
        let actor_ref = actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "task_reviewed",
            &target_id,
            now,
            |lock, conn| {
                let policy = projection::load_policy(conn)?;
                let ctx = projection::load_task_transition_context(conn, &acceptance.task_id)?;
                if let Some(inspected) = inspected {
                    self.check_evidence_source(lock, conn, &ctx.prd_id, inspected)?;
                }
                let submitted_evidence = projection::load_evidence_bundle(
                    conn,
                    &acceptance.task_id,
                    &acceptance.claim_id,
                )?;
                if acceptance.decision == anvil_core::AcceptanceDecision::Approved {
                    let task_view = projection::load_task(conn, &acceptance.task_id)?;
                    if let Some(required_rev) = task_view.resubmission_required_revision {
                        return Err(StoreError::Transition(
                            TransitionError::EvidenceGateFailed {
                                reason: format!(
                                    "task {} requires fresh submission for approved PRD revision {required_rev} before approval",
                                    acceptance.task_id
                                ),
                            },
                        ));
                    }
                    let submitted_commit = projection::load_latest_submitted_commit_sha(
                        conn,
                        &acceptance.task_id,
                        &acceptance.claim_id,
                    )?;
                    let target_commit = submitted_commit
                        .as_deref()
                        .or_else(|| latest_submitted_head_commit(&submitted_evidence));
                    require_passing_local_check_results(
                        conn,
                        &ctx,
                        &acceptance.claim_id,
                        target_commit,
                    )?;
                }

                let review_input = TaskReviewInput {
                    claim_id: &acceptance.claim_id,
                    evidence: &submitted_evidence,
                    acceptance: &acceptance,
                    authority,
                };
                let target_status = validate_task_review(&ctx, &review_input, policy)?;

                let payload = EventPayload::TaskReviewed(TaskReviewedData {
                    task_id: acceptance.task_id.clone(),
                    claim_id: acceptance.claim_id.clone(),
                    acceptance_proof: acceptance,
                    target_status,
                });
                self.append_and_project_locked(lock, conn, actor, now, payload)
            },
        )
    }

    /// Finalize an accepted task (`accepted -> done`) and release its conflict locks.
    ///
    /// Requires passing local `check_results` rows; legacy `evidence_bundles` / `verified_proofs`
    /// records alone never authorize completion (`T108`).
    pub fn complete_task(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let actor_ref = actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "task_completed",
            task_id.as_str(),
            now,
            |lock, conn| {
                let policy = projection::load_policy(conn)?;
                let ctx = projection::load_task_transition_context(conn, task_id)?;
                let task_view = projection::load_task(conn, task_id)?;
                if let Some(required_rev) = task_view.resubmission_required_revision {
                    return Err(StoreError::Transition(
                        TransitionError::EvidenceGateFailed {
                            reason: format!(
                                "task {task_id} requires fresh submission for approved PRD revision {required_rev} before completion"
                            ),
                        },
                    ));
                }
                let submitted_evidence = projection::load_evidence_bundle(conn, task_id, claim_id)?;
                let submitted_commit =
                    projection::load_latest_submitted_commit_sha(conn, task_id, claim_id)?;
                let target_commit = submitted_commit
                    .as_deref()
                    .or_else(|| latest_submitted_head_commit(&submitted_evidence));
                require_passing_local_check_results(conn, &ctx, claim_id, target_commit)?;
                let acceptance = projection::load_latest_acceptance_proof(conn, task_id, claim_id)?
                    .ok_or_else(|| {
                        StoreError::Transition(TransitionError::EvidenceGateFailed {
                            reason: format!("no AcceptanceProof recorded for {task_id}/{claim_id}"),
                        })
                    })?;

                let completion_input = TaskCompletionInput {
                    claim_id,
                    evidence: &submitted_evidence,
                    acceptance: &acceptance,
                };
                validate_task_completion(&ctx, &completion_input, policy)?;

                let payload = EventPayload::TaskCompleted(TaskCompletedData {
                    task_id: task_id.clone(),
                    claim_id: claim_id.clone(),
                    acceptance_proof_id: acceptance.id,
                });
                self.append_and_project_locked(lock, conn, actor, now, payload)
            },
        )
    }

    /// Rebuild `state.db` completely from `events.jsonl` while verifying event hash-chain integrity.
    pub fn replay_from_empty(
        state_dir: impl AsRef<Path>,
    ) -> Result<(Self, ReplayReport), StoreError> {
        let dir = state_dir.as_ref().to_path_buf();
        crate::prd_store::validate_native_state_path(&dir)?;
        let events_path = dir.join(EVENTS_LOG_FILENAME);
        if !inspect_regular_file(&events_path)? {
            return Err(StoreError::NotInitialized(dir.display().to_string()));
        }

        let _lock = acquire_sidecar_lock(&dir)?;
        if !inspect_regular_file(&events_path)? {
            return Err(StoreError::NotInitialized(dir.display().to_string()));
        }
        let events = read_and_verify_event_log(&events_path)?;
        if events.is_empty() {
            return Err(StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::EmptyLog,
                reason: "events.jsonl is empty; missing ProjectInitialized genesis event"
                    .to_owned(),
            });
        }

        let tmp_db = dir.join("state.db.rebuilding");
        let final_db = dir.join(STATE_DB_FILENAME);
        let _ = inspect_sqlite_files(&tmp_db)?;
        let _ = inspect_sqlite_files(&final_db)?;
        replay_events_into_staging_db(&events, &tmp_db)?;

        // Remove sidecar WAL/SHM files for destination before atomic rename.
        remove_wal_sidecars(&final_db)?;
        fs::rename(&tmp_db, &final_db)?;
        sync_dir(&dir)?;

        let mut conn = open_store_db(&final_db, false)?;
        let snapshot = projection::build_canonical_snapshot(&mut conn)?;
        let report = ReplayReport {
            events_replayed: u64::try_from(events.len()).unwrap_or(0),
            last_event_id: snapshot.document.status.last_event_id.clone(),
            state_sha256: snapshot.state_sha256,
        };

        Ok((Self { state_dir: dir }, report))
    }

    /// Replay `events.jsonl` into a brand-new SQLite database at `target_db_path` without
    /// modifying or opening raw OS descriptors on any active `state.db`.
    ///
    /// Returns the zero-skip-list canonical snapshot and replay report for online
    /// equivalence verification.
    pub fn replay_into_fresh_db(
        events_path: impl AsRef<Path>,
        target_db_path: impl AsRef<Path>,
    ) -> Result<(CanonicalStateSnapshot, ReplayReport), StoreError> {
        let events_path = events_path.as_ref();
        let target_db = target_db_path.as_ref();
        if !inspect_regular_file(events_path)? {
            return Err(StoreError::NotInitialized(
                events_path.display().to_string(),
            ));
        }
        if inspect_sqlite_files(target_db)? {
            return Err(StoreError::AlreadyInitialized(
                target_db.display().to_string(),
            ));
        }

        let events = read_and_verify_event_log(events_path)?;
        if events.is_empty() {
            return Err(StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::EmptyLog,
                reason: "events.jsonl is empty; missing ProjectInitialized genesis event"
                    .to_owned(),
            });
        }

        if let Some(parent) = target_db.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_real_directory(parent)?;
        }

        let staging_db = sqlite_sidecar_path(target_db, ".rebuilding");
        let _ = inspect_sqlite_files(&staging_db)?;
        replay_events_into_staging_db(&events, &staging_db)?;

        remove_wal_sidecars(target_db)?;
        fs::rename(&staging_db, target_db)?;
        if let Some(parent) = target_db.parent()
            && !parent.as_os_str().is_empty()
        {
            sync_dir(parent)?;
        }

        let mut conn = open_store_db(target_db, false)?;
        let snapshot = projection::build_canonical_snapshot(&mut conn)?;
        let report = ReplayReport {
            events_replayed: u64::try_from(events.len()).unwrap_or(0),
            last_event_id: snapshot.document.status.last_event_id.clone(),
            state_sha256: snapshot.state_sha256.clone(),
        };

        Ok((snapshot, report))
    }

    /// Read project status summary.
    pub fn status(&self) -> Result<ProjectStatus, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::load_status(&conn)
    }

    /// List all PRDs ordered by `prd_id`.
    pub fn list_prds(&self) -> Result<Vec<PrdView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_prds(&conn)
    }

    /// Compute the deterministic PRD prerequisite DAG, topological execution order, and
    /// per-PRD eligibility across all submitted PRDs (`R011`).
    pub fn prd_prerequisite_graph(&self) -> Result<PrdPrerequisiteGraph, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::compute_prd_prerequisite_graph(&conn)
    }

    /// Compute prerequisite eligibility for a single submitted PRD (`R011`).
    pub fn prd_eligibility(&self, prd_id: &PrdId) -> Result<PrdEligibility, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::compute_prd_eligibility(&conn, prd_id)
    }

    /// List all tasks ordered by `task_id`.
    pub fn list_tasks(&self) -> Result<Vec<TaskView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_tasks(&conn)
    }

    /// Record a queued/running/superseded/cancelled automatic check (`T101`, `T002`, `R014`).
    pub fn record_check_queued(
        &self,
        data: CheckQueuedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.record_check_queued_checked(data, None, actor, now)
    }

    /// Record a queued/running/superseded/cancelled automatic check while enforcing optional
    /// `expected_task_revision` and terminal `pending_checks` immutability under `state.lock`
    /// (`R4-F002`).
    pub fn record_check_queued_checked(
        &self,
        data: CheckQueuedData,
        expected_task_revision: Option<u64>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        if data.check_id.trim().is_empty() {
            return Err(StoreError::InvalidCheckResult {
                reason: "check_id must be non-empty".to_owned(),
            });
        }
        let target_id = data.task_id.to_string();
        self.run_locked_mutation(&actor, "check_queued", &target_id, now, |lock, conn| {
            let task = projection::load_task(conn, &data.task_id)?;
            if let Some(expected_rev) = expected_task_revision
                && task.revision != expected_rev
            {
                return Err(StoreError::TaskRevisionConflict {
                    task_id: data.task_id.to_string(),
                    expected_revision: expected_rev,
                    actual_revision: task.revision,
                    reason: "task revision changed before pending check transition".to_owned(),
                });
            }
            let existing_status: Option<String> = conn
                .query_row(
                    "SELECT status FROM pending_checks WHERE check_id = ?1",
                    params![&data.check_id],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(ref current_status) = existing_status {
                if matches!(
                    current_status.as_str(),
                    "cancelled" | "superseded" | "completed"
                ) {
                    return Err(StoreError::Transition(
                        TransitionError::EvidenceGateFailed {
                            reason: format!(
                                "pending check `{}` is already terminal (status={current_status}); cannot transition to {}",
                                data.check_id,
                                data.status.as_str()
                            ),
                        },
                    ));
                }
                if current_status == "running" && data.status == PendingCheckStatus::Queued {
                    return Err(StoreError::Transition(
                        TransitionError::EvidenceGateFailed {
                            reason: format!(
                                "pending check `{}` cannot transition backwards from running to queued",
                                data.check_id
                            ),
                        },
                    ));
                }
            }
            self.append_and_project_locked(
                lock,
                conn,
                actor.clone(),
                now,
                EventPayload::CheckQueued(data),
            )
        })
    }

    /// Record a completed automatic proof check (`T101`, `R004`, `R007`, `R008`).
    ///
    /// Fails closed without appending an event or publishing a reusable pass if the checked
    /// Git tree or any required `R004` reuse input is missing or inconsistent with `reuse_key`.
    pub fn record_check_completed(
        &self,
        data: CheckCompletedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        if data.result_id.trim().is_empty() {
            return Err(StoreError::InvalidCheckResult {
                reason: "result_id must be non-empty".to_owned(),
            });
        }
        data.reuse_inputs
            .validate()
            .map_err(|reason| StoreError::InvalidCheckResult {
                reason: reason.to_owned(),
            })?;
        let expected_key = data.reuse_inputs.reuse_key()?;
        if data.reuse_key != expected_key {
            return Err(StoreError::InvalidCheckResult {
                reason: "reuse_key does not match canonical R004 reuse_inputs digest".to_owned(),
            });
        }
        let target_id = data.task_id.to_string();
        self.run_locked_mutation(&actor, "check_completed", &target_id, now, |lock, conn| {
            let _ = projection::load_task(conn, &data.task_id)?;
            self.append_and_project_locked(
                lock,
                conn,
                actor.clone(),
                now,
                EventPayload::CheckCompleted(data),
            )
        })
    }

    /// List pending/historical check queue rows (optionally filtered to `task_id`).
    pub fn list_pending_checks(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<PendingCheckView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_pending_checks(&conn, task_id)
    }

    /// List completed automatic check results (optionally filtered to `task_id`).
    pub fn list_check_results(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<CheckResultView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_check_results(&conn, task_id)
    }

    /// Look up the most recent reusable passing check result matching `reuse_key` (`R004`).
    pub fn find_reusable_pass(
        &self,
        reuse_key: &str,
    ) -> Result<Option<CheckResultView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::find_reusable_pass(&conn, reuse_key)
    }

    /// Record a task label (`"tests changed"`, `"tests changed, not reviewed"`,
    /// `"check replaced"`, `"merged with unchecked commits"`).
    pub fn record_task_label(
        &self,
        data: TaskLabelRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        validate_safe_text_field("task label", &data.label, 1, 128)?;
        if let Some(ref commit) = data.commit_sha {
            validate_safe_oid("commit_sha", commit)?;
        }
        if let Some(ref detail) = data.detail {
            validate_safe_text_field("task label detail", detail, 0, 2048)?;
        }
        if let Some(ref old_cmd) = data.replaced_check_old {
            validate_safe_text_field("replaced_check_old", old_cmd, 0, MAX_COMMAND_BYTES)?;
        }
        if let Some(ref new_cmd) = data.replaced_check_new {
            validate_safe_text_field("replaced_check_new", new_cmd, 1, MAX_COMMAND_BYTES)?;
        }
        if let Some(ref rev_cmd) = data.review_command {
            validate_safe_text_field("review_command", rev_cmd, 0, 1024)?;
        }
        let target_id = data.task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "task_label_recorded",
            &target_id,
            now,
            |lock, conn| {
                let _ = projection::load_task(conn, &data.task_id)?;
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::TaskLabelRecorded(data),
                )
            },
        )
    }

    /// Record a task landing disposition (`T008`, `R019`, `apply --landed`).
    pub fn record_task_landed(
        &self,
        data: TaskLandedRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        if let Some(ref commit) = data.commit_sha {
            validate_safe_oid("commit_sha", commit)?;
        }
        if let Some(ref reason) = data.reason {
            validate_safe_text_field("landing reason", reason, 0, 2048)?;
        }
        let target_id = data.task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "task_landed_recorded",
            &target_id,
            now,
            |lock, conn| {
                let _ = projection::load_task(conn, &data.task_id)?;
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::TaskLandedRecorded(data),
                )
            },
        )
    }

    /// List recorded labels for `task_id` (or all tasks when `None`).
    pub fn list_task_labels(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<TaskLabelView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_task_labels(&conn, task_id)
    }

    /// List recorded task landings for `task_id` (or all tasks when `None`).
    pub fn list_task_landings(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<TaskLandingView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_task_landings(&conn, task_id)
    }

    /// Record a question (with optional assumption) against a task (`v0.6-daily-use:T103`, `R004`).
    pub fn record_task_question_asked(
        &self,
        data: TaskQuestionAskedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        validate_safe_text_field("question_id", &data.question_id, 1, 64)?;
        validate_safe_text_field("question", &data.question, 1, 4096)?;
        if let Some(ref assumption) = data.assumption {
            validate_safe_text_field("assumption", assumption, 1, 4096)?;
        }
        if let Some(ref branch) = data.branch {
            validate_safe_text_field("branch", branch, 1, 512)?;
        }
        let target_id = data.task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "task_question_asked",
            &target_id,
            now,
            |lock, conn| {
                let _ = projection::load_task(conn, &data.task_id)?;
                if projection::get_task_question(conn, &data.question_id)?.is_some() {
                    return Err(StoreError::InvalidSchema(format!(
                        "question_id `{}` already exists",
                        data.question_id
                    )));
                }
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::TaskQuestionAsked(data),
                )
            },
        )
    }

    /// Record the owner's answer (and optional disagreement / follow-up task) for a question
    /// (`v0.6-daily-use:T103`, `R005`, `R006`).
    pub fn record_task_question_answered(
        &self,
        data: TaskQuestionAnsweredData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        validate_safe_text_field("question_id", &data.question_id, 1, 64)?;
        validate_safe_text_field("answer", &data.answer, 1, 4096)?;
        let target_id = data.task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "task_question_answered",
            &target_id,
            now,
            |lock, conn| {
                let existing =
                    projection::get_task_question(conn, &data.question_id)?.ok_or_else(|| {
                        StoreError::InvalidSchema(format!(
                            "question_id `{}` not found",
                            data.question_id
                        ))
                    })?;
                if existing.task_id != data.task_id {
                    return Err(StoreError::InvalidSchema(format!(
                        "question_id `{}` belongs to task {}, not {}",
                        data.question_id, existing.task_id, data.task_id
                    )));
                }
                if existing.answer.is_some() {
                    return Err(StoreError::InvalidSchema(format!(
                        "question_id `{}` has already been answered",
                        data.question_id
                    )));
                }
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::TaskQuestionAnswered(data),
                )
            },
        )
    }

    /// Atomically validate, allocate the next monotonic question ID, optionally cancel pending
    /// checks / release the claim / block the task, and record `TaskQuestionAsked` under one
    /// `state.lock` critical section (`v0.6-daily-use:T104`, `R004`).
    pub fn ask_task_question(
        &self,
        input: AskTaskQuestionInput<'_>,
    ) -> Result<AskTaskQuestionOutcome, StoreError> {
        let question = input.question.trim();
        validate_safe_text_field("question", question, 1, 4096)?;
        let assumption = match input.assumption.map(str::trim) {
            None => None,
            Some(a) => {
                validate_safe_text_field("assumption", a, 1, 4096)?;
                Some(a.to_owned())
            }
        };
        let blocked_task = assumption.is_none();
        let target_id = input.task_id.to_string();
        let actor_ref = input.actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "task_question_asked",
            &target_id,
            input.now,
            |lock, conn| {
                let task = projection::load_task(conn, input.task_id)?;
                let Some(claim_id) = task.active_claim_id.clone() else {
                    return Ok(AskTaskQuestionOutcome::NoActiveClaim);
                };
                let claim = projection::load_claim(conn, &claim_id)?;
                if claim.holder != input.actor {
                    return Ok(AskTaskQuestionOutcome::NotHolder {
                        holder: claim.holder,
                    });
                }
                claims::verify_claim_discriminator(
                    &claim,
                    None,
                    input.session_id.filter(|_| claim.session_id.is_some()),
                )?;
                if blocked_task
                    && !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress)
                {
                    return Err(StoreError::Transition(
                        TransitionError::InvalidTaskTransition {
                            from: task.status.to_string(),
                            to: TaskStatus::Blocked.to_string(),
                        },
                    ));
                }

                let branch = claim.branch.clone();
                if let Some(ref branch_name) = branch {
                    validate_safe_text_field("branch", branch_name, 1, 512)?;
                }
                let question_id = next_question_id_on_conn(conn)?;
                let mut payloads = Vec::new();
                let released_claim_id = if blocked_task {
                    for row in projection::list_pending_checks(conn, Some(input.task_id))? {
                        if matches!(
                            row.status,
                            PendingCheckStatus::Queued | PendingCheckStatus::Running
                        ) {
                            payloads.push(EventPayload::CheckQueued(CheckQueuedData {
                                check_id: row.check_id,
                                task_id: row.task_id,
                                claim_id: row.claim_id,
                                commit_sha: row.commit_sha,
                                tree_sha: row.tree_sha,
                                commands: row.commands,
                                status: PendingCheckStatus::Cancelled,
                                worker_attempts: row.worker_attempts,
                                worker_pid: row.worker_pid,
                                fresh: row.fresh,
                            }));
                        }
                    }
                    let block_reason = truncate_utf8_bytes(
                        &format!("Waiting on question {question_id}: {question}"),
                        2048,
                    );
                    payloads.push(EventPayload::ClaimReleased(ClaimReleasedData {
                        claim_id: claim_id.clone(),
                        task_id: input.task_id.clone(),
                        reason: block_reason.clone(),
                        forced: false,
                    }));
                    payloads.push(EventPayload::TaskStatusChanged(TaskStatusChangedData {
                        task_id: input.task_id.clone(),
                        from: TaskStatus::Ready,
                        to: TaskStatus::Blocked,
                        reason: Some(block_reason),
                        closure_resolution: None,
                    }));
                    Some(claim_id.clone())
                } else {
                    None
                };

                payloads.push(EventPayload::TaskQuestionAsked(TaskQuestionAskedData {
                    question_id: question_id.clone(),
                    task_id: input.task_id.clone(),
                    claim_id: Some(claim_id.clone()),
                    question: question.to_owned(),
                    assumption: assumption.clone(),
                    blocked_task,
                    branch: branch.clone(),
                }));

                self.append_and_project_batch_locked(lock, conn, input.actor, input.now, payloads)?;

                Ok(AskTaskQuestionOutcome::Asked(AskTaskQuestionResult {
                    question_id,
                    task_id: input.task_id.clone(),
                    claim_id,
                    assumption,
                    blocked_task,
                    branch,
                    released_claim_id,
                }))
            },
        )
    }

    /// Atomically validate the owner's reply, optionally reopen a blocked task or create one
    /// small follow-up task on disagreement, and record `TaskQuestionAnswered` under one
    /// `state.lock` critical section (`v0.6-daily-use:T104`, `R005`, `R006`).
    pub fn answer_task_question(
        &self,
        input: AnswerTaskQuestionInput<'_>,
    ) -> Result<AnswerTaskQuestionOutcome, StoreError> {
        let question_id = input.question_id.trim();
        validate_safe_text_field("question_id", question_id, 1, 64)?;
        let reply = input.answer.trim();
        if reply.is_empty() {
            return Err(StoreError::InvalidCheckResult {
                reason: "answer must be non-empty".to_owned(),
            });
        }
        validate_safe_multiline_text_field("answer", reply, 4096, true)?;
        let actor_ref = input.actor.clone();
        self.run_locked_mutation(
            &actor_ref,
            "task_question_answered",
            question_id,
            input.now,
            |lock, conn| {
                let Some(existing) = projection::get_task_question(conn, question_id)? else {
                    return Ok(AnswerTaskQuestionOutcome::NotFound);
                };
                if existing.answer.is_some() {
                    return Ok(AnswerTaskQuestionOutcome::AlreadyAnswered {
                        task_id: existing.task_id,
                    });
                }
                if existing.asked_by == input.actor {
                    return Ok(AnswerTaskQuestionOutcome::SelfAnswer {
                        task_id: existing.task_id,
                    });
                }
                if input.disagrees && existing.assumption.is_none() {
                    return Ok(AnswerTaskQuestionOutcome::NoAssumption {
                        task_id: existing.task_id,
                    });
                }

                let task = projection::load_task(conn, &existing.task_id)?;
                let mut payloads = Vec::new();

                let reopened_to_ready =
                    if existing.blocked_task && task.status == TaskStatus::Blocked {
                        let reopen_reason = truncate_utf8_bytes(
                            &format!("Answered question {question_id}: {reply}"),
                            2048,
                        );
                        payloads.push(EventPayload::TaskStatusChanged(TaskStatusChangedData {
                            task_id: existing.task_id.clone(),
                            from: TaskStatus::Blocked,
                            to: TaskStatus::Ready,
                            reason: Some(reopen_reason),
                            closure_resolution: None,
                        }));
                        true
                    } else {
                        false
                    };

                let is_finished = matches!(
                    task.status,
                    TaskStatus::Done | TaskStatus::Accepted | TaskStatus::Closed
                );
                let follow_up_task_id = if input.disagrees && is_finished {
                    let single_line_reply: String = reply
                        .lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty())
                        .unwrap_or("")
                        .chars()
                        .filter(|&c| !c.is_control() && !is_bidi_control(c))
                        .collect();
                    let redacted_reply = redact_text(&single_line_reply);
                    let safe_reply: String = redacted_reply.chars().take(72).collect();
                    let title = format!(
                        "Follow up {} {}: {}",
                        existing.task_id, existing.question_id, safe_reply
                    );
                    let check = task
                        .verification_contract
                        .required_commands
                        .first()
                        .map(String::as_str)
                        .filter(|cmd| !cmd.trim().is_empty())
                        .unwrap_or("cargo test");
                    let (follow_up_id, task_payload) = build_small_task_payload(
                        conn,
                        &title,
                        check,
                        &task.conflict_files,
                        anvil_core::TaskType::Feature,
                    )?;
                    payloads.push(task_payload);
                    Some(follow_up_id)
                } else {
                    None
                };

                let notify_holder = if input.disagrees && !is_finished {
                    match task.active_claim_id.as_ref() {
                        Some(cid) => Some(projection::load_claim(conn, cid)?.holder),
                        None => None,
                    }
                } else {
                    None
                };

                payloads.push(EventPayload::TaskQuestionAnswered(
                    TaskQuestionAnsweredData {
                        question_id: existing.question_id.clone(),
                        task_id: existing.task_id.clone(),
                        answer: reply.to_owned(),
                        disagrees: input.disagrees,
                        follow_up_task_id: follow_up_task_id.clone(),
                    },
                ));

                self.append_and_project_batch_locked(lock, conn, input.actor, input.now, payloads)?;

                Ok(AnswerTaskQuestionOutcome::Answered(
                    AnswerTaskQuestionResult {
                        question_id: existing.question_id,
                        task_id: existing.task_id,
                        reopened_to_ready,
                        disagrees: input.disagrees,
                        notify_holder,
                        follow_up_task_id,
                    },
                ))
            },
        )
    }

    /// Look up a single task question by `question_id`.
    pub fn get_task_question(
        &self,
        question_id: &str,
    ) -> Result<Option<TaskQuestionView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::get_task_question(&conn, question_id)
    }

    /// List recorded task questions for `task_id` (or all tasks when `None`).
    pub fn list_task_questions(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<TaskQuestionView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_task_questions(&conn, task_id)
    }

    /// List unanswered task questions ordered chronologically.
    pub fn list_unanswered_questions(&self) -> Result<Vec<TaskQuestionView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_unanswered_questions(&conn)
    }

    fn validate_closing_review_recorded_data(
        data: &ClosingReviewRecordedData,
    ) -> Result<(), StoreError> {
        validate_safe_text_field("review_id", &data.review_id, 1, 128)?;
        validate_safe_text_field("result_key", &data.result_key, 1, 128)?;
        if data.approved_revision == 0 {
            return Err(StoreError::InvalidCheckResult {
                reason: "closing review requires approved_revision >= 1".to_owned(),
            });
        }
        validate_safe_oid("integrated_commit", &data.integrated_commit)?;
        for commit in data.task_commits.values() {
            validate_safe_oid("task_commit", commit)?;
        }
        let expected_key = ClosingResultIdentity {
            prd_id: data.prd_id.clone(),
            approved_revision: data.approved_revision,
            task_commits: data.task_commits.clone(),
        }
        .result_key()?;
        if data.result_key != expected_key {
            return Err(StoreError::InvalidCheckResult {
                reason: "result_key does not match canonical ClosingResultIdentity digest"
                    .to_owned(),
            });
        }
        if let Some(reason) = &data.reason {
            validate_safe_text_field("closing review reason", reason, 0, 2048)?;
        }
        for req in &data.requirement_results {
            validate_safe_text_field("requirement_id", &req.requirement_id, 1, 128)?;
            if let Some(cmd) = &req.test_command {
                validate_safe_text_field("requirement test_command", cmd, 0, MAX_COMMAND_BYTES)?;
            }
            if let Some(reason) = &req.reason {
                validate_safe_text_field("requirement reason", reason, 0, 2048)?;
            }
        }
        Ok(())
    }

    fn validate_closing_finding_recorded_data(
        data: &ClosingFindingRecordedData,
    ) -> Result<(), StoreError> {
        validate_safe_text_field("review_id", &data.review_id, 1, 128)?;
        validate_safe_text_field("finding_id", &data.finding_id, 1, 128)?;
        validate_safe_text_field("finding title", &data.title, 1, 512)?;
        validate_safe_text_field("finding user_impact", &data.user_impact, 1, 2048)?;
        validate_safe_text_field(
            "finding test_command",
            &data.test_command,
            1,
            MAX_COMMAND_BYTES,
        )?;
        if let Some(req_id) = &data.requirement_id {
            validate_safe_text_field("finding requirement_id", req_id, 1, 128)?;
        }
        if let Some(commit_ref) = &data.test_commit_ref {
            validate_safe_text_field("finding test_commit_ref", commit_ref, 1, 256)?;
        }
        if let Some(reason) = &data.status_reason {
            validate_safe_text_field("finding status_reason", reason, 0, 2048)?;
        }
        if let Some(disputed) = &data.disputed_reason {
            validate_safe_text_field("finding disputed_reason", disputed, 0, 2048)?;
        }
        Ok(())
    }

    fn validate_closing_finding_test_recorded_data(
        data: &mut ClosingFindingTestRecordedData,
    ) -> Result<(), StoreError> {
        validate_safe_text_field("review_id", &data.review_id, 1, 128)?;
        validate_safe_text_field("finding_id", &data.finding_id, 1, 128)?;
        if data.run_number == 0 {
            return Err(StoreError::InvalidCheckResult {
                reason: "closing finding test run_number must be >= 1".to_owned(),
            });
        }
        validate_safe_oid("commit_sha", &data.commit_sha)?;
        validate_safe_text_field("finding test command", &data.command, 1, MAX_COMMAND_BYTES)?;
        validate_safe_multiline_text_field(
            "finding test output_extract",
            &data.output_extract,
            16_384,
            false,
        )?;
        data.output_extract = redact_text(&data.output_extract);
        Ok(())
    }

    /// Publish verified results and their evidence in a single batch. A stale
    /// result returns `false` and writes nothing.
    pub fn complete_closing_review(
        &self,
        data: ClosingReviewRecordedData,
        mut findings: Vec<(
            ClosingFindingRecordedData,
            Vec<ClosingFindingTestRecordedData>,
        )>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        use anvil_core::{CheckOutcomeKind, ClosingFindingStatus};

        Self::validate_closing_review_recorded_data(&data)?;
        if data.status != ClosingReviewStatus::Completed {
            return Err(StoreError::InvalidCheckResult {
                reason: "closing report requires Completed status".to_owned(),
            });
        }
        let mut ids = std::collections::BTreeSet::new();
        for (finding, tests) in &mut findings {
            Self::validate_closing_finding_recorded_data(finding)?;
            if finding.prd_id != data.prd_id
                || finding.review_id != data.review_id
                || !ids.insert(&finding.finding_id)
            {
                return Err(StoreError::InvalidCheckResult {
                    reason: "duplicate or mismatched finding in closing report".to_owned(),
                });
            }
            if !matches!(
                finding.status,
                ClosingFindingStatus::Confirmed | ClosingFindingStatus::Unconfirmed
            ) {
                return Err(StoreError::InvalidCheckResult {
                    reason: "closing report finding must be Confirmed or Unconfirmed".to_owned(),
                });
            }
            for (index, test) in tests.iter_mut().enumerate() {
                Self::validate_closing_finding_test_recorded_data(test)?;
                if test.prd_id != data.prd_id
                    || test.review_id != data.review_id
                    || test.finding_id != finding.finding_id
                    || test.phase != anvil_core::ClosingFindingTestPhase::Confirmation
                    || usize::try_from(test.run_number).ok() != Some(index + 1)
                {
                    return Err(StoreError::InvalidCheckResult {
                        reason: "mismatched confirmation run in closing report".to_owned(),
                    });
                }
            }
            if finding.status == ClosingFindingStatus::Confirmed {
                // The verifier retains a Git ref for added tests. Both runs still record
                // the exact commit OID, never the name of that ref.
                let same_target = match (tests.as_slice(), &finding.test_commit_ref) {
                    ([first, second], Some(name)) => {
                        let expected = format!(
                            "refs/anvil/closing/{}/{}",
                            data.review_id, finding.finding_id
                        );
                        name == &expected && first.commit_sha == second.commit_sha
                    }
                    ([first, second], None) => {
                        first.commit_sha == data.integrated_commit
                            && second.commit_sha == data.integrated_commit
                    }
                    _ => false,
                };
                if !same_target
                    || tests.iter().any(|test| {
                        test.command != finding.test_command
                            || test.outcome != CheckOutcomeKind::CheckFailed
                            || test.exit_code.is_none_or(|code| code == 0)
                            || test.test_count.unwrap_or(0) == 0
                    })
                {
                    return Err(StoreError::InvalidCheckResult {
                        reason: "confirmed finding requires two counted failures on the same command and commit".to_owned(),
                    });
                }
            }
        }
        let target_id = data.review_id.clone();
        self.run_locked_mutation(
            &actor,
            "closing_review_completed",
            &target_id,
            now,
            |lock, conn| {
                let prd = projection::load_prd(conn, &data.prd_id)?;
                if prd.status != PrdStatus::Approved
                    || prd.revision != data.approved_revision
                    || prd.approved_revision != Some(data.approved_revision)
                {
                    return Ok(false);
                }
                let Some(review) = projection::current_closing_review(conn, &data.prd_id)? else {
                    return Ok(false);
                };
                if review.review_id != data.review_id
                    || review.approved_revision != data.approved_revision
                    || !matches!(
                        review.status,
                        ClosingReviewStatus::Due | ClosingReviewStatus::Running
                    )
                    || review.integrated_commit != data.integrated_commit
                    || review.result_key != data.result_key
                {
                    return Ok(false);
                }
                let mut payloads = vec![EventPayload::ClosingReviewRecorded(data)];
                for (finding, tests) in findings {
                    payloads.push(EventPayload::ClosingFindingRecorded(finding));
                    payloads.extend(
                        tests
                            .into_iter()
                            .map(EventPayload::ClosingFindingTestRecorded),
                    );
                }
                self.append_and_project_batch_locked(lock, conn, actor.clone(), now, payloads)?;
                Ok(true)
            },
        )
    }

    /// Record or update a delivery closing review (`v0.6-delivery-closing:T101`, `R001`, `R002`).
    ///
    /// Returns `Ok(None)` (idempotent no-op) if an active non-superseded review already exists
    /// for `(data.prd_id, data.result_key)` with a different `review_id` or the exact same status
    /// and no new requirement results, ensuring restarts and concurrent callers never start a
    /// second review for one delivered result.
    pub fn record_closing_review(
        &self,
        data: ClosingReviewRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Option<Event>, StoreError> {
        Self::validate_closing_review_recorded_data(&data)?;
        let target_id = data.review_id.clone();
        self.run_locked_mutation(
            &actor,
            "closing_review_recorded",
            &target_id,
            now,
            |lock, conn| {
                let _ = projection::load_prd(conn, &data.prd_id)?;
                if let Some(existing_by_id) =
                    projection::get_closing_review_by_id(conn, &data.review_id)?
                {
                    if existing_by_id.prd_id != data.prd_id
                        || existing_by_id.approved_revision != data.approved_revision
                        || existing_by_id.result_key != data.result_key
                    {
                        return Err(StoreError::InvalidCheckResult {
                            reason: "closing review_id already belongs to a different PRD, revision, or result_key"
                                .to_owned(),
                        });
                    }
                    if projection::is_backward_closing_status_transition(
                        existing_by_id.status,
                        data.status,
                    ) {
                        return Ok(None);
                    }
                }
                if let Some(active) = projection::find_active_closing_review_by_result(
                    conn,
                    &data.prd_id,
                    &data.result_key,
                )? && ((active.review_id != data.review_id
                    && data.status != ClosingReviewStatus::Superseded)
                    || (active.review_id == data.review_id
                        && active.status == data.status
                        && active.integrated_commit == data.integrated_commit
                        && (data.requirement_results.is_empty()
                            || active.requirement_results == data.requirement_results)
                        && (data.reason.is_none() || active.reason == data.reason)))
                {
                    return Ok(None);
                }
                let ev = self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::ClosingReviewRecorded(data),
                )?;
                Ok(Some(ev))
            },
        )
    }

    /// Record a closing-review agent execution attempt (`v0.6-delivery-closing:T101`, `R013`).
    pub fn record_closing_review_attempt(
        &self,
        data: ClosingReviewAttemptRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        validate_safe_text_field("review_id", &data.review_id, 1, 128)?;
        if data.attempt_number == 0 {
            return Err(StoreError::InvalidCheckResult {
                reason: "closing review attempt_number must be >= 1".to_owned(),
            });
        }
        if let Some(spec) = &data.reviewer_spec {
            validate_safe_text_field("reviewer_spec", spec, 0, 512)?;
        }
        if let Some(detail) = &data.detail {
            validate_safe_multiline_text_field("attempt detail", detail, 16_384, true)?;
        }
        let target_id = data.review_id.clone();
        self.run_locked_mutation(
            &actor,
            "closing_review_attempt_recorded",
            &target_id,
            now,
            |lock, conn| {
                let review = projection::get_closing_review_by_id(conn, &data.review_id)?
                    .ok_or_else(|| StoreError::InvalidCheckResult {
                        reason: format!("unknown closing review_id {}", data.review_id),
                    })?;
                if review.prd_id != data.prd_id {
                    return Err(StoreError::InvalidCheckResult {
                        reason: "closing review attempt prd_id does not match parent review"
                            .to_owned(),
                    });
                }
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::ClosingReviewAttemptRecorded(data),
                )
            },
        )
    }

    /// Record or update a closing-review finding (`v0.6-delivery-closing:T101`, `R007`-`R010`).
    pub fn record_closing_finding(
        &self,
        data: ClosingFindingRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        Self::validate_closing_finding_recorded_data(&data)?;
        let target_id = data.finding_id.clone();
        self.run_locked_mutation(
            &actor,
            "closing_finding_recorded",
            &target_id,
            now,
            |lock, conn| {
                let review = projection::get_closing_review_by_id(conn, &data.review_id)?
                    .ok_or_else(|| StoreError::InvalidCheckResult {
                        reason: format!("unknown closing review_id {}", data.review_id),
                    })?;
                if review.prd_id != data.prd_id {
                    return Err(StoreError::InvalidCheckResult {
                        reason: "closing finding prd_id does not match parent review".to_owned(),
                    });
                }
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::ClosingFindingRecorded(data),
                )
            },
        )
    }

    /// Record a closing-finding confirmation or verification test run (`T101`, `R008`, `R014`).
    pub fn record_closing_finding_test(
        &self,
        mut data: ClosingFindingTestRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        Self::validate_closing_finding_test_recorded_data(&mut data)?;
        let target_id = data.finding_id.clone();
        self.run_locked_mutation(
            &actor,
            "closing_finding_test_recorded",
            &target_id,
            now,
            |lock, conn| {
                if !projection::closing_finding_exists(
                    conn,
                    &data.review_id,
                    &data.finding_id,
                    &data.prd_id,
                )? {
                    return Err(StoreError::InvalidCheckResult {
                        reason: format!(
                            "unknown closing finding ({}, {}) for PRD {}",
                            data.review_id, data.finding_id, data.prd_id
                        ),
                    });
                }
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::ClosingFindingTestRecorded(data),
                )
            },
        )
    }

    /// Record an owner decision on a closing finding (`T101`, `R011`, `R014`).
    pub fn record_closing_owner_decision(
        &self,
        data: ClosingOwnerDecisionRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        validate_safe_text_field("review_id", &data.review_id, 1, 128)?;
        validate_safe_text_field("finding_id", &data.finding_id, 1, 128)?;
        validate_safe_text_field("owner decision reason", &data.reason, 1, 2048)?;
        let target_id = data.finding_id.clone();
        self.run_locked_mutation(
            &actor,
            "closing_owner_decision_recorded",
            &target_id,
            now,
            |lock, conn| {
                let state: Option<(String, String)> = conn
                    .query_row(
                        "SELECT r.status, f.status
                         FROM closing_findings f
                         JOIN closing_reviews r
                           ON r.review_id = f.review_id AND r.prd_id = f.prd_id
                         WHERE f.review_id = ?1 AND f.finding_id = ?2 AND f.prd_id = ?3",
                        params![
                            data.review_id.as_str(),
                            data.finding_id.as_str(),
                            data.prd_id.as_str()
                        ],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                let Some((review_status, finding_status)) = state else {
                    return Err(StoreError::InvalidCheckResult {
                        reason: format!(
                            "unknown closing finding ({}, {}) for PRD {}",
                            data.review_id, data.finding_id, data.prd_id
                        ),
                    });
                };
                if review_status == ClosingReviewStatus::Superseded.as_str() {
                    return Err(StoreError::InvalidCheckResult {
                        reason: format!(
                            "closing review `{}` has been superseded; owner decision refused",
                            data.review_id
                        ),
                    });
                }
                if finding_status != anvil_core::ClosingFindingStatus::AwaitingOwner.as_str() {
                    return Err(StoreError::InvalidCheckResult {
                        reason: format!(
                            "closing finding `{}` is `{finding_status}` (expected `awaiting_owner`); owner decision refused",
                            data.finding_id
                        ),
                    });
                }
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::ClosingOwnerDecisionRecorded(data),
                )
            },
        )
    }

    /// Atomically validate and apply an owner decision (`FixIt` or `LeaveIt`) on an
    /// `AwaitingOwner` closing finding under a single `state.lock` transaction (`T004`, `R011`).
    ///
    /// Prevents concurrent `FixIt`/`LeaveIt`/supersession races from creating orphaned or
    /// duplicate corrective tasks or reopening blocked tasks when the decision is refused.
    pub fn apply_closing_owner_decision_atomic(
        &self,
        review_id: &str,
        finding_id: &str,
        decision: anvil_core::ClosingOwnerDecisionKind,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(anvil_core::ClosingFindingStatus, Option<TaskId>), StoreError> {
        validate_safe_text_field("review_id", review_id, 1, 128)?;
        validate_safe_text_field("finding_id", finding_id, 1, 128)?;
        validate_safe_text_field("owner decision reason", reason, 1, 2048)?;
        let target_id = finding_id.to_owned();
        self.run_locked_mutation(
            &actor,
            "closing_owner_decision_atomic",
            &target_id,
            now,
            |lock, conn| {
                struct LockedFindingRow {
                    review_status: String,
                    finding_status: String,
                    prd_id_raw: String,
                    title: String,
                    user_impact: String,
                    test_command: String,
                    test_commit_ref: Option<String>,
                    linked_task_id_raw: Option<String>,
                }
                let row: Option<LockedFindingRow> = conn
                    .query_row(
                        "SELECT r.status, f.status, f.prd_id, f.title, f.user_impact, f.test_command,
                                f.test_commit_ref, f.linked_task_id
                         FROM closing_findings f
                         JOIN closing_reviews r
                           ON r.review_id = f.review_id AND r.prd_id = f.prd_id
                         WHERE f.review_id = ?1 AND f.finding_id = ?2",
                        params![review_id, finding_id],
                        |r| {
                            Ok(LockedFindingRow {
                                review_status: r.get(0)?,
                                finding_status: r.get(1)?,
                                prd_id_raw: r.get(2)?,
                                title: r.get(3)?,
                                user_impact: r.get(4)?,
                                test_command: r.get(5)?,
                                test_commit_ref: r.get(6)?,
                                linked_task_id_raw: r.get(7)?,
                            })
                        },
                    )
                    .optional()?;
                let Some(LockedFindingRow {
                    review_status,
                    finding_status,
                    prd_id_raw,
                    title,
                    user_impact,
                    test_command,
                    test_commit_ref,
                    linked_task_id_raw,
                }) = row
                else {
                    return Err(StoreError::NotFound {
                        kind: "closing finding",
                        id: format!("{review_id}/{finding_id}"),
                    });
                };
                if review_status == ClosingReviewStatus::Superseded.as_str() {
                    return Err(StoreError::InvalidCheckResult {
                        reason: format!(
                            "closing review `{review_id}` has been superseded; owner decision refused"
                        ),
                    });
                }
                if finding_status != anvil_core::ClosingFindingStatus::AwaitingOwner.as_str() {
                    return Err(StoreError::InvalidCheckResult {
                        reason: format!(
                            "closing finding `{finding_id}` is `{finding_status}` (expected `awaiting_owner`); owner decision refused"
                        ),
                    });
                }
                let prd_id = PrdId::new(prd_id_raw)?;

                match decision {
                    anvil_core::ClosingOwnerDecisionKind::LeaveIt => {
                        let _ = self.append_and_project_locked(
                            lock,
                            conn,
                            actor.clone(),
                            now,
                            EventPayload::ClosingOwnerDecisionRecorded(
                                ClosingOwnerDecisionRecordedData {
                                    review_id: review_id.to_owned(),
                                    finding_id: finding_id.to_owned(),
                                    prd_id,
                                    decision,
                                    reason: reason.to_owned(),
                                    created_task_id: None,
                                },
                            ),
                        )?;
                        Ok((anvil_core::ClosingFindingStatus::LeftByOwner, None))
                    }
                    anvil_core::ClosingOwnerDecisionKind::FixIt => {
                        let prd_tasks = projection::list_tasks_for_prd(conn, &prd_id)?;
                        let marker = anvil_core::closing_finding_marker(review_id, finding_id);
                        let existing_reusable = linked_task_id_raw
                            .as_deref()
                            .and_then(|raw| TaskId::new(raw).ok())
                            .and_then(|tid| prd_tasks.iter().find(|t| t.task_id == tid))
                            .filter(|t| {
                                t.closing_review
                                    && !matches!(
                                        t.status,
                                        TaskStatus::Closed | TaskStatus::Withdrawn
                                    )
                            })
                            .or_else(|| {
                                prd_tasks.iter().find(|t| {
                                    t.closing_review
                                        && !matches!(
                                            t.status,
                                            TaskStatus::Closed | TaskStatus::Withdrawn
                                        )
                                        && t.description.lines().next() == Some(marker.as_str())
                                })
                            });

                        let mut payloads: Vec<EventPayload> = Vec::with_capacity(2);
                        let task_id = if let Some(existing) = existing_reusable {
                            if existing.status == TaskStatus::Blocked {
                                payloads.push(EventPayload::TaskStatusChanged(
                                    TaskStatusChangedData {
                                        task_id: existing.task_id.clone(),
                                        from: TaskStatus::Blocked,
                                        to: TaskStatus::Ready,
                                        reason: Some(reason.to_owned()),
                                        closure_resolution: None,
                                    },
                                ));
                            }
                            existing.task_id.clone()
                        } else {
                            if projection::small_list_owner(conn)?.as_ref() == Some(&prd_id) {
                                return Err(StoreError::InvalidTaskRevision {
                                    task_id: prd_id.to_string(),
                                    reason: "closing-review corrective task cannot belong to the unplanned small list".into(),
                                });
                            }
                            const CLOSING_REVIEW_TASK_ORDINAL_BASE: i64 = 9000;
                            let mut ordinal: i64 = CLOSING_REVIEW_TASK_ORDINAL_BASE
                                + conn.query_row(
                                    "SELECT COUNT(*) + 1 FROM tasks WHERE prd_id = ?1 AND closing_review = 1",
                                    params![prd_id.as_str()],
                                    |r| r.get::<_, i64>(0),
                                )?;
                            let prd_slug = prd_id
                                .as_str()
                                .strip_prefix("PRD-")
                                .unwrap_or(prd_id.as_str());
                            let new_tid = loop {
                                let candidate =
                                    TaskId::qualify(prd_slug, &format!("T{ordinal:03}"))?;
                                if !task_exists_in_db(conn, &candidate)? {
                                    break candidate;
                                }
                                ordinal += 1;
                            };
                            let safe_title = validate_single_line_task_text(
                                &new_tid,
                                "title",
                                &title,
                                MAX_TITLE_BYTES,
                            )?;
                            let description = anvil_core::closing_review_repair_description(
                                review_id,
                                finding_id,
                                &user_impact,
                                test_commit_ref.as_deref(),
                            );
                            validate_safe_multiline_text_field(
                                "description",
                                &description,
                                4096,
                                true,
                            )?;
                            let safe_check = validate_single_line_task_text(
                                &new_tid,
                                "check",
                                &test_command,
                                MAX_COMMAND_BYTES,
                            )?;
                            if anvil_core::is_collect_only_test_command(&safe_check) {
                                return Err(StoreError::InvalidTaskRevision {
                                    task_id: new_tid.to_string(),
                                    reason: format!(
                                        "check `{safe_check}` is collect-only and cannot prove a fix"
                                    ),
                                });
                            }
                            payloads.push(EventPayload::TaskCreated(TaskCreatedData {
                                task_id: new_tid.clone(),
                                prd_id: prd_id.clone(),
                                title: safe_title,
                                description,
                                priority: Some(TaskPriority::High),
                                acceptance_criteria: vec![format!("Run `{safe_check}` and pass")],
                                verification_contract: VerificationContract {
                                    required_commands: vec![safe_check],
                                    require_independent_verification: false,
                                    ..VerificationContract::default()
                                },
                                depends_on: Vec::new(),
                                conflict_files: Vec::new(),
                                conflict_groups: Vec::new(),
                                approved_prd_revision: None,
                                task_type: None,
                                origin: Some(anvil_core::TaskOrigin::ClosingReview),
                            }));
                            new_tid
                        };

                        payloads.push(EventPayload::ClosingOwnerDecisionRecorded(
                            ClosingOwnerDecisionRecordedData {
                                review_id: review_id.to_owned(),
                                finding_id: finding_id.to_owned(),
                                prd_id,
                                decision,
                                reason: reason.to_owned(),
                                created_task_id: Some(task_id.clone()),
                            },
                        ));
                        let _ = self.append_and_project_batch_locked(
                            lock,
                            conn,
                            actor.clone(),
                            now,
                            payloads,
                        )?;
                        Ok((anvil_core::ClosingFindingStatus::Linked, Some(task_id)))
                    }
                }
            },
        )
    }

    /// List recorded closing reviews (optionally filtered to `prd_id`).
    pub fn list_closing_reviews(
        &self,
        prd_id: Option<&PrdId>,
    ) -> Result<Vec<ClosingReviewView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_closing_reviews(&conn, prd_id)
    }

    /// Return the active (non-superseded) closing review for `prd_id`, if any.
    pub fn current_closing_review(
        &self,
        prd_id: &PrdId,
    ) -> Result<Option<ClosingReviewView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::current_closing_review(&conn, prd_id)
    }

    /// List recorded closing review attempts (optionally filtered to `review_id`).
    pub fn list_closing_review_attempts(
        &self,
        review_id: Option<&str>,
    ) -> Result<Vec<ClosingReviewAttemptView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_closing_review_attempts(&conn, review_id)
    }

    /// List recorded closing findings (optionally filtered to `review_id`).
    pub fn list_closing_findings(
        &self,
        review_id: Option<&str>,
    ) -> Result<Vec<ClosingFindingView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_closing_findings(&conn, review_id)
    }

    /// List linked closing findings for the given tasks.
    pub fn list_linked_closing_findings(
        &self,
        task_ids: &[TaskId],
    ) -> Result<Vec<ClosingFindingView>, StoreError> {
        if task_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_linked_closing_findings(&conn, task_ids)
    }

    /// List recorded closing finding test runs (optionally filtered by `review_id` and/or `finding_id`).
    pub fn list_closing_finding_tests(
        &self,
        review_id: Option<&str>,
        finding_id: Option<&str>,
    ) -> Result<Vec<ClosingFindingTestView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_closing_finding_tests(&conn, review_id, finding_id)
    }

    /// List recorded closing owner decisions (optionally filtered to `review_id`).
    pub fn list_closing_owner_decisions(
        &self,
        review_id: Option<&str>,
    ) -> Result<Vec<ClosingOwnerDecisionView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_closing_owner_decisions(&conn, review_id)
    }

    /// Atomically release an active claim, cancel any pending checks for that task, and mark
    /// the task `blocked` with `reason` (`T112`, `T010`, `R009`).
    #[allow(clippy::too_many_arguments)]
    pub fn block_claimed_task(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        reason: &str,
        forced: bool,
        session_id: Option<&str>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return Err(StoreError::Transition(TransitionError::ReasonRequired {
                target: TaskStatus::Blocked.to_string(),
            }));
        }
        validate_safe_text_field("block reason", trimmed, 1, 2048)?;
        let target_id = task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "block_claimed_task",
            &target_id,
            now,
            |lock, conn| {
                let task = projection::load_task(conn, task_id)?;
                if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
                    return Err(StoreError::Transition(
                        TransitionError::InvalidTaskTransition {
                            from: task.status.to_string(),
                            to: TaskStatus::Blocked.to_string(),
                        },
                    ));
                }
                if task.active_claim_id.as_ref() != Some(claim_id) {
                    return Err(StoreError::ClaimPreparationChanged);
                }
                let claim = projection::load_claim(conn, claim_id)?;
                if !forced {
                    if claim.holder != actor {
                        return Err(StoreError::Transition(
                            TransitionError::ClaimInvariantFailed {
                                reason: format!(
                                    "actor {actor} cannot block claim {} held by {}",
                                    claim.claim_id, claim.holder
                                ),
                            },
                        ));
                    }
                    claims::verify_claim_discriminator(
                        &claim,
                        None,
                        session_id.filter(|_| claim.session_id.is_some()),
                    )?;
                }
                let mut payloads = Vec::new();
                for row in projection::list_pending_checks(conn, Some(task_id))? {
                    if matches!(
                        row.status,
                        PendingCheckStatus::Queued | PendingCheckStatus::Running
                    ) {
                        payloads.push(EventPayload::CheckQueued(CheckQueuedData {
                            check_id: row.check_id,
                            task_id: row.task_id,
                            claim_id: row.claim_id,
                            commit_sha: row.commit_sha,
                            tree_sha: row.tree_sha,
                            commands: row.commands,
                            status: PendingCheckStatus::Cancelled,
                            worker_attempts: row.worker_attempts,
                            worker_pid: row.worker_pid,
                            fresh: row.fresh,
                        }));
                    }
                }
                payloads.push(EventPayload::ClaimReleased(ClaimReleasedData {
                    claim_id: claim_id.clone(),
                    task_id: task_id.clone(),
                    reason: trimmed.to_owned(),
                    forced,
                }));
                payloads.push(EventPayload::TaskStatusChanged(TaskStatusChangedData {
                    task_id: task_id.clone(),
                    from: TaskStatus::Ready,
                    to: TaskStatus::Blocked,
                    reason: Some(trimmed.to_owned()),
                    closure_resolution: None,
                }));
                self.append_and_project_batch_locked(lock, conn, actor.clone(), now, payloads)
            },
        )
    }

    /// Reopen a `blocked` task back to `ready` with a non-empty `reason` (`T112`, `T010`, `R012`).
    pub fn reopen_blocked_task(
        &self,
        task_id: &TaskId,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return Err(StoreError::Transition(TransitionError::ReasonRequired {
                target: TaskStatus::Ready.to_string(),
            }));
        }
        validate_safe_text_field("reopen reason", trimmed, 1, 2048)?;
        let target_id = task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "reopen_blocked_task",
            &target_id,
            now,
            |lock, conn| {
                let task = projection::load_task(conn, task_id)?;
                if task.status != TaskStatus::Blocked {
                    return Err(StoreError::Transition(
                        TransitionError::InvalidTaskTransition {
                            from: task.status.to_string(),
                            to: TaskStatus::Ready.to_string(),
                        },
                    ));
                }
                self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::TaskStatusChanged(TaskStatusChangedData {
                        task_id: task_id.clone(),
                        from: TaskStatus::Blocked,
                        to: TaskStatus::Ready,
                        reason: Some(trimmed.to_owned()),
                        closure_resolution: None,
                    }),
                )
            },
        )
    }

    /// Reject a `done` task back to `ready` with a non-empty `reason` (`T112`, `T010`, `R012`).
    pub fn reject_done_task(
        &self,
        task_id: &TaskId,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return Err(StoreError::Transition(TransitionError::ReasonRequired {
                target: TaskStatus::Ready.to_string(),
            }));
        }
        validate_safe_text_field("reject reason", trimmed, 1, 2048)?;
        let target_id = task_id.to_string();
        self.run_locked_mutation(&actor, "reject_done_task", &target_id, now, |lock, conn| {
            let task = projection::load_task(conn, task_id)?;
            if task.status != TaskStatus::Done {
                return Err(StoreError::Transition(
                    TransitionError::InvalidTaskTransition {
                        from: task.status.to_string(),
                        to: TaskStatus::Ready.to_string(),
                    },
                ));
            }
            self.append_and_project_locked(
                lock,
                conn,
                actor.clone(),
                now,
                EventPayload::TaskStatusChanged(TaskStatusChangedData {
                    task_id: task_id.clone(),
                    from: TaskStatus::Done,
                    to: TaskStatus::Ready,
                    reason: Some(trimmed.to_owned()),
                    closure_resolution: None,
                }),
            )
        })
    }

    /// Explicitly accept a task with failing local checks via the owner-only web inbox (`T110`, `R015`),
    /// atomically verifying status and non-passing check presence under `state.lock`, cancelling any
    /// `Queued | Running` pending checks, recording the owner decision (decision maker, reason,
    /// deduplicated/bounded failed checks), and transitioning the task to `done`.
    pub fn accept_failed_task(
        &self,
        task_id: &TaskId,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        let trimmed = reason.trim();
        validate_safe_text_field("accept failure reason", trimmed, 1, 2048)?;
        let target_id = task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "accept_failed_task",
            &target_id,
            now,
            |lock, conn| {
                let task = projection::load_task(conn, task_id)?;
                if !matches!(
                    task.status,
                    TaskStatus::Blocked
                        | TaskStatus::Claimed
                        | TaskStatus::InProgress
                        | TaskStatus::NeedsReview
                ) {
                    return Err(StoreError::Transition(
                        TransitionError::InvalidTaskTransition {
                            from: task.status.to_string(),
                            to: TaskStatus::Done.to_string(),
                        },
                    ));
                }
                let results = projection::list_check_results(conn, Some(task_id))?;
                let mut seen = std::collections::HashSet::new();
                let mut unique_failed = Vec::new();
                for r in &results {
                    if !r.outcome.is_reusable_pass() {
                        let entry = format!("{} ({})", r.command.trim(), r.outcome.display_label());
                        if seen.insert(entry.clone()) {
                            unique_failed.push(entry);
                        }
                    }
                }
                if unique_failed.is_empty() {
                    return Err(StoreError::InvalidCheckResult {
                        reason: "task has no recorded failed checks to accept".to_owned(),
                    });
                }
                let mut bounded_failed: Vec<String> = Vec::new();
                for entry in unique_failed {
                    let mut candidate = bounded_failed.clone();
                    candidate.push(entry.clone());
                    let serialized = serde_json::to_string(&candidate).map_err(|e| {
                        StoreError::InvalidCheckResult {
                            reason: format!("failed to serialize failed_checks: {e}"),
                        }
                    })?;
                    if serialized.len() <= MAX_COMMAND_BYTES {
                        bounded_failed = candidate;
                    } else if bounded_failed.is_empty() {
                        // Single entry exceeds cap; UTF-8-safely shrink until JSON array fits.
                        let mut end = entry.len().min(MAX_COMMAND_BYTES);
                        loop {
                            while end > 0 && !entry.is_char_boundary(end) {
                                end -= 1;
                            }
                            let single = vec![entry[..end].trim_end().to_owned()];
                            if let Ok(s) = serde_json::to_string(&single)
                                && s.len() <= MAX_COMMAND_BYTES
                            {
                                bounded_failed = single;
                                break;
                            }
                            if end == 0 {
                                break;
                            }
                            end = end.saturating_sub(1);
                        }
                        break;
                    } else {
                        break;
                    }
                }
                let failed_summary = serde_json::to_string(&bounded_failed).map_err(|e| {
                    StoreError::InvalidCheckResult {
                        reason: format!("failed to serialize failed_checks: {e}"),
                    }
                })?;
                validate_safe_text_field("failed_checks", &failed_summary, 1, MAX_COMMAND_BYTES)?;

                let mut payloads = Vec::new();
                for row in projection::list_pending_checks(conn, Some(task_id))? {
                    if matches!(
                        row.status,
                        PendingCheckStatus::Queued | PendingCheckStatus::Running
                    ) {
                        payloads.push(EventPayload::CheckQueued(CheckQueuedData {
                            check_id: row.check_id,
                            task_id: row.task_id,
                            claim_id: row.claim_id,
                            commit_sha: row.commit_sha,
                            tree_sha: row.tree_sha,
                            commands: row.commands,
                            status: PendingCheckStatus::Cancelled,
                            worker_attempts: row.worker_attempts,
                            worker_pid: row.worker_pid,
                            fresh: row.fresh,
                        }));
                    }
                }
                payloads.push(EventPayload::TaskLabelRecorded(TaskLabelRecordedData {
                    task_id: task_id.clone(),
                    label: "owner:accept_failure".to_owned(),
                    commit_sha: None,
                    detail: Some(trimmed.to_owned()),
                    replaced_check_old: Some(failed_summary),
                    replaced_check_new: None,
                    review_command: None,
                }));
                payloads.push(EventPayload::TaskStatusChanged(TaskStatusChangedData {
                    task_id: task_id.clone(),
                    from: task.status,
                    to: TaskStatus::Done,
                    reason: Some(trimmed.to_owned()),
                    closure_resolution: None,
                }));
                self.append_and_project_batch_locked(lock, conn, actor.clone(), now, payloads)
            },
        )
    }

    /// Replace a planned check command on `task_id` (`submit --replace-check`, `T004`, `R003`)
    /// and record the `"check replaced"` label naming both old and new commands.
    ///
    /// Enforces the full check-command validation set (length, control/bidi, secrets, non-collect-only)
    /// and active claim custody (`Claimed | InProgress`, matching `claim_id`, holder, and `session_id`)
    /// under `state.lock`.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_task_check(
        &self,
        task_id: &TaskId,
        claim_id: Option<&ClaimId>,
        session_id: Option<&str>,
        old_command: Option<&str>,
        new_command: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(String, Event), StoreError> {
        let new_trimmed = new_command.trim();
        validate_safe_text_field(
            "replacement check command",
            new_trimmed,
            1,
            MAX_COMMAND_BYTES,
        )?;
        if is_collect_only_command_text(new_trimmed) {
            return Err(StoreError::InvalidCheckResult {
                reason: "replacement check command must execute tests (collect-only/no-run flags are not allowed)".to_owned(),
            });
        }
        let target_id = task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "replace_task_check",
            &target_id,
            now,
            |lock, conn| {
                let task = projection::load_task(conn, task_id)?;
                if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
                    return Err(StoreError::Transition(
                        TransitionError::InvalidTaskTransition {
                            from: task.status.to_string(),
                            to: task.status.to_string(),
                        },
                    ));
                }
                let active_cid = task
                    .active_claim_id
                    .as_ref()
                    .ok_or(StoreError::ClaimPreparationChanged)?;
                if let Some(expected_cid) = claim_id
                    && active_cid != expected_cid
                {
                    return Err(StoreError::ClaimPreparationChanged);
                }
                let claim = projection::load_claim(conn, active_cid)?;
                if claim.holder != actor {
                    return Err(StoreError::Transition(
                        TransitionError::ClaimInvariantFailed {
                            reason: format!(
                                "actor {actor} cannot replace check on claim {} held by {}",
                                claim.claim_id, claim.holder
                            ),
                        },
                    ));
                }
                claims::verify_claim_discriminator(
                    &claim,
                    None,
                    session_id.filter(|_| claim.session_id.is_some()),
                )?;
                let old_resolved =
                    if let Some(explicit) = old_command.map(str::trim).filter(|s| !s.is_empty()) {
                        validate_safe_text_field(
                            "replaced check command",
                            explicit,
                            1,
                            MAX_COMMAND_BYTES,
                        )?;
                        explicit.to_owned()
                    } else {
                        task.verification_contract
                            .required_commands
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "(none)".to_owned())
                    };
                let ev = self.append_and_project_locked(
                    lock,
                    conn,
                    actor.clone(),
                    now,
                    EventPayload::TaskLabelRecorded(TaskLabelRecordedData {
                        task_id: task_id.clone(),
                        label: "check replaced".to_owned(),
                        commit_sha: None,
                        detail: Some(format!("replaced `{old_resolved}` with `{new_trimmed}`")),
                        replaced_check_old: Some(old_resolved.clone()),
                        replaced_check_new: Some(new_trimmed.to_owned()),
                        review_command: None,
                    }),
                )?;
                Ok((old_resolved, ev))
            },
        )
    }

    /// Add a required verification check command to an existing task (`T104`, `--add-check`).
    ///
    /// Idempotent: returns `Ok(None)` without appending a duplicate event when `command` is
    /// already present in the task's required verification commands (`F12`).
    pub fn add_task_check(
        &self,
        task_id: &TaskId,
        command: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Option<Event>, StoreError> {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidCheckResult {
                reason: "added check command must be non-empty".to_owned(),
            });
        }
        if trimmed.len() > MAX_COMMAND_BYTES {
            return Err(StoreError::InvalidCheckResult {
                reason: format!("added check command exceeds {MAX_COMMAND_BYTES} bytes"),
            });
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() || anvil_core::is_bidi_control(c))
        {
            return Err(StoreError::InvalidCheckResult {
                reason: "added check command cannot contain control or bidirectional characters"
                    .to_owned(),
            });
        }
        if contains_disallowed_secret_input(trimmed) {
            return Err(StoreError::InvalidCheckResult {
                reason: "added check command cannot contain secret literals".to_owned(),
            });
        }
        let target_id = task_id.to_string();
        self.run_locked_mutation(&actor, "task_check_added", &target_id, now, |lock, conn| {
            let task = projection::load_task(conn, task_id)?;
            if task.status == TaskStatus::Closed {
                return Err(StoreError::Transition(
                    TransitionError::InvalidTaskTransition {
                        from: task.status.to_string(),
                        to: task.status.to_string(),
                    },
                ));
            }
            if task
                .verification_contract
                .required_commands
                .iter()
                .any(|c| c == trimmed)
            {
                return Ok(None);
            }
            if task.verification_contract.required_commands.len() >= MAX_VERIFICATION_COMMANDS {
                return Err(StoreError::InvalidCheckResult {
                    reason: format!(
                        "task already has the maximum {MAX_VERIFICATION_COMMANDS} checks"
                    ),
                });
            }
            let ev = self.append_and_project_locked(
                lock,
                conn,
                actor.clone(),
                now,
                EventPayload::TaskCheckAdded(TaskCheckAddedData {
                    task_id: task_id.clone(),
                    command: trimmed.to_owned(),
                }),
            )?;
            Ok(Some(ev))
        })
    }

    /// List check commands added to `task_id` via `submit --add-check` (`T104`).
    pub fn list_added_checks(&self, task_id: &TaskId) -> Result<Vec<String>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_added_checks(&conn, task_id)
    }

    /// List chronological `--add-check` and `--replace-check` mutations strictly after the task's
    /// latest `TaskRevised` event that overwrote `verification_commands` (`R3-F002`).
    pub fn list_task_local_check_mutations(
        &self,
        task_id: &TaskId,
    ) -> Result<Vec<projection::TaskLocalCheckMutation>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_task_local_check_mutations(&conn, task_id)
    }

    /// Atomically commit passing automatic check proofs AND transition `task_id` to `done`
    /// in one `state.lock`, one `events.jsonl` write+fsync, and one SQLite transaction (`T103`).
    ///
    /// If the task is already `done` (resubmission on a newer commit), records the new passing
    /// proofs atomically while keeping the task `done`. A write failure publishes neither.
    pub fn commit_automatic_submit_pass(
        &self,
        task_id: &TaskId,
        claim_id: Option<&ClaimId>,
        results: Vec<CheckCompletedData>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.commit_automatic_submit_pass_with_labels(
            task_id,
            claim_id,
            None,
            results,
            Vec::new(),
            actor,
            now,
        )
    }

    /// Atomically commit passing automatic check proofs, optional post-check `TaskLabelRecorded`
    /// labels (e.g. `"tests changed"`, `"tests changed, not reviewed"`), AND transition `task_id`
    /// to `done` in one `state.lock` transaction after verifying `active_claim_id` custody,
    /// `expected_task_revision`, and active `pending_checks` status (`R2-07`, `R3-F001`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_automatic_submit_pass_with_labels(
        &self,
        task_id: &TaskId,
        claim_id: Option<&ClaimId>,
        expected_task_revision: Option<u64>,
        results: Vec<CheckCompletedData>,
        extra_labels: Vec<TaskLabelRecordedData>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        if results.is_empty() {
            return Err(StoreError::InvalidCheckResult {
                reason: "cannot complete task without at least one passing check result".to_owned(),
            });
        }
        for label in &extra_labels {
            validate_task_label_data(label)?;
            if label.task_id != *task_id {
                return Err(StoreError::InvalidCheckResult {
                    reason: format!(
                        "task label task_id `{}` does not match target task `{task_id}`",
                        label.task_id
                    ),
                });
            }
        }
        let expected_tree = results[0].reuse_inputs.tree.as_str();
        for data in &results {
            validate_check_completed_data(data)?;
            if data.task_id != *task_id {
                return Err(StoreError::InvalidCheckResult {
                    reason: format!(
                        "check result task_id `{}` does not match target task `{task_id}`",
                        data.task_id
                    ),
                });
            }
            if data.reuse_inputs.tree != expected_tree {
                return Err(StoreError::InvalidCheckResult {
                    reason: "all passing check results in one completion batch must share the same Git tree".to_owned(),
                });
            }
            if !data.outcome.is_reusable_pass() {
                return Err(StoreError::InvalidCheckResult {
                    reason: format!(
                        "cannot complete task with non-passing check outcome `{}`",
                        data.outcome.as_str()
                    ),
                });
            }
        }
        let target_id = task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "automatic_submit_pass",
            &target_id,
            now,
            |lock, conn| {
                let task = projection::load_task(conn, task_id)?;
                if let Some(expected_rev) = expected_task_revision
                    && task.revision != expected_rev
                {
                    return Err(StoreError::TaskRevisionConflict {
                        task_id: task_id.to_string(),
                        expected_revision: expected_rev,
                        actual_revision: task.revision,
                        reason: "task revision changed while automatic checks were running"
                            .to_owned(),
                    });
                }
                let referenced_check_ids: std::collections::BTreeSet<&str> = results
                    .iter()
                    .filter_map(|r| r.check_id.as_deref())
                    .collect();
                verify_pending_checks_not_cancelled(conn, task_id, &referenced_check_ids)?;
                if let Some(required_rev) = task.resubmission_required_revision
                    && results.iter().any(|r| r.reused_from_result_id.is_some())
                {
                    return Err(StoreError::Transition(
                        TransitionError::EvidenceGateFailed {
                            reason: format!(
                                "task {task_id} requires fresh check execution for approved PRD revision {required_rev}; reused check results are rejected"
                            ),
                        },
                    ));
                }
                // Verify every currently required command is satisfied by a passing result in this batch (`F08`).
                for required_cmd in &task.verification_contract.required_commands {
                    let trimmed = required_cmd.trim();
                    if !results.iter().any(|r| {
                        r.reuse_inputs.command.trim() == trimmed && r.outcome.is_reusable_pass()
                    }) {
                        return Err(StoreError::InvalidCheckResult {
                            reason: format!(
                                "missing passing check result for required command `{trimmed}`"
                            ),
                        });
                    }
                }
                let mut payloads = Vec::with_capacity(results.len() + extra_labels.len() + 1);
                match task.status {
                    TaskStatus::Claimed | TaskStatus::InProgress => {
                        // Require explicit matching active claim custody (`F02`).
                        let Some(expected_cid) = claim_id else {
                            return Err(StoreError::ClaimPreparationChanged);
                        };
                        if task.active_claim_id.as_ref() != Some(expected_cid) {
                            return Err(StoreError::ClaimPreparationChanged);
                        }
                        if let Ok(active_claim) = projection::load_claim(conn, expected_cid)
                            && let Some(claim_host) = active_claim.host_id.as_ref()
                            && let Some(submit_host) = results
                                .iter()
                                .filter_map(|r| r.host_id.as_ref())
                                .find(|submit_host| *submit_host != claim_host)
                        {
                            return Err(StoreError::Transition(
                                TransitionError::ClaimInvariantFailed {
                                    reason: format!(
                                        "host {submit_host} cannot submit checks for claim {expected_cid} bound to host {claim_host}"
                                    ),
                                },
                            ));
                        }
                        for data in results {
                            payloads.push(EventPayload::CheckCompleted(data));
                        }
                        for label in extra_labels {
                            payloads.push(EventPayload::TaskLabelRecorded(label));
                        }
                        payloads.push(EventPayload::TaskStatusChanged(TaskStatusChangedData {
                            task_id: task_id.clone(),
                            from: task.status,
                            to: TaskStatus::Done,
                            reason: None,
                            closure_resolution: None,
                        }));
                    }
                    TaskStatus::Done => {
                        // Reject a stale worker carrying an old claim_id after another claim already finished (`R2-F02`).
                        if claim_id.is_some() {
                            return Err(StoreError::ClaimPreparationChanged);
                        }
                        for data in results {
                            payloads.push(EventPayload::CheckCompleted(data));
                        }
                        for label in extra_labels {
                            payloads.push(EventPayload::TaskLabelRecorded(label));
                        }
                    }
                    other => {
                        return Err(StoreError::Transition(
                            TransitionError::InvalidTaskTransition {
                                from: other.to_string(),
                                to: TaskStatus::Done.to_string(),
                            },
                        ));
                    }
                }
                self.append_and_project_batch_locked(lock, conn, actor.clone(), now, payloads)
            },
        )
    }

    /// Atomically record failed automatic check result(s) while keeping a claimed task `claimed`,
    /// or atomically auto-blocking it when a command reaches 3 consecutive real check failures
    /// within the active claim (`R009`, `F07`).
    ///
    /// When `claim_id` is `Some(expected_cid)`, verifies under `state.lock` that the task is still
    /// `Claimed | InProgress` with `active_claim_id == Some(expected_cid)` (`R2-F02`).
    pub fn commit_automatic_submit_failure(
        &self,
        task_id: &TaskId,
        claim_id: Option<&ClaimId>,
        results: Vec<CheckCompletedData>,
        pending_update: Option<CheckQueuedData>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.commit_automatic_submit_failure_with_labels(
            task_id,
            claim_id,
            None,
            results,
            Vec::new(),
            pending_update,
            actor,
            now,
        )
    }

    /// Atomically record failed automatic check result(s) and optional `TaskLabelRecorded` labels
    /// while verifying active claim custody, `expected_task_revision`, and active `pending_checks`
    /// status under `state.lock` (`R3-01`, `R3-02`, `R3-F001`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_automatic_submit_failure_with_labels(
        &self,
        task_id: &TaskId,
        claim_id: Option<&ClaimId>,
        expected_task_revision: Option<u64>,
        results: Vec<CheckCompletedData>,
        labels: Vec<TaskLabelRecordedData>,
        pending_update: Option<CheckQueuedData>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        for data in &results {
            validate_check_completed_data(data)?;
        }
        for label in &labels {
            validate_task_label_data(label)?;
            if label.task_id != *task_id {
                return Err(StoreError::InvalidCheckResult {
                    reason: format!(
                        "task label task_id `{}` does not match target task `{task_id}`",
                        label.task_id
                    ),
                });
            }
        }
        let target_id = task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "automatic_submit_failure",
            &target_id,
            now,
            |lock, conn| {
                let task = projection::load_task(conn, task_id)?;
                if let Some(expected_rev) = expected_task_revision
                    && task.revision != expected_rev
                {
                    return Err(StoreError::TaskRevisionConflict {
                        task_id: task_id.to_string(),
                        expected_revision: expected_rev,
                        actual_revision: task.revision,
                        reason: "task revision changed while automatic checks were running"
                            .to_owned(),
                    });
                }
                let mut referenced_check_ids: std::collections::BTreeSet<&str> = results
                    .iter()
                    .filter_map(|r| r.check_id.as_deref())
                    .collect();
                if let Some(ref pending) = pending_update {
                    referenced_check_ids.insert(pending.check_id.as_str());
                }
                verify_pending_checks_not_cancelled(conn, task_id, &referenced_check_ids)?;
                if let Some(expected_cid) = claim_id {
                    if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress)
                        || task.active_claim_id.as_ref() != Some(expected_cid)
                    {
                        return Err(StoreError::ClaimPreparationChanged);
                    }
                    if let Ok(active_claim) = projection::load_claim(conn, expected_cid)
                        && let Some(claim_host) = active_claim.host_id.as_ref()
                        && let Some(submit_host) = results
                            .iter()
                            .filter_map(|r| r.host_id.as_ref())
                            .find(|submit_host| *submit_host != claim_host)
                    {
                        return Err(StoreError::Transition(
                            TransitionError::ClaimInvariantFailed {
                                reason: format!(
                                    "host {submit_host} cannot submit checks for claim {expected_cid} bound to host {claim_host}"
                                ),
                            },
                        ));
                    }
                }

                // Atomically evaluate the R009 3-consecutive-refusal rule strictly scoped to the
                // active claim BEFORE transitioning `pending_checks` to `Completed` (`F07`).
                let mut auto_block_reason: Option<String> = None;
                if let Some(expected_cid) = claim_id {
                    let prior = projection::list_check_results(conn, Some(task_id))?;
                    for res in &results {
                        if res.outcome.is_reusable_pass()
                            || res.outcome == anvil_core::CheckOutcomeKind::CouldNotRun
                        {
                            continue;
                        }
                        let cmd = res.reuse_inputs.command.trim();
                        let mut streak = 1usize;
                        for row in prior.iter().rev() {
                            if row.claim_id.as_ref() != Some(expected_cid) {
                                continue;
                            }
                            if row.command.trim() != cmd {
                                continue;
                            }
                            match row.outcome {
                                anvil_core::CheckOutcomeKind::CouldNotRun => continue,
                                anvil_core::CheckOutcomeKind::Passed
                                | anvil_core::CheckOutcomeKind::PassedFlaky => break,
                                anvil_core::CheckOutcomeKind::CheckFailed
                                | anvil_core::CheckOutcomeKind::NoTestsRan
                                | anvil_core::CheckOutcomeKind::TimedOut
                                | anvil_core::CheckOutcomeKind::UncommittedChanges => {
                                    streak = streak.saturating_add(1);
                                }
                            }
                        }
                        if streak >= 3 {
                            auto_block_reason = Some(format!(
                                "Blocked after {streak} consecutive check refusals for `{cmd}` ({}).",
                                res.outcome.as_str()
                            ));
                            break;
                        }
                    }
                }

                let mut completed_check_ids: std::collections::BTreeSet<String> = results
                    .iter()
                    .filter_map(|r| r.check_id.clone())
                    .collect();
                if let Some(ref pending) = pending_update {
                    completed_check_ids.insert(pending.check_id.clone());
                }
                let mut payloads = Vec::with_capacity(results.len() + labels.len() + 4);
                for data in results {
                    payloads.push(EventPayload::CheckCompleted(data));
                }
                for label in labels {
                    payloads.push(EventPayload::TaskLabelRecorded(label));
                }
                if let (Some(expected_cid), Some(reason)) = (claim_id, auto_block_reason) {
                    for row in projection::list_pending_checks(conn, Some(task_id))? {
                        if completed_check_ids.contains(row.check_id.as_str()) {
                            continue;
                        }
                        if matches!(
                            row.status,
                            PendingCheckStatus::Queued | PendingCheckStatus::Running
                        ) {
                            payloads.push(EventPayload::CheckQueued(CheckQueuedData {
                                check_id: row.check_id,
                                task_id: row.task_id,
                                claim_id: row.claim_id,
                                commit_sha: row.commit_sha,
                                tree_sha: row.tree_sha,
                                commands: row.commands,
                                status: PendingCheckStatus::Cancelled,
                                worker_attempts: row.worker_attempts,
                                worker_pid: row.worker_pid,
                                fresh: row.fresh,
                            }));
                        }
                    }
                    payloads.push(EventPayload::ClaimReleased(ClaimReleasedData {
                        claim_id: expected_cid.clone(),
                        task_id: task_id.clone(),
                        reason: reason.clone(),
                        forced: false,
                    }));
                    payloads.push(EventPayload::TaskStatusChanged(TaskStatusChangedData {
                        task_id: task_id.clone(),
                        from: TaskStatus::Ready,
                        to: TaskStatus::Blocked,
                        reason: Some(reason),
                        closure_resolution: None,
                    }));
                }
                if let Some(pending) = pending_update {
                    payloads.push(EventPayload::CheckQueued(pending));
                }
                self.append_and_project_batch_locked(lock, conn, actor.clone(), now, payloads)
            },
        )
    }

    /// Atomically record failed resubmission checks on a previously `done` task AND return the
    /// task to the submitting `actor` as `claimed` with a fresh lease (`T103`, `T104`, `R013`).
    ///
    /// Earlier `check_results` rows remain intact and continue to identify only their checked commit.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_automatic_submit_reopen_on_failure(
        &self,
        task_id: &TaskId,
        results: Vec<CheckCompletedData>,
        pending_update: Option<CheckQueuedData>,
        reopen: ReopenClaimInput,
        reason: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(Option<ClaimId>, Vec<Event>), StoreError> {
        self.commit_automatic_submit_reopen_on_failure_with_labels(
            task_id,
            None,
            results,
            Vec::new(),
            pending_update,
            reopen,
            reason,
            actor,
            now,
        )
    }

    /// Atomically record failed resubmission checks + optional `TaskLabelRecorded` labels on a
    /// previously `done` task AND return the task to the submitting `actor` after verifying
    /// `expected_task_revision` and active `pending_checks` status (`R3-01`, `R3-02`, `R4-SEC-01`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_automatic_submit_reopen_on_failure_with_labels(
        &self,
        task_id: &TaskId,
        expected_task_revision: Option<u64>,
        results: Vec<CheckCompletedData>,
        labels: Vec<TaskLabelRecordedData>,
        pending_update: Option<CheckQueuedData>,
        reopen: ReopenClaimInput,
        reason: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(Option<ClaimId>, Vec<Event>), StoreError> {
        for data in &results {
            validate_check_completed_data(data)?;
        }
        for label in &labels {
            validate_task_label_data(label)?;
            if label.task_id != *task_id {
                return Err(StoreError::InvalidCheckResult {
                    reason: format!(
                        "task label task_id `{}` does not match target task `{task_id}`",
                        label.task_id
                    ),
                });
            }
        }
        if let Some(ref host) = reopen.host {
            host.validate()?;
        }
        let target_id = task_id.to_string();
        self.run_locked_mutation(
            &actor,
            "automatic_submit_reopen",
            &target_id,
            now,
            |lock, conn| {
                // Reap expired leases first so stale locks do not block valid reopening (`F05`).
                let _ = self.reap_stale_claims_locked(lock, conn, &actor, now, false)?;
                let task = projection::load_task(conn, task_id)?;
                if let Some(expected_rev) = expected_task_revision
                    && task.revision != expected_rev
                {
                    return Err(StoreError::TaskRevisionConflict {
                        task_id: task_id.to_string(),
                        expected_revision: expected_rev,
                        actual_revision: task.revision,
                        reason: "task revision changed while automatic checks were running"
                            .to_owned(),
                    });
                }
                let mut referenced_check_ids: std::collections::BTreeSet<&str> = results
                    .iter()
                    .filter_map(|r| r.check_id.as_deref())
                    .collect();
                if let Some(ref pending) = pending_update {
                    referenced_check_ids.insert(pending.check_id.as_str());
                }
                verify_pending_checks_not_cancelled(conn, task_id, &referenced_check_ids)?;
                if task.status != TaskStatus::Done {
                    return Err(StoreError::Transition(
                        TransitionError::InvalidTaskTransition {
                            from: task.status.to_string(),
                            to: TaskStatus::Claimed.to_string(),
                        },
                    ));
                }
                let prev_claim = projection::latest_claim_for_task(conn, task_id, false)?;
                let next_generation = prev_claim
                    .as_ref()
                    .map_or(1, |c| c.generation.saturating_add(1));
                let seed = format!(
                    "reopen:{task_id}:{actor}:{next_generation}:{}",
                    now.to_rfc3339_z()
                );
                let digest = anvil_core::sha256_hex(seed.as_bytes());
                let suffix = digest.get(..12).unwrap_or("000000000000");
                let new_claim_id = ClaimId::new(format!("CLM-{suffix}"))?;
                let lease_ttl = reopen.lease_ttl_secs.max(60);
                let max_age = reopen.max_age_secs.max(lease_ttl);
                let lease_expires_at = now.checked_add_secs(lease_ttl).ok_or_else(|| {
                    StoreError::InvalidLease("lease_expires_at overflow".to_owned())
                })?;
                let max_expires_at = now.checked_add_secs(max_age).ok_or_else(|| {
                    StoreError::InvalidLease("max_expires_at overflow".to_owned())
                })?;
                let branch = reopen
                    .branch
                    .or_else(|| prev_claim.as_ref().and_then(|c| c.branch.clone()));
                let git_context = reopen
                    .git_context
                    .or_else(|| prev_claim.as_ref().and_then(|c| c.git_context.clone()));
                // Only inherit `prev_claim.session_id` when the same actor is reopening (`F05`).
                let session_id = reopen.session_id.or_else(|| {
                    prev_claim
                        .as_ref()
                        .filter(|c| c.holder == actor)
                        .and_then(|c| c.session_id.clone())
                });

                let conflict_files = projection::normalize_unique_paths(&task.conflict_files)?;
                let conflict_groups =
                    claims::normalize_unique_conflict_groups(&task.conflict_groups)?;

                // Check file/group/checkout contention before emitting `TaskClaimed` (`F05`).
                // If another active claim holds an overlapping lock, still record the failed
                // checks and reopen to `Ready` instead of crashing with a raw SQLite error.
                let can_claim = claims::check_claim_contention(
                    conn,
                    &task,
                    &conflict_files,
                    &conflict_groups,
                    now,
                )
                .is_ok()
                    && git_context.as_ref().is_none_or(|git| {
                        projection::check_checkout_available(conn, git, branch.as_deref()).is_ok()
                    });

                let mut payloads = Vec::with_capacity(results.len() + labels.len() + 3);
                for data in results {
                    payloads.push(EventPayload::CheckCompleted(data));
                }
                for label in labels {
                    payloads.push(EventPayload::TaskLabelRecorded(label));
                }
                if let Some(pending) = pending_update {
                    payloads.push(EventPayload::CheckQueued(pending));
                }
                payloads.push(EventPayload::TaskStatusChanged(TaskStatusChangedData {
                    task_id: task_id.clone(),
                    from: TaskStatus::Done,
                    to: TaskStatus::Ready,
                    reason: Some(reason),
                    closure_resolution: None,
                }));
                let claimed_id = if can_claim {
                    payloads.push(EventPayload::TaskClaimed(TaskClaimedData {
                        claim_id: new_claim_id.clone(),
                        task_id: task_id.clone(),
                        prd_id: task.prd_id.clone(),
                        holder: actor.clone(),
                        generation: next_generation,
                        harness_name: prev_claim.as_ref().and_then(|c| c.harness_name.clone()),
                        session_id,
                        session_tag: prev_claim.as_ref().and_then(|c| c.session_tag.clone()),
                        worktree_kind: prev_claim.as_ref().and_then(|c| c.worktree_kind),
                        branch,
                        lease_expires_at,
                        max_expires_at,
                        conflict_files,
                        conflict_groups,
                        git_context,
                        host_id: reopen
                            .host
                            .as_ref()
                            .and_then(|h| h.host_id.clone())
                            .or_else(|| prev_claim.as_ref().and_then(|c| c.host_id.clone())),
                        os: reopen
                            .host
                            .as_ref()
                            .and_then(|h| h.os.clone())
                            .or_else(|| prev_claim.as_ref().and_then(|c| c.os.clone())),
                        arch: reopen
                            .host
                            .as_ref()
                            .and_then(|h| h.arch.clone())
                            .or_else(|| prev_claim.as_ref().and_then(|c| c.arch.clone())),
                    }));
                    Some(new_claim_id)
                } else {
                    None
                };
                let events =
                    self.append_and_project_batch_locked(lock, conn, actor.clone(), now, payloads)?;
                Ok((claimed_id, events))
            },
        )
    }

    /// Fetch a single task by ID.
    pub fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::load_task(&conn, task_id)
    }

    /// Most recent lease of any kind, for generation checks.
    pub fn latest_claim_for_task(&self, task_id: &TaskId) -> Result<Option<ClaimView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::latest_claim_for_task(&conn, task_id, false)
    }

    /// Most recent checkout recorded during Git preparation. State-only leases
    /// can carry a worktree kind as a hint but have no checkout to hand off.
    pub fn latest_git_claim_for_task(
        &self,
        task_id: &TaskId,
    ) -> Result<Option<ClaimView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::latest_claim_for_task(&conn, task_id, true)
    }

    /// Fetch a single claim by ID.
    pub fn get_claim(&self, claim_id: &ClaimId) -> Result<ClaimView, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::load_claim(&conn, claim_id)
    }

    /// Load author-submitted command proofs for a task/claim (used by `verify`).
    pub fn get_submitted_command_proofs(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
    ) -> Result<Vec<CommandProof>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::load_submitted_command_proofs(&conn, task_id, claim_id)
    }

    /// Load the submitted evidence bundle for a task/claim (used to compute `evidence_digest`).
    pub fn get_evidence_bundle(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
    ) -> Result<EvidenceBundle, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::load_evidence_bundle(&conn, task_id, claim_id)
    }

    /// Load the latest `VerifiedProof` recorded for a task/claim, if any.
    pub fn get_latest_verified_proof(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
    ) -> Result<Option<VerifiedProof>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::load_latest_verified_proof(&conn, task_id, claim_id)
    }

    /// List all active cross-PRD file conflict locks ordered by `file_path`.
    pub fn list_conflict_locks(&self) -> Result<Vec<ConflictLockView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_conflict_locks(&conn)
    }

    /// Read-only inspection returning all active conflicts currently blocking `task_id` at `now`,
    /// including full holder identity metadata, heartbeat age, and `stale_reapable` status.
    pub fn inspect_claim_conflicts(
        &self,
        task_id: &TaskId,
        now: Timestamp,
    ) -> Result<Vec<ConflictHolderDiagnostics>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        claims::inspect_task_conflicts(&conn, task_id, now)
    }

    /// Produce a deterministic canonical snapshot + SHA-256 digest of the entire SQLite projection.
    pub fn canonical_snapshot(&self) -> Result<CanonicalStateSnapshot, StoreError> {
        let mut conn = open_store_db(&self.db_path(), false)?;
        projection::build_canonical_snapshot(&mut conn)
    }

    /// List indexed timeline references projected in `timeline_refs`, optionally filtered by
    /// PRD, qualified task identifier, and claim generation.
    pub fn list_timeline_refs(
        &self,
        prd_id: Option<&PrdId>,
        task_id: Option<&TaskId>,
        generation: Option<u64>,
    ) -> Result<Vec<crate::TimelineRefView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_timeline_refs(&conn, prd_id, task_id, generation)
    }

    /// Execute a mutating closure strictly inside `state.lock`, performing safe under-lock
    /// crash recovery (truncated tail quarantine, older/missing/lagging projection catch-up)
    /// and routing rejections to sibling `audit.jsonl`.
    pub(crate) fn run_locked_mutation<T, F>(
        &self,
        actor: &ActorId,
        action: &'static str,
        target_id: &str,
        now: Timestamp,
        f: F,
    ) -> Result<T, StoreError>
    where
        F: FnOnce(&SidecarLockGuard, &mut Connection) -> Result<T, StoreError>,
    {
        let lock = acquire_sidecar_lock(&self.state_dir)?;
        let result = (|| -> Result<T, StoreError> {
            let (mut conn, _repaired) = self.ensure_store_recovered_locked(&lock, now, false)?;
            f(&lock, &mut conn)
        })();

        match result {
            Ok(val) => Ok(val),
            Err(err) => {
                if !matches!(err, StoreError::ProjectionFailedAfterLog { .. }) {
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort rejection audit write must not mask the primary store error"
                    )]
                    let _ = self.append_audit_locked(
                        &lock,
                        &AuditRecord {
                            timestamp: now,
                            kind: AuditKind::Rejection,
                            actor: actor.clone(),
                            action: action.to_owned(),
                            target_id: sanitize_audit_text(target_id, MAX_AUDIT_TARGET_ID_BYTES),
                            event_id: None,
                            reason: sanitize_audit_text(&err.to_string(), MAX_AUDIT_REASON_BYTES),
                        },
                    );
                }
                Err(err)
            }
        }
    }

    fn ensure_store_recovered_locked(
        &self,
        lock: &SidecarLockGuard,
        now: Timestamp,
        full_log_verify: bool,
    ) -> Result<(Connection, bool), StoreError> {
        let events_path = self.events_log_path();
        let db_path = self.db_path();

        // 1. Check `state.db` presence and schema version FIRST so a newer-schema database
        //    (`user_version > SCHEMA_VERSION`) fails closed with zero file mutations before
        //    any quarantine or notice write can run.
        let db_exists = inspect_sqlite_files(&db_path)?;
        let mut conn = if !db_exists {
            let scan = scan_and_verify_event_log(
                &events_path,
                ScanMode::RecoverTruncatedTail {
                    state_dir: &self.state_dir,
                    lock,
                    now,
                },
            )?;
            let (rebuilt_conn, count) = rebuild_projection_from_events_locked(
                &self.state_dir,
                &db_path,
                &scan.events,
                lock,
            )?;
            record_store_notice_best_effort(
                &self.state_dir,
                "projection_rebuilt",
                format!(
                    "Rebuilt missing state.db projection ({count} event(s)) from verified events.jsonl."
                ),
                "anvil-rs status",
                now,
            );
            return Ok((rebuilt_conn, true));
        } else {
            match open_store_db(&db_path, false) {
                Ok(conn) => conn,
                Err(StoreError::UnsupportedSchemaVersion { found, expected })
                    if found > 0 && found < expected =>
                {
                    let scan = scan_and_verify_event_log(
                        &events_path,
                        ScanMode::RecoverTruncatedTail {
                            state_dir: &self.state_dir,
                            lock,
                            now,
                        },
                    )?;
                    let (rebuilt_conn, count) = rebuild_projection_from_events_locked(
                        &self.state_dir,
                        &db_path,
                        &scan.events,
                        lock,
                    )?;
                    record_store_notice_best_effort(
                        &self.state_dir,
                        "schema_rebuilt",
                        format!(
                            "Rebuilt older state.db schema v{found} to v{expected} ({count} event(s)) from verified events.jsonl."
                        ),
                        "anvil-rs status",
                        now,
                    );
                    return Ok((rebuilt_conn, true));
                }
                Err(err) => return Err(err),
            }
        };

        // 2. O(1) healthy fast path for hot-path writes (`!full_log_verify`): verify head parity
        //    before touching any full-log recovery scan. Explicit `recover_if_needed`
        //    (`full_log_verify = true`) always scans the log after `user_version` is validated so
        //    interior log corruption fails closed even if the tail matches `state.db`.
        let mut repaired = false;
        let mut scanned_events: Option<Vec<(usize, Event)>> = None;
        let head_res = if !full_log_verify {
            let head_res = verify_db_and_log_head(&events_path, &conn);
            if head_res.is_ok() {
                return Ok((conn, false));
            }
            match head_res {
                Err(
                    StoreError::CorruptEventLog {
                        kind:
                            EventLogCorruptionKind::UnterminatedLine
                            | EventLogCorruptionKind::MalformedJson
                            | EventLogCorruptionKind::LineEncoding,
                        ..
                    }
                    | StoreError::LogDbDivergence { .. },
                ) => {
                    let scan = scan_and_verify_event_log(
                        &events_path,
                        ScanMode::RecoverTruncatedTail {
                            state_dir: &self.state_dir,
                            lock,
                            now,
                        },
                    )?;
                    if scan.quarantined_path.is_some() {
                        repaired = true;
                    }
                    scanned_events = Some(scan.events);
                    verify_db_and_log_head(&events_path, &conn)
                }
                other => other,
            }
        } else {
            let scan = scan_and_verify_event_log(
                &events_path,
                ScanMode::RecoverTruncatedTail {
                    state_dir: &self.state_dir,
                    lock,
                    now,
                },
            )?;
            if scan.quarantined_path.is_some() {
                repaired = true;
            }
            scanned_events = Some(scan.events);
            verify_db_and_log_head(&events_path, &conn)
        };

        // 3. If head parity now holds after tail quarantine, we are recovered.
        //    If verified `events.jsonl` is strictly ahead of `state.db`, catch up `state.db`
        //    atomically under lock while keeping active claims intact, reusing the already-verified
        //    events from Step 2 (single O(N) pass).
        match head_res {
            Ok(_) => Ok((conn, repaired)),
            Err(StoreError::LogDbDivergence {
                log_seq,
                db_seq,
                db_event_id,
                ..
            }) if log_seq > db_seq => {
                let verified = match scanned_events {
                    Some(events) => events,
                    None => read_and_verify_event_log(&events_path)?,
                };
                if verified.len() as u64 != log_seq {
                    return Err(StoreError::LogDbDivergence {
                        log_seq: verified.len() as u64,
                        log_event_id: verified.last().map(|(_, e)| e.id.to_string()),
                        db_seq,
                        db_event_id,
                        reason: "verified events.jsonl length disagreed with tail seq".to_owned(),
                    });
                }
                if db_seq > 0 {
                    let prefix_idx = usize::try_from(db_seq - 1).map_err(|_overflow| {
                        StoreError::LogDbDivergence {
                            log_seq,
                            log_event_id: verified.last().map(|(_, e)| e.id.to_string()),
                            db_seq,
                            db_event_id: db_event_id.clone(),
                            reason: "db_seq overflow during catch-up".to_owned(),
                        }
                    })?;
                    let prefix_id = verified.get(prefix_idx).map(|(_, e)| e.id.as_str());
                    if prefix_id != db_event_id.as_deref() {
                        return Err(StoreError::LogDbDivergence {
                            log_seq,
                            log_event_id: verified.last().map(|(_, e)| e.id.to_string()),
                            db_seq,
                            db_event_id,
                            reason:
                                "events.jsonl diverges from state.db at db_seq; refusing catch-up"
                                    .to_owned(),
                        });
                    }
                }
                let start_idx = usize::try_from(db_seq).unwrap_or(verified.len());
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                for (_, event) in verified.iter().skip(start_idx) {
                    projection::apply_event_to_tx(&tx, event)?;
                }
                tx.commit()?;
                let _ = verify_db_and_log_head(&events_path, &conn)?;
                record_store_notice_best_effort(
                    &self.state_dir,
                    "projection_rebuilt",
                    format!(
                        "Caught up lagging state.db projection from seq {db_seq} to seq {log_seq} using verified events.jsonl."
                    ),
                    "anvil-rs status",
                    now,
                );
                Ok((conn, true))
            }
            Err(err) => Err(err),
        }
    }

    /// Validate and project a hash-chained event inside SQLite `BEGIN IMMEDIATE` first (`R008`),
    /// then append and `fsync` (`sync_all`) `events.jsonl`, then commit the SQLite transaction.
    ///
    /// Taking `&SidecarLockGuard` proves at compile time that `state.lock` is held.
    pub(crate) fn append_and_project_locked(
        &self,
        lock: &SidecarLockGuard,
        conn: &mut Connection,
        actor: ActorId,
        now: Timestamp,
        payload: EventPayload,
    ) -> Result<Event, StoreError> {
        let mut events =
            self.append_and_project_batch_locked(lock, conn, actor, now, vec![payload])?;
        events.pop().ok_or_else(|| {
            StoreError::Io(std::io::Error::other(
                "single-event batch append unexpectedly returned zero events",
            ))
        })
    }

    /// Validate and project one or more hash-chained events inside a single SQLite
    /// `BEGIN IMMEDIATE` transaction first (`R008`, `T107`), then append all events to
    /// `events.jsonl` in a single buffered write and `fsync` (`sync_all`), then commit the
    /// SQLite transaction.
    ///
    /// Taking `&SidecarLockGuard` proves at compile time that `state.lock` is held.
    pub(crate) fn append_and_project_batch_locked(
        &self,
        lock: &SidecarLockGuard,
        conn: &mut Connection,
        actor: ActorId,
        now: Timestamp,
        payloads: Vec<EventPayload>,
    ) -> Result<Vec<Event>, StoreError> {
        if payloads.is_empty() {
            return Ok(Vec::new());
        }

        let (mut last_seq, mut last_event_id) =
            verify_db_and_log_head(&self.events_log_path(), conn)?;

        let mut events = Vec::with_capacity(payloads.len());
        let mut targets = Vec::with_capacity(payloads.len());
        let mut buffer = Vec::with_capacity(payloads.len().saturating_mul(256));

        for payload in payloads {
            let next_seq = last_seq
                .checked_add(1)
                .ok_or_else(|| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::SequenceGap,
                    reason: "event sequence overflow".to_owned(),
                })?;

            if next_seq == 1 && !matches!(payload, EventPayload::ProjectInitialized(_)) {
                return Err(StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::InvalidGenesis,
                    reason: format!(
                        "event seq 1 must be project_initialized, got {}",
                        payload.action_name()
                    ),
                });
            }
            if next_seq > 1 && matches!(payload, EventPayload::ProjectInitialized(_)) {
                return Err(StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::InvalidGenesis,
                    reason: format!("duplicate project_initialized at seq {next_seq}"),
                });
            }

            let target_id = payload_target_id(&payload);
            let event = Event::new(next_seq, last_event_id, now, actor.clone(), payload)?;
            let mut line = canonical_json_bytes(&event)?;
            line.push(b'\n');
            if line.len() > MAX_EVENT_LINE_BYTES {
                return Err(StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "encoded event line ({} bytes) exceeds maximum allowed size ({MAX_EVENT_LINE_BYTES} bytes)",
                        line.len()
                    ),
                )));
            }

            buffer.extend_from_slice(&line);
            last_seq = event.seq;
            last_event_id = Some(event.id.clone());
            events.push(event);
            targets.push(target_id);
        }

        // Step 1 (R008 / T107): open SQLite `BEGIN IMMEDIATE` transaction and validate/apply
        // ALL events BEFORE appending to `events.jsonl`. If SQLite projection/constraints fail,
        // the transaction rolls back with zero bytes written to `events.jsonl` and zero rows
        // changed in `state.db`.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for event in &events {
            projection::apply_event_to_tx(&tx, event)?;
        }

        // Step 2: append entire batch in one buffered write + single fsync BEFORE committing SQLite.
        // On IO/ENOSPC error, truncate `events.jsonl` back to `prev_len`, drop uncommitted `tx`,
        // and return a clear error naming the affected path.
        let events_path = self.events_log_path();
        let wrap_log_io = |err: StoreError| match err {
            StoreError::Io(io_err) => StoreError::Io(std::io::Error::new(
                io_err.kind(),
                format!(
                    "failed to append/fsync event log {}: {io_err}",
                    events_path.display()
                ),
            )),
            other => other,
        };
        let (mut log_file, created) =
            open_regular_file(&events_path, RegularOpenMode::AppendOrCreate)
                .map_err(wrap_log_io)?;
        let prev_len = log_file
            .metadata()
            .map_err(|io_err| wrap_log_io(StoreError::Io(io_err)))?
            .len();
        write_batch_or_truncate_with(&mut log_file, prev_len, |file| {
            file.write_all(&buffer)?;
            file.sync_all()
        })
        .map_err(wrap_log_io)?;
        if created {
            sync_dir(&self.state_dir)?;
        }

        // Step 3: commit the already-validated SQLite transaction.
        if let Err(commit_err) = tx.commit() {
            let proj_err = StoreError::from(commit_err);
            let failed_idx = events.len().saturating_sub(1);
            let failed_event = events.get(failed_idx).or_else(|| events.first());
            let failed_target = targets.get(failed_idx).map(String::as_str).unwrap_or("*");
            let reason = sanitize_audit_text(&proj_err.to_string(), MAX_AUDIT_REASON_BYTES);
            if let Some(ev) = failed_event {
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort audit write must not mask ProjectionFailedAfterLog error"
                )]
                let _ = self.append_audit_locked(
                    lock,
                    &AuditRecord {
                        timestamp: now,
                        kind: AuditKind::WriteFailedAfterLog,
                        actor: ev.actor.clone(),
                        action: ev.payload.action_name().to_owned(),
                        target_id: sanitize_audit_text(failed_target, MAX_AUDIT_TARGET_ID_BYTES),
                        event_id: Some(ev.id.clone()),
                        reason: reason.clone(),
                    },
                );
                return Err(StoreError::ProjectionFailedAfterLog {
                    seq: ev.seq,
                    event_id: ev.id.to_string(),
                    reason,
                });
            }
            return Err(proj_err);
        }

        Ok(events)
    }

    /// Append a canonical JSONL record to sibling `audit.jsonl`.
    ///
    /// Taking `&SidecarLockGuard` proves at compile time that `state.lock` is held.
    pub(crate) fn append_audit_locked(
        &self,
        _lock: &SidecarLockGuard,
        record: &AuditRecord,
    ) -> Result<(), StoreError> {
        let audit_path = self.audit_log_path();
        let mut line = canonical_json_bytes(record)?;
        line.push(b'\n');
        if line.len() > MAX_AUDIT_LINE_BYTES {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "encoded audit line ({} bytes) exceeds maximum allowed size ({MAX_AUDIT_LINE_BYTES} bytes)",
                    line.len()
                ),
            )));
        }
        let (mut file, created) = open_regular_file(&audit_path, RegularOpenMode::AppendOrCreate)?;
        let prev_len = file.metadata()?.len();
        if let Err(write_err) = file.write_all(&line) {
            if file.metadata().is_ok_and(|m| m.len() > prev_len) {
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort audit partial-write truncation must not mask the original write IO error"
                )]
                let _ = file.set_len(prev_len);
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort audit rollback sync must not mask the original write IO error"
                )]
                let _ = file.sync_all();
            }
            return Err(StoreError::Io(write_err));
        }
        file.sync_all()?;
        if created {
            sync_dir(&self.state_dir)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegularOpenMode {
    ReadOnly,
    ReadWriteOrCreate,
    AppendOrCreate,
}

fn ensure_regular_metadata(path: &Path, meta: &Metadata) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to follow symlink at {}", path.display()),
        )));
    }
    if !meta.is_file() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("expected regular file at {}", path.display()),
        )));
    }
    Ok(())
}

/// Inspect `path` without following symlinks.
///
/// Returns `Ok(true)` if a regular file exists, `Ok(false)` if missing, and `Err`
/// if `path` is a symlink (including dangling symlinks) or non-regular file.
pub(crate) fn inspect_regular_file(path: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure_regular_metadata(path, &meta)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(StoreError::Io(e)),
    }
}

pub(crate) fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(db_path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

/// Query `symlink_metadata` for a SQLite `-wal`/`-shm` sidecar file, retrying briefly on Windows
/// if SQLite is concurrently unlinking the sidecar (`STATUS_DELETE_PENDING` -> `ERROR_ACCESS_DENIED`
/// / `os error 5` or `ERROR_SHARING_VIOLATION` / `os error 32`). Genuine permanent permission errors
/// still fail closed once retries are exhausted.
pub(crate) fn inspect_sqlite_sidecar_metadata(
    sidecar: &Path,
) -> std::io::Result<Option<fs::Metadata>> {
    #[cfg(windows)]
    {
        const MAX_ATTEMPTS: usize = 20;
        for attempt in 0..MAX_ATTEMPTS {
            match fs::symlink_metadata(sidecar) {
                Ok(meta) => return Ok(Some(meta)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err)
                    if attempt + 1 < MAX_ATTEMPTS && matches!(err.raw_os_error(), Some(5 | 32)) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }
    #[cfg(not(windows))]
    {
        match fs::symlink_metadata(sidecar) {
            Ok(meta) => Ok(Some(meta)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
}

pub(crate) fn inspect_sqlite_files(db_path: &Path) -> Result<bool, StoreError> {
    let main_exists = inspect_regular_file(db_path)?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = sqlite_sidecar_path(db_path, suffix);
        if let Some(meta) = inspect_sqlite_sidecar_metadata(&sidecar)? {
            ensure_regular_metadata(&sidecar, &meta)?;
        }
    }
    Ok(main_exists)
}

pub(crate) fn open_store_db(
    db_path: &Path,
    create_if_missing: bool,
) -> Result<Connection, StoreError> {
    let _ = inspect_sqlite_files(db_path)?;
    projection::open_connection(db_path, create_if_missing)
}

fn map_symlink_open_err(path: &Path, err: std::io::Error) -> StoreError {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to follow symlink at {}", path.display()),
        ));
    }
    #[cfg(not(unix))]
    let _ = path;
    StoreError::Io(err)
}

/// Open a regular file while defending against symlink following, FIFO hangs, and TOCTOU swaps.
///
/// Uses `O_NOFOLLOW | O_NONBLOCK` on Unix, `create_new(true)` (`O_CREAT | O_EXCL`,
/// which atomically refuses dangling symlinks) when creating, and verifies `is_file()`
/// plus Unix `(dev, ino)` identity parity when opening an existing file.
pub(crate) fn open_regular_file(
    path: &Path,
    mode: RegularOpenMode,
) -> Result<(File, bool), StoreError> {
    const MAX_OPEN_RETRIES: usize = 4;

    if let Some(name) = path.file_name()
        && (name == OsStr::new(STATE_DB_FILENAME)
            || name == OsStr::new("state.db-wal")
            || name == OsStr::new("state.db-shm"))
    {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to open raw OS file descriptor on active SQLite database file {}",
                path.display()
            ),
        )));
    }

    for _ in 0..MAX_OPEN_RETRIES {
        match fs::symlink_metadata(path) {
            Ok(pre_meta) => {
                ensure_regular_metadata(path, &pre_meta)?;
                let mut opts = OpenOptions::new();
                match mode {
                    RegularOpenMode::ReadOnly => {
                        opts.read(true);
                    }
                    RegularOpenMode::ReadWriteOrCreate => {
                        opts.read(true).write(true);
                    }
                    RegularOpenMode::AppendOrCreate => {
                        #[cfg(windows)]
                        {
                            // On Windows, `OpenOptions::append(true)` sets `FILE_APPEND_DATA`
                            // without `FILE_WRITE_DATA`, causing `File::set_len()` rollback
                            // truncation to fail with `ERROR_ACCESS_DENIED`. Open read+write
                            // and seek to EOF while holding the exclusive sidecar lock.
                            opts.read(true).write(true);
                        }
                        #[cfg(not(windows))]
                        {
                            opts.write(true).append(true);
                        }
                    }
                }
                #[cfg(unix)]
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                let file = match opts.open(path) {
                    Ok(f) => f,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            && mode != RegularOpenMode::ReadOnly =>
                    {
                        continue;
                    }
                    Err(e) => return Err(map_symlink_open_err(path, e)),
                };
                let post_meta = file.metadata()?;
                if !post_meta.is_file() {
                    return Err(StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("expected regular file at {}", path.display()),
                    )));
                }
                #[cfg(unix)]
                if pre_meta.dev() != post_meta.dev() || pre_meta.ino() != post_meta.ino() {
                    return Err(StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "file identity changed while opening {} (possible symlink swap)",
                            path.display()
                        ),
                    )));
                }
                #[cfg(windows)]
                if mode == RegularOpenMode::AppendOrCreate {
                    let mut file = file;
                    file.seek(SeekFrom::End(0))?;
                    return Ok((file, false));
                }
                return Ok((file, false));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut opts = OpenOptions::new();
                match mode {
                    RegularOpenMode::ReadOnly => return Err(StoreError::Io(e)),
                    RegularOpenMode::ReadWriteOrCreate => {
                        opts.read(true).write(true).create_new(true);
                    }
                    RegularOpenMode::AppendOrCreate => {
                        #[cfg(windows)]
                        {
                            opts.read(true).write(true).create_new(true);
                        }
                        #[cfg(not(windows))]
                        {
                            opts.write(true).append(true).create_new(true);
                        }
                    }
                }
                #[cfg(unix)]
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                match opts.open(path) {
                    Ok(file) => {
                        let post_meta = file.metadata()?;
                        if !post_meta.is_file() {
                            return Err(StoreError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                format!("expected regular file at {}", path.display()),
                            )));
                        }
                        return Ok((file, true));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(map_symlink_open_err(path, err)),
                }
            }
            Err(e) => return Err(StoreError::Io(e)),
        }
    }

    Err(StoreError::Io(std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        format!(
            "concurrent file contention while opening {}",
            path.display()
        ),
    )))
}

pub(crate) fn ensure_real_directory(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        let _dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir)
            .map_err(|e| map_symlink_open_err(dir, e))?;
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("expected non-symlink directory at {}", dir.display()),
            )));
        }
    }
    Ok(())
}

pub(crate) fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir)
            .map_err(|e| map_symlink_open_err(dir, e))?;
        dir_file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn payload_target_id(payload: &EventPayload) -> String {
    match payload {
        EventPayload::ProjectInitialized(d) => d.project_id.to_string(),
        EventPayload::PrdCreated(d) => d.prd_id.to_string(),
        EventPayload::PrdParsed(d) => d.prd_id.to_string(),
        EventPayload::PrdRevised(d) => d.prd_id.to_string(),
        EventPayload::PrdStatusChanged(d) => d.prd_id.to_string(),
        EventPayload::TaskCreated(d) => d.task_id.to_string(),
        EventPayload::TaskRevised(d) => d.task_id.to_string(),
        EventPayload::TaskStatusChanged(d) => d.task_id.to_string(),
        EventPayload::TaskClaimed(d) => d.task_id.to_string(),
        EventPayload::ClaimProgressRecorded(d) => d.claim_id.to_string(),
        EventPayload::ProgressAttested(d) => d.claim_id.to_string(),
        EventPayload::ClaimRenewed(d) => d.claim_id.to_string(),
        EventPayload::ClaimReleased(d) => d.claim_id.to_string(),
        EventPayload::ClaimReaped(d) => d.claim_id.to_string(),
        EventPayload::EvidenceAttemptRecorded(d) => d.task_id.to_string(),
        EventPayload::EvidenceSubmitted(d) => d.task_id.to_string(),
        EventPayload::VerificationRecorded(d) => d.task_id.to_string(),
        EventPayload::TaskReviewed(d) => d.task_id.to_string(),
        EventPayload::TaskCompleted(d) => d.task_id.to_string(),
        EventPayload::CheckQueued(d) => d.task_id.to_string(),
        EventPayload::CheckCompleted(d) => d.task_id.to_string(),
        EventPayload::TaskCheckAdded(d) => d.task_id.to_string(),
        EventPayload::TaskLabelRecorded(d) => d.task_id.to_string(),
        EventPayload::TaskLandedRecorded(d) => d.task_id.to_string(),
        EventPayload::TaskQuestionAsked(d) => d.task_id.to_string(),
        EventPayload::TaskQuestionAnswered(d) => d.task_id.to_string(),
        EventPayload::ClosingReviewRecorded(d) => d.review_id.clone(),
        EventPayload::ClosingReviewAttemptRecorded(d) => d.review_id.clone(),
        EventPayload::ClosingFindingRecorded(d) => d.finding_id.clone(),
        EventPayload::ClosingFindingTestRecorded(d) => d.finding_id.clone(),
        EventPayload::ClosingOwnerDecisionRecorded(d) => d.finding_id.clone(),
    }
}

/// Input for atomic [`Store::ask_task_question`].
#[derive(Debug, Clone)]
pub struct AskTaskQuestionInput<'a> {
    /// Target task ID.
    pub task_id: &'a TaskId,
    /// Question text (validated to `1..=4096` UTF-8 bytes).
    pub question: &'a str,
    /// Optional working assumption (`1..=4096` UTF-8 bytes when present).
    pub assumption: Option<&'a str>,
    /// Optional session identifier for session-bound claim verification.
    pub session_id: Option<&'a str>,
    /// Asking actor (must match active claim holder).
    pub actor: ActorId,
    /// Timestamp recorded on committed events.
    pub now: Timestamp,
}

/// Committed result of [`Store::ask_task_question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskTaskQuestionResult {
    /// Monotonic question identifier allocated under `state.lock`.
    pub question_id: String,
    /// Task ID owning the question.
    pub task_id: TaskId,
    /// Active claim ID held when asking.
    pub claim_id: ClaimId,
    /// Optional assumption recorded.
    pub assumption: Option<String>,
    /// True when the question blocked the task and released the claim.
    pub blocked_task: bool,
    /// Optional Git branch retained on the claim.
    pub branch: Option<String>,
    /// Released claim ID when `blocked_task == true`.
    pub released_claim_id: Option<ClaimId>,
}

/// Typed outcome returned by [`Store::ask_task_question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskTaskQuestionOutcome {
    /// Question (and any block/release) committed atomically.
    Asked(AskTaskQuestionResult),
    /// Task has no active claim.
    NoActiveClaim,
    /// Another actor holds the task's active claim.
    NotHolder {
        /// Current claim holder actor ID.
        holder: ActorId,
    },
}

/// Input for atomic [`Store::answer_task_question`].
#[derive(Debug, Clone)]
pub struct AnswerTaskQuestionInput<'a> {
    /// Target question ID (validated to `1..=64` UTF-8 bytes).
    pub question_id: &'a str,
    /// Owner's answer text (validated to `1..=4096` UTF-8 bytes).
    pub answer: &'a str,
    /// True when owner marks answer as differing from the assumption.
    pub disagrees: bool,
    /// Answering owner actor.
    pub actor: ActorId,
    /// Timestamp recorded on committed events.
    pub now: Timestamp,
}

/// Committed result of [`Store::answer_task_question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerTaskQuestionResult {
    /// Answered question identifier.
    pub question_id: String,
    /// Task ID owning the question.
    pub task_id: TaskId,
    /// True when a blocked task was returned to `ready`.
    pub reopened_to_ready: bool,
    /// True when owner marked disagreement.
    pub disagrees: bool,
    /// Current claim holder to notify post-commit when `disagrees` on a held task.
    pub notify_holder: Option<ActorId>,
    /// Follow-up small task ID created atomically when `disagrees` on a finished task.
    pub follow_up_task_id: Option<TaskId>,
}

/// Typed outcome returned by [`Store::answer_task_question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerTaskQuestionOutcome {
    /// Answer (and any reopen / follow-up task) committed atomically.
    Answered(AnswerTaskQuestionResult),
    /// Question ID does not exist.
    NotFound,
    /// Question was already answered.
    AlreadyAnswered {
        /// Task ID owning the question.
        task_id: TaskId,
    },
    /// Asking actor attempted to answer their own question.
    SelfAnswer {
        /// Task ID owning the question.
        task_id: TaskId,
    },
    /// Disagreement flagged on a question that had no assumption.
    NoAssumption {
        /// Task ID owning the question.
        task_id: TaskId,
    },
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn next_question_id_on_conn(conn: &Connection) -> Result<String, StoreError> {
    let existing = projection::list_task_questions(conn, None)?;
    let max_num = existing
        .iter()
        .filter_map(|q| q.question_id.strip_prefix("Q-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    Ok(format!("Q-{}", max_num.saturating_add(1)))
}

fn build_small_task_payload(
    conn: &Connection,
    title: &str,
    check: &str,
    files: &[String],
    task_type: anvil_core::TaskType,
) -> Result<(TaskId, EventPayload), StoreError> {
    let prd_id = small_task_owner(conn)?;
    // Tasks are never deleted. Older user PRDs can already own IDs
    // under the small: prefix; skip such rows without changing them.
    let mut ordinal: i64 = conn.query_row(
        "SELECT COUNT(*) + 1 FROM tasks WHERE prd_id = ?1",
        params![prd_id.as_str()],
        |row| row.get(0),
    )?;
    let task_id = loop {
        let candidate = TaskId::qualify(TaskId::SMALL_LIST, &format!("T{ordinal:03}"))?;
        if !task_exists_in_db(conn, &candidate)? {
            break candidate;
        }
        ordinal += 1;
    };
    let title = validate_single_line_task_text(&task_id, "title", title, MAX_TITLE_BYTES)?;
    let check = validate_single_line_task_text(&task_id, "check", check, MAX_COMMAND_BYTES)?;
    if !anvil_core::gates::is_effective_small_check(&check) {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: SMALL_CHECK_HINT.into(),
        });
    }
    if files.len() > MAX_TASK_CONFLICT_FILES
        || files
            .iter()
            .any(|file| contains_disallowed_secret_input(file))
    {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: "Too many file paths or a path contains a secret literal.".into(),
        });
    }
    let files = files
        .iter()
        .map(|path| path.trim_end_matches('/').to_owned())
        .collect::<Vec<_>>();
    let payload = EventPayload::TaskCreated(TaskCreatedData {
        origin: Some(anvil_core::TaskOrigin::Unplanned),
        task_id: task_id.clone(),
        prd_id,
        acceptance_criteria: vec![title.clone()],
        title,
        description: String::new(),
        priority: None,
        conflict_files: projection::normalize_unique_paths(&files)?,
        conflict_groups: Vec::new(),
        depends_on: Vec::new(),
        verification_contract: VerificationContract {
            required_commands: vec![check],
            ..VerificationContract::default()
        },
        approved_prd_revision: None,
        task_type: (task_type != anvil_core::TaskType::Feature).then_some(task_type),
    });
    Ok((task_id, payload))
}

fn sanitize_audit_text(raw: &str, max_bytes: usize) -> String {
    let redacted = redact_text(raw);
    let cleaned: String = redacted
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    if cleaned.len() <= max_bytes {
        return cleaned;
    }
    let mut end = max_bytes;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_owned()
}

use anvil_core::is_bidi_control;

fn validate_single_line_task_text(
    task_id: &TaskId,
    field: &'static str,
    raw: &str,
    max_bytes: usize,
) -> Result<String, StoreError> {
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: format!("{field} cannot contain control or bidi characters"),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: format!("{field} cannot be empty or whitespace-only"),
        });
    }
    if trimmed.len() > max_bytes {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: format!("{field} exceeds maximum length ({max_bytes} bytes)"),
        });
    }
    if contains_disallowed_secret_input(trimmed) {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: format!("{field} cannot contain secret literals"),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_multiline_task_text(
    task_id: &TaskId,
    field: &'static str,
    raw: &str,
    max_bytes: usize,
) -> Result<(), StoreError> {
    if raw
        .chars()
        .any(|c| is_bidi_control(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: format!("{field} cannot contain control or bidi characters"),
        });
    }
    if raw.len() > max_bytes {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: format!("{field} exceeds maximum length ({max_bytes} bytes)"),
        });
    }
    if contains_disallowed_secret_input(raw) {
        return Err(StoreError::InvalidTaskRevision {
            task_id: task_id.to_string(),
            reason: format!("{field} cannot contain secret literals"),
        });
    }
    Ok(())
}

fn validate_task_creation_inputs(
    input: &CreateTaskInput,
    description: &str,
) -> Result<(), StoreError> {
    if contains_disallowed_secret_input(&input.title) {
        return Err(StoreError::InvalidTaskRevision {
            task_id: input.task_id.to_string(),
            reason: "title cannot contain secret literals".to_owned(),
        });
    }
    if !description.is_empty() {
        validate_multiline_task_text(
            &input.task_id,
            "description",
            description,
            MAX_TASK_DESCRIPTION_BYTES,
        )?;
    }
    for criterion in &input.acceptance_criteria {
        if contains_disallowed_secret_input(criterion) {
            return Err(StoreError::InvalidTaskRevision {
                task_id: input.task_id.to_string(),
                reason: "acceptance_criteria cannot contain secret literals".to_owned(),
            });
        }
    }
    for cmd in &input.verification_contract.required_commands {
        if contains_disallowed_secret_input(cmd) {
            return Err(StoreError::InvalidTaskRevision {
                task_id: input.task_id.to_string(),
                reason: "verification_commands cannot contain secret literals".to_owned(),
            });
        }
    }
    for path in &input.conflict_files {
        if contains_disallowed_secret_input(path) {
            return Err(StoreError::InvalidTaskRevision {
                task_id: input.task_id.to_string(),
                reason: "likely_files cannot contain secret literals".to_owned(),
            });
        }
    }
    Ok(())
}

fn verify_db_and_log_head(
    events_path: &Path,
    conn: &Connection,
) -> Result<(u64, Option<EventId>), StoreError> {
    let (db_seq, db_event_id) = projection::load_head(conn)?;
    let (idx_seq, idx_event_id) = projection::load_events_index_head(conn)?;
    let log_exists = inspect_regular_file(events_path)?;
    let log_head = if log_exists {
        read_verified_log_tail(events_path)?
    } else {
        None
    };

    if (db_seq == 0) != db_event_id.is_none() {
        return Err(StoreError::LogDbDivergence {
            log_seq: log_head.as_ref().map_or(0, |(s, _)| *s),
            log_event_id: log_head.as_ref().map(|(_, id)| id.to_string()),
            db_seq,
            db_event_id: db_event_id.map(|id| id.to_string()),
            reason: "state.db meta head seq/event_id pair is inconsistent".to_owned(),
        });
    }
    if idx_seq != db_seq || idx_event_id != db_event_id {
        return Err(StoreError::LogDbDivergence {
            log_seq: log_head.as_ref().map_or(0, |(s, _)| *s),
            log_event_id: log_head.as_ref().map(|(_, id)| id.to_string()),
            db_seq,
            db_event_id: db_event_id.map(|id| id.to_string()),
            reason: format!(
                "state.db meta head (seq={db_seq}) disagrees with events_index head (seq={idx_seq})"
            ),
        });
    }

    match log_head {
        None => {
            if db_seq == 0 && db_event_id.is_none() {
                Ok((0, None))
            } else {
                Err(StoreError::LogDbDivergence {
                    log_seq: 0,
                    log_event_id: None,
                    db_seq,
                    db_event_id: db_event_id.map(|id| id.to_string()),
                    reason: if log_exists {
                        "events.jsonl is empty while state.db has projected events".to_owned()
                    } else {
                        "events.jsonl is missing while state.db has projected events".to_owned()
                    },
                })
            }
        }
        Some((log_seq, log_event_id)) => {
            if log_seq > db_seq {
                return Err(StoreError::LogDbDivergence {
                    log_seq,
                    log_event_id: Some(log_event_id.to_string()),
                    db_seq,
                    db_event_id: db_event_id.map(|id| id.to_string()),
                    reason: "events.jsonl is ahead of state.db".to_owned(),
                });
            }
            if log_seq < db_seq {
                return Err(StoreError::LogDbDivergence {
                    log_seq,
                    log_event_id: Some(log_event_id.to_string()),
                    db_seq,
                    db_event_id: db_event_id.map(|id| id.to_string()),
                    reason: "events.jsonl is behind state.db".to_owned(),
                });
            }
            if db_event_id.as_ref() != Some(&log_event_id) {
                return Err(StoreError::LogDbDivergence {
                    log_seq,
                    log_event_id: Some(log_event_id.to_string()),
                    db_seq,
                    db_event_id: db_event_id.map(|id| id.to_string()),
                    reason: "events.jsonl tail EventId differs from state.db head".to_owned(),
                });
            }
            Ok((db_seq, db_event_id))
        }
    }
}

/// Decode a bounded log line, tolerating additive unknown fields from newer releases (`T112`)
/// while continuing to reject retired `bundle_*` actions with [`StoreError::UnsupportedExecutionHistory`].
pub(crate) fn parse_event_line(line: &str, line_number: usize) -> Result<Event, StoreError> {
    Event::decode_from_log_line(line).map_err(|error| {
        if error.is_data()
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(line)
            && value
                .pointer("/payload/action")
                .and_then(|action| action.as_str())
                .is_some_and(|name| name.starts_with("bundle_"))
        {
            return StoreError::UnsupportedExecutionHistory { line: line_number };
        }
        StoreError::CorruptEventLog {
            line: line_number,
            kind: EventLogCorruptionKind::MalformedJson,
            reason: format!("invalid event JSON: {error}"),
        }
    })
}

fn read_verified_log_tail(events_path: &Path) -> Result<Option<(u64, EventId)>, StoreError> {
    let Some(line) = read_last_event_line(events_path)? else {
        return Ok(None);
    };
    let tail = parse_event_line(&line, 0)?;
    if tail.seq == 0 {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::SequenceGap,
            reason: "tail event has invalid seq 0".to_owned(),
        });
    }
    if (tail.seq == 1) != tail.parent_id.is_none() {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::BrokenHashChain,
            reason: format!(
                "tail event seq {} has invalid parent_id linkage ({:?})",
                tail.seq, tail.parent_id
            ),
        });
    }

    let recomputed_id =
        Event::compute_id_from_stored_json(&line).map_err(|e| StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::EventIdMismatch,
            reason: format!("failed to recompute tail EventId: {e}"),
        })?;
    if recomputed_id != tail.id {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::EventIdMismatch,
            reason: format!(
                "tail EventId digest mismatch: expected {}, got {}",
                recomputed_id, tail.id
            ),
        });
    }

    Ok(Some((tail.seq, tail.id)))
}

/// Read the final non-empty line from `events.jsonl` in O(1) bounded tail chunks.
///
/// Fails closed if a non-empty log file lacks a trailing newline (`\n`) or if the
/// tail line exceeds [`MAX_EVENT_LINE_BYTES`].
pub(crate) fn read_last_event_line(events_path: &Path) -> Result<Option<String>, StoreError> {
    let max_line_bytes = u64::try_from(MAX_EVENT_LINE_BYTES).unwrap_or(u64::MAX);
    let (mut file, _) = open_regular_file(events_path, RegularOpenMode::ReadOnly)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }

    let mut last_byte = [0u8; 1];
    file.seek(SeekFrom::End(-1))?;
    file.read_exact(&mut last_byte)?;
    if last_byte[0] != b'\n' {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::UnterminatedLine,
            reason: "events.jsonl ends with an unterminated line (missing trailing newline)"
                .to_owned(),
        });
    }

    let mut buf = vec![0u8; TAIL_SCAN_CHUNK_BYTES];
    let mut cursor = len;
    let mut end_of_line: Option<u64> = None;

    while cursor > 0 {
        let chunk_start = cursor.saturating_sub(TAIL_SCAN_CHUNK_BYTES as u64);
        let chunk_len = usize::try_from(cursor - chunk_start).unwrap_or(TAIL_SCAN_CHUNK_BYTES);
        file.seek(SeekFrom::Start(chunk_start))?;
        file.read_exact(&mut buf[..chunk_len])?;

        for (rel_idx, &byte) in buf[..chunk_len].iter().enumerate().rev() {
            let abs_pos = chunk_start + u64::try_from(rel_idx).unwrap_or(0);
            match end_of_line {
                None => {
                    if !matches!(byte, b'\n' | b'\r' | b' ' | b'\t') {
                        end_of_line = Some(abs_pos + 1);
                    }
                }
                Some(line_end) => {
                    if byte == b'\n' {
                        let line_start = abs_pos + 1;
                        return read_bounded_utf8_slice(&mut file, line_start, line_end).map(Some);
                    }
                }
            }
        }

        let scanned_end = end_of_line.unwrap_or(len);
        if scanned_end.saturating_sub(chunk_start) > max_line_bytes {
            return Err(StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::LineEncoding,
                reason: format!(
                    "tail event line exceeds maximum allowed size ({MAX_EVENT_LINE_BYTES} bytes)"
                ),
            });
        }
        cursor = chunk_start;
    }

    match end_of_line {
        None => Ok(None),
        Some(line_end) => read_bounded_utf8_slice(&mut file, 0, line_end).map(Some),
    }
}

fn read_bounded_utf8_slice(file: &mut File, start: u64, end: u64) -> Result<String, StoreError> {
    let max_line_bytes = u64::try_from(MAX_EVENT_LINE_BYTES).unwrap_or(u64::MAX);
    let byte_len = end.saturating_sub(start);
    if byte_len > max_line_bytes {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::LineEncoding,
            reason: format!(
                "tail event line exceeds maximum allowed size ({MAX_EVENT_LINE_BYTES} bytes)"
            ),
        });
    }
    let slice_len = usize::try_from(byte_len).map_err(|err| StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::LineEncoding,
        reason: format!("tail event line length exceeds usize ({err})"),
    })?;
    let mut raw = vec![0u8; slice_len];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut raw)?;
    String::from_utf8(raw).map_err(|e| StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::LineEncoding,
        reason: format!("tail event line is not valid UTF-8: {e}"),
    })
}

pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    label: &str,
    line_no: usize,
) -> Result<Option<String>, StoreError> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let bytes_read = reader.take(limit).read_until(b'\n', &mut buf)?;
    if bytes_read == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(StoreError::CorruptEventLog {
            line: line_no,
            kind: EventLogCorruptionKind::LineEncoding,
            reason: format!("{label} line exceeds maximum allowed size ({max_bytes} bytes)"),
        });
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| StoreError::CorruptEventLog {
            line: line_no,
            kind: EventLogCorruptionKind::LineEncoding,
            reason: format!("{label} line is not valid UTF-8: {e}"),
        })
}

pub(crate) fn read_committed_events_on_conn(
    events_path: &Path,
    conn: &mut Connection,
    after_seq: u64,
    limit: Option<usize>,
) -> Result<Vec<Event>, StoreError> {
    // Capture meta head and events_index head from the same SQLite WAL read snapshot, then
    // immediately end the deferred read transaction before scanning events.jsonl.
    let (db_seq, db_event_id, idx_seq, idx_event_id) = {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let (db_seq, db_event_id) = projection::load_head(&tx)?;
        let (idx_seq, idx_event_id) = projection::load_events_index_head(&tx)?;
        drop(tx);
        (db_seq, db_event_id, idx_seq, idx_event_id)
    };

    if (db_seq == 0) != db_event_id.is_none() {
        return Err(StoreError::LogDbDivergence {
            log_seq: 0,
            log_event_id: None,
            db_seq,
            db_event_id: db_event_id.map(|id| id.to_string()),
            reason: "state.db meta head seq/event_id pair is inconsistent".to_owned(),
        });
    }
    if idx_seq != db_seq || idx_event_id != db_event_id {
        return Err(StoreError::LogDbDivergence {
            log_seq: 0,
            log_event_id: None,
            db_seq,
            db_event_id: db_event_id.map(|id| id.to_string()),
            reason: format!(
                "state.db meta head (seq={db_seq}) disagrees with events_index head (seq={idx_seq})"
            ),
        });
    }
    if db_seq == 0 {
        let _ = inspect_regular_file(events_path)?;
        return Ok(Vec::new());
    }

    let verified =
        scan_and_verify_event_log(events_path, ScanMode::CommittedPrefix { max_seq: db_seq })?
            .events;
    match verified.last() {
        Some((_, tail)) if tail.seq == db_seq && Some(&tail.id) == db_event_id.as_ref() => {}
        Some((_, tail)) if tail.seq < db_seq => {
            return Err(StoreError::LogDbDivergence {
                log_seq: tail.seq,
                log_event_id: Some(tail.id.to_string()),
                db_seq,
                db_event_id: db_event_id.map(|id| id.to_string()),
                reason: "events.jsonl is behind state.db".to_owned(),
            });
        }
        Some((_, tail)) => {
            return Err(StoreError::LogDbDivergence {
                log_seq: tail.seq,
                log_event_id: Some(tail.id.to_string()),
                db_seq,
                db_event_id: db_event_id.map(|id| id.to_string()),
                reason: "events.jsonl committed EventId differs from state.db head".to_owned(),
            });
        }
        None => {
            return Err(StoreError::LogDbDivergence {
                log_seq: 0,
                log_event_id: None,
                db_seq,
                db_event_id: db_event_id.map(|id| id.to_string()),
                reason: "events.jsonl is empty while state.db has projected events".to_owned(),
            });
        }
    }

    let iter = verified
        .into_iter()
        .map(|(_, event)| event)
        .filter(|event| event.seq > after_seq);
    Ok(match limit {
        Some(max) => iter.take(max).collect(),
        None => iter.collect(),
    })
}

pub(crate) fn read_and_verify_event_log(
    events_path: &Path,
) -> Result<Vec<(usize, Event)>, StoreError> {
    Ok(scan_and_verify_event_log(events_path, ScanMode::Strict)?.events)
}

pub(crate) fn replay_events_into_staging_db(
    events: &[(usize, Event)],
    staging_db: &Path,
) -> Result<(), StoreError> {
    cleanup_sqlite_files(staging_db)?;
    let build_res = (|| -> Result<(), StoreError> {
        let mut conn = open_store_db(staging_db, true)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (line_no, event) in events {
            projection::apply_event_to_tx(&tx, event).map_err(|err| match err {
                StoreError::CorruptEventLog {
                    line: 0,
                    kind,
                    reason,
                } => StoreError::CorruptEventLog {
                    line: *line_no,
                    kind,
                    reason,
                },
                StoreError::Sqlite(sql_err) => StoreError::CorruptEventLog {
                    line: *line_no,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "SQLite projection violation for event seq {}: {sql_err}",
                        event.seq
                    ),
                },
                other => other,
            })?;
        }
        tx.commit()?;
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        if busy != 0 || (log_frames >= 0 && checkpointed_frames != log_frames) {
            return Err(StoreError::Io(std::io::Error::other(format!(
                "SQLite wal_checkpoint(TRUNCATE) incomplete during replay (busy={busy}, log={log_frames}, checkpointed={checkpointed_frames})"
            ))));
        }
        drop(conn);
        let (tmp_file, _) = open_regular_file(staging_db, RegularOpenMode::ReadWriteOrCreate)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = build_res {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort staging DB cleanup must not mask the original replay error"
        )]
        let _ = cleanup_sqlite_files(staging_db);
        return Err(err);
    }
    remove_wal_sidecars(staging_db)?;
    Ok(())
}

/// Strictly scoped read-only attempt summary for a single task (`R004`, `T004`).
///
/// Replaces full-store `canonical_snapshot()` construction on `packet TASK --attempt` while
/// preserving exact schema and `digest_sha256` parity for identical input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedAttemptSummary {
    /// Owning PRD revision (`tasks.prd_id` / `PRD-small` for unplanned tasks).
    pub prd_revision: u64,
    /// Active claim if present, else the lexicographically last claim for this task.
    pub current_claim: Option<ClaimView>,
    /// Number of recorded `progress_entries` rows for `current_claim` (`0` when unclaimed).
    pub progress_count: u64,
    /// Latest submitted `EvidenceBundle` for `(task_id, current_claim)` when present.
    pub latest_evidence_bundle: Option<EvidenceBundle>,
    /// `(proof_id, recorded_at)` of the latest `task_evidence` row ordered by `(seq, kind, proof_id)`
    /// for `(task_id, current_claim)`.
    pub latest_evidence_record: Option<(anvil_core::ProofId, Timestamp)>,
}

/// Result of read-only replay equivalence verification (`doctor` probe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEquivalenceReport {
    /// Number of events verified and replayed from `events.jsonl`.
    pub events_replayed: u64,
    /// Canonical SHA-256 digest of the live read-only `state.db` projection.
    pub live_state_sha256: String,
    /// Canonical SHA-256 digest produced by replaying `events.jsonl` from empty into memory.
    pub replayed_state_sha256: String,
    /// `true` iff `live_state_sha256 == replayed_state_sha256`.
    pub matches: bool,
}

/// Strictly read-only handle backed by a `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`
/// SQLite connection (`R017`). Never creates files, acquires `state.lock`, or mutates `state.db`.
pub struct ReadOnlyStore {
    state_dir: PathBuf,
    pub(crate) conn: Connection,
}

impl std::fmt::Debug for ReadOnlyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyStore")
            .field("state_dir", &self.state_dir)
            .finish_non_exhaustive()
    }
}

impl ReadOnlyStore {
    /// Open an initialized v2 state directory strictly read-only (`SQLITE_OPEN_READ_ONLY`).
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let dir = state_dir.as_ref().to_path_buf();
        crate::prd_store::validate_native_state_path(&dir)?;
        let events_path = dir.join(EVENTS_LOG_FILENAME);
        let db_path = dir.join(STATE_DB_FILENAME);
        let events_exists = inspect_regular_file(&events_path)?;
        let db_exists = inspect_sqlite_files(&db_path)?;
        if !events_exists || !db_exists {
            return Err(StoreError::NotInitialized(dir.display().to_string()));
        }
        let conn = open_readonly_connection(&db_path)?;
        Ok(Self {
            state_dir: dir,
            conn,
        })
    }

    /// Keep a single read view from the first query until this handle is
    /// dropped. Use for short multi-query lookups, not long-lived readers.
    pub fn open_consistent_read(state_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let reader = Self::open(state_dir)?;
        reader.conn.execute_batch("BEGIN DEFERRED")?;
        Ok(reader)
    }

    /// Return the root state directory path.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Return the path to `events.jsonl`.
    #[must_use]
    pub fn events_log_path(&self) -> PathBuf {
        self.state_dir.join(EVENTS_LOG_FILENAME)
    }

    /// Read project status summary.
    pub fn status(&self) -> Result<ProjectStatus, StoreError> {
        projection::load_status(&self.conn)
    }

    /// List all PRDs ordered by `prd_id`.
    pub fn list_prds(&self) -> Result<Vec<PrdView>, StoreError> {
        projection::list_prds(&self.conn)
    }

    /// Compute the deterministic PRD prerequisite DAG, topological execution order, and
    /// per-PRD eligibility across all submitted PRDs (`R011`).
    pub fn prd_prerequisite_graph(&self) -> Result<PrdPrerequisiteGraph, StoreError> {
        projection::compute_prd_prerequisite_graph(&self.conn)
    }

    /// Compute prerequisite eligibility for a single submitted PRD (`R011`).
    pub fn prd_eligibility(&self, prd_id: &PrdId) -> Result<PrdEligibility, StoreError> {
        projection::compute_prd_eligibility(&self.conn, prd_id)
    }

    /// List all tasks ordered by `task_id`.
    pub fn list_tasks(&self) -> Result<Vec<TaskView>, StoreError> {
        projection::list_tasks(&self.conn)
    }

    /// Load a single task by ID.
    pub fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError> {
        projection::load_task(&self.conn, task_id)
    }

    /// Fetch a single claim by ID.
    pub fn get_claim(&self, claim_id: &ClaimId) -> Result<ClaimView, StoreError> {
        projection::load_claim(&self.conn, claim_id)
    }

    /// List all claims ordered by `claim_id`.
    pub fn list_claims(&self) -> Result<Vec<ClaimView>, StoreError> {
        projection::list_claims(&self.conn)
    }

    /// List only currently active claims ordered by `task_id`, then `claim_id`.
    pub fn list_active_claims(&self) -> Result<Vec<ClaimView>, StoreError> {
        let mut active: Vec<ClaimView> = projection::list_claims(&self.conn)?
            .into_iter()
            .filter(|c| c.status == ClaimStatus::Active)
            .collect();
        active.sort_by(|a, b| a.task_id.cmp(&b.task_id).then(a.claim_id.cmp(&b.claim_id)));
        Ok(active)
    }

    /// Most recent checkout recorded during Git preparation. State-only leases
    /// can carry a worktree kind as a hint but have no checkout to hand off.
    pub fn latest_git_claim_for_task(
        &self,
        task_id: &TaskId,
    ) -> Result<Option<ClaimView>, StoreError> {
        projection::latest_claim_for_task(&self.conn, task_id, true)
    }

    /// List active claims that still hold their reservations at the given time.
    pub fn list_blocking_claims(&self, now: Timestamp) -> Result<Vec<ClaimView>, StoreError> {
        projection::list_blocking_claims(&self.conn, now)
    }

    /// List all active cross-PRD file conflict locks ordered by `file_path`.
    pub fn list_conflict_locks(&self) -> Result<Vec<ConflictLockView>, StoreError> {
        projection::list_conflict_locks(&self.conn)
    }

    /// Load the latest submitted [`EvidenceBundle`] for `(task_id, claim_id)` if present.
    pub fn get_evidence_bundle(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
    ) -> Result<Option<EvidenceBundle>, StoreError> {
        match projection::load_evidence_bundle(&self.conn, task_id, claim_id) {
            Ok(bundle) => Ok(Some(bundle)),
            Err(StoreError::NotFound { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Load a strictly scoped single-task attempt summary without constructing a project snapshot
    /// (`R004`, `T004`). Preserves exact schema and digest parity with the legacy snapshot path.
    pub fn load_scoped_attempt_summary(
        &self,
        task: &TaskView,
    ) -> Result<ScopedAttemptSummary, StoreError> {
        let prd = if task.unplanned {
            let owner = projection::load_task_owner(&self.conn, &task.prd_id)?;
            if owner.material_sha256.is_some() {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: task.prd_id.to_string(),
                    reason: "Missing managed PRD. Restore the source or parse it again.".to_owned(),
                }
                .into());
            }
            owner
        } else {
            projection::load_prd(&self.conn, &task.prd_id)?
        };

        let current_claim = if let Some(ref active_cid) = task.active_claim_id {
            match projection::load_claim(&self.conn, active_cid) {
                Ok(claim) => Some(claim),
                Err(StoreError::NotFound { .. }) => None,
                Err(err) => return Err(err),
            }
        } else {
            let latest_cid: Option<String> = self
                .conn
                .query_row(
                    "SELECT claim_id FROM claims WHERE task_id = ?1 ORDER BY claim_id DESC LIMIT 1",
                    params![task.task_id.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            match latest_cid {
                Some(raw_cid) => {
                    let cid = ClaimId::new(raw_cid)?;
                    Some(projection::load_claim(&self.conn, &cid)?)
                }
                None => None,
            }
        };

        let (progress_count, latest_evidence_bundle, latest_evidence_record) =
            if let Some(ref claim) = current_claim {
                let raw_count: i64 = self.conn.query_row(
                    "SELECT COUNT(*) FROM progress_entries WHERE claim_id = ?1",
                    params![claim.claim_id.as_str()],
                    |r| r.get(0),
                )?;
                let count = u64::try_from(raw_count).unwrap_or(0);
                let bundle = self.get_evidence_bundle(&task.task_id, &claim.claim_id)?;
                let ev_row: Option<(String, String)> = self
                    .conn
                    .query_row(
                        "SELECT proof_id, recorded_at
                         FROM task_evidence
                         WHERE task_id = ?1 AND claim_id = ?2
                         ORDER BY seq DESC, kind DESC, proof_id DESC
                         LIMIT 1",
                        params![task.task_id.as_str(), claim.claim_id.as_str()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let latest_record = match ev_row {
                    Some((pid_raw, ts_raw)) => Some((
                        anvil_core::ProofId::new(pid_raw)?,
                        Timestamp::parse_rfc3339_z(&ts_raw)?,
                    )),
                    None => None,
                };
                (count, bundle, latest_record)
            } else {
                (0, None, None)
            };

        Ok(ScopedAttemptSummary {
            prd_revision: prd.revision,
            current_claim,
            progress_count,
            latest_evidence_bundle,
            latest_evidence_record,
        })
    }

    /// Load the latest independent [`VerifiedProof`] for `(task_id, claim_id)` if present.
    pub fn get_latest_verified_proof(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
    ) -> Result<Option<VerifiedProof>, StoreError> {
        projection::load_latest_verified_proof(&self.conn, task_id, claim_id)
    }

    /// Return the exact verified submitted Markdown bytes and base identity for `prd_id`,
    /// independent of local edits to `<state_dir>/prds/<prd_id>.md` (`T007`).
    pub fn read_verified_prd_source(
        &self,
        prd_id: &PrdId,
    ) -> Result<VerifiedPrdSource, StoreError> {
        read_verified_prd_source_on_conn(&self.state_dir, &self.conn, prd_id)
    }

    /// Load and parse the stored approved PRD revision strictly from the persisted approval
    /// snapshot (`prds.approved_markdown`) — never from any editable file on disk (`T002`).
    pub fn load_approved_prd(
        &self,
        prd_id: &PrdId,
    ) -> Result<crate::prd_store::ApprovedPrdRevision, StoreError> {
        crate::prd_store::load_approved_prd_on_conn(&self.conn, prd_id)
    }

    /// List lossless evidence capture attempts for `task_id` (optionally filtered to `claim_id`).
    pub fn list_evidence_attempts(
        &self,
        task_id: &TaskId,
        claim_id: Option<&ClaimId>,
    ) -> Result<Vec<EvidenceAttemptView>, StoreError> {
        projection::list_evidence_attempts(&self.conn, Some(task_id), claim_id)
    }

    /// List pending/historical automatic check queue rows strictly read-only.
    pub fn list_pending_checks(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<PendingCheckView>, StoreError> {
        projection::list_pending_checks(&self.conn, task_id)
    }

    /// List recorded closing reviews strictly read-only.
    pub fn list_closing_reviews(
        &self,
        prd_id: Option<&PrdId>,
    ) -> Result<Vec<ClosingReviewView>, StoreError> {
        projection::list_closing_reviews(&self.conn, prd_id)
    }

    /// Return the active (non-superseded) closing review for `prd_id` strictly read-only.
    pub fn current_closing_review(
        &self,
        prd_id: &PrdId,
    ) -> Result<Option<ClosingReviewView>, StoreError> {
        projection::current_closing_review(&self.conn, prd_id)
    }

    /// List recorded closing review attempts strictly read-only.
    pub fn list_closing_review_attempts(
        &self,
        review_id: Option<&str>,
    ) -> Result<Vec<ClosingReviewAttemptView>, StoreError> {
        projection::list_closing_review_attempts(&self.conn, review_id)
    }

    /// List recorded closing findings strictly read-only.
    pub fn list_closing_findings(
        &self,
        review_id: Option<&str>,
    ) -> Result<Vec<ClosingFindingView>, StoreError> {
        projection::list_closing_findings(&self.conn, review_id)
    }

    /// List recorded closing finding test runs strictly read-only.
    pub fn list_closing_finding_tests(
        &self,
        review_id: Option<&str>,
        finding_id: Option<&str>,
    ) -> Result<Vec<ClosingFindingTestView>, StoreError> {
        projection::list_closing_finding_tests(&self.conn, review_id, finding_id)
    }

    /// List recorded closing owner decisions strictly read-only.
    pub fn list_closing_owner_decisions(
        &self,
        review_id: Option<&str>,
    ) -> Result<Vec<ClosingOwnerDecisionView>, StoreError> {
        projection::list_closing_owner_decisions(&self.conn, review_id)
    }

    /// List completed automatic check results strictly read-only.
    pub fn list_check_results(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<CheckResultView>, StoreError> {
        projection::list_check_results(&self.conn, task_id)
    }

    /// Look up the latest reusable passing check result matching `reuse_key` strictly read-only.
    pub fn find_reusable_pass(
        &self,
        reuse_key: &str,
    ) -> Result<Option<CheckResultView>, StoreError> {
        projection::find_reusable_pass(&self.conn, reuse_key)
    }

    /// List check commands added to `task_id` via `submit --add-check` strictly read-only (`T104`).
    pub fn list_added_checks(&self, task_id: &TaskId) -> Result<Vec<String>, StoreError> {
        projection::list_added_checks(&self.conn, task_id)
    }

    /// List recorded task labels strictly read-only (`T004`, `T008`).
    pub fn list_task_labels(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<TaskLabelView>, StoreError> {
        projection::list_task_labels(&self.conn, task_id)
    }

    /// List recorded task landings strictly read-only (`T008`, `R019`).
    pub fn list_task_landings(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<TaskLandingView>, StoreError> {
        projection::list_task_landings(&self.conn, task_id)
    }

    /// Look up a single task question strictly read-only (`v0.6-daily-use:T103`).
    pub fn get_task_question(
        &self,
        question_id: &str,
    ) -> Result<Option<TaskQuestionView>, StoreError> {
        projection::get_task_question(&self.conn, question_id)
    }

    /// List recorded task questions strictly read-only (`v0.6-daily-use:T103`).
    pub fn list_task_questions(
        &self,
        task_id: Option<&TaskId>,
    ) -> Result<Vec<TaskQuestionView>, StoreError> {
        projection::list_task_questions(&self.conn, task_id)
    }

    /// List unanswered task questions strictly read-only (`v0.6-daily-use:T103`).
    pub fn list_unanswered_questions(&self) -> Result<Vec<TaskQuestionView>, StoreError> {
        projection::list_unanswered_questions(&self.conn)
    }

    /// Fast O(1) read-only check for whether any task is currently `done`.
    pub fn has_done_tasks(&self) -> Result<bool, StoreError> {
        let exists: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE status = 'done')",
            [],
            |r| r.get(0),
        )?;
        Ok(exists != 0)
    }

    /// Execute a strictly read-only, bounded, indexed native timeline range query (`T102`).
    ///
    /// Reads only indexed rows for the selected task/generation up to `high_water_seq` without
    /// constructing a project snapshot or decoding unrelated task payloads. Never repairs,
    /// mutates, renews leases, or spawns workers.
    pub fn read_timeline_range(
        &self,
        query: &crate::timeline::TimelineRangeQuery,
    ) -> Result<crate::timeline::TimelineRangeResult, crate::timeline::TimelineReadError> {
        crate::timeline::read_timeline_range_on_conn(&self.events_log_path(), &self.conn, query)
    }

    /// Look up the latest `completed` timeline timestamp for `(prd_id, task_id)` at or below
    /// `high_water_seq` strictly read-only via `idx_timeline_refs_task_seq` (`R002`, `R010`).
    pub fn latest_task_completed_at(
        &self,
        prd_id: &PrdId,
        task_id: &TaskId,
        high_water_seq: u64,
    ) -> Result<Option<Timestamp>, StoreError> {
        let hw_i64 = i64::try_from(high_water_seq).unwrap_or(i64::MAX);
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT recorded_at
                 FROM timeline_refs
                 WHERE prd_id = ?1
                   AND task_id = ?2
                   AND seq <= ?3
                   AND item_kind = ?4
                 ORDER BY seq DESC, sub_index DESC
                 LIMIT 1",
                params![
                    prd_id.as_str(),
                    task_id.as_str(),
                    hw_i64,
                    anvil_core::TimelineItemKind::Completed.as_str()
                ],
                |r| r.get(0),
            )
            .optional()?;
        raw.map(|ts| Timestamp::parse_rfc3339_z(&ts).map_err(StoreError::Core))
            .transpose()
    }

    /// Execute a strictly read-only, bounded, cursor-paginated native timeline query (`T002`).
    ///
    /// Enforces item-count (`<= 200`, default `50`) and exact encoded UTF-8 byte limits
    /// (`<= 262_144`, including full response envelope and continuation token), binding opaque
    /// cursors to project, history lineage, version, scope filter, and snapshot boundary.
    pub fn read_timeline_page(
        &self,
        query: &crate::timeline::TimelinePageQuery,
    ) -> Result<crate::timeline::TimelinePageOutput, crate::timeline::TimelineReadError> {
        crate::timeline::read_timeline_page_on_conn(&self.events_log_path(), &self.conn, query)
    }

    /// Build a point-in-time read-only canonical snapshot of the live SQLite projection.
    pub fn canonical_snapshot(&mut self) -> Result<CanonicalStateSnapshot, StoreError> {
        projection::build_canonical_snapshot(&mut self.conn)
    }

    /// Verify head parity between `events.jsonl` and `state.db` without acquiring `state.lock`.
    pub fn verify_head_parity_readonly(&self) -> Result<(u64, Option<EventId>), StoreError> {
        verify_db_and_log_head(&self.events_log_path(), &self.conn)
    }

    /// Verify full `events.jsonl` hash-chain and projection replay equivalence strictly read-only
    /// by replaying into an in-memory SQLite v2 projection (zero disk mutations or temp files).
    pub fn verify_replay_equivalence_readonly(
        &mut self,
    ) -> Result<ReplayEquivalenceReport, StoreError> {
        let live_snapshot = projection::build_canonical_snapshot(&mut self.conn)?;
        let events = read_and_verify_event_log(&self.events_log_path())?;
        let mut mem = Connection::open_in_memory()?;
        mem.pragma_update(None, "foreign_keys", "ON")?;
        mem.execute_batch(SCHEMA_V2_DDL)?;
        mem.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        {
            let tx = mem.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for (_line, event) in &events {
                projection::apply_event_to_tx(&tx, event)?;
            }
            tx.commit()?;
        }
        let replayed = projection::build_canonical_snapshot(&mut mem)?;
        let matches = live_snapshot.state_sha256 == replayed.state_sha256;
        Ok(ReplayEquivalenceReport {
            events_replayed: u64::try_from(events.len()).unwrap_or(u64::MAX),
            live_state_sha256: live_snapshot.state_sha256,
            replayed_state_sha256: replayed.state_sha256,
            matches,
        })
    }
}

pub(crate) fn cleanup_sqlite_files(db_path: &Path) -> Result<(), StoreError> {
    if inspect_regular_file(db_path)? {
        fs::remove_file(db_path)?;
    }
    remove_wal_sidecars(db_path)
}

pub(crate) fn remove_wal_sidecars(db_path: &Path) -> Result<(), StoreError> {
    for suffix in ["-wal", "-shm"] {
        let sidecar = sqlite_sidecar_path(db_path, suffix);
        if inspect_regular_file(&sidecar)? {
            fs::remove_file(sidecar)?;
        }
    }
    Ok(())
}

struct SimulatedBatchTask {
    unplanned: bool,
    prd_id: PrdId,
    title: String,
    status: TaskStatus,
    acceptance_criteria: Vec<String>,
    verification_contract: VerificationContract,
    active_claim_id: Option<ClaimId>,
    active_claim_holder: Option<ActorId>,
}

// Only the first unplanned event establishes the owner. Never adopt a PRD
// that a user happened to give the same name, even on an older workspace.
fn small_task_owner(conn: &Connection) -> Result<PrdId, StoreError> {
    if let Some(owner) = projection::small_list_owner(conn)? {
        return Ok(owner);
    }
    let mut suffix = 1_u64;
    loop {
        let candidate = PrdId::new(format!("PRD-anvil-small-list-{suffix}"))?;
        if !conn
            .prepare_cached("SELECT 1 FROM prds WHERE prd_id = ?1")?
            .exists([candidate.as_str()])?
        {
            return Ok(candidate);
        }
        suffix += 1;
    }
}

/// A user PRD named small can contain legacy slug IDs, bare IDs or new
/// fully qualified IDs. Its board has one row per local ID. Check under
/// the same writer lock as insertion and never include the built-in list.
fn task_creation_conflicts(conn: &Connection, input: &CreateTaskInput) -> Result<bool, StoreError> {
    if task_exists_in_db(conn, &input.task_id)? {
        return Ok(true);
    }
    if input.prd_id.as_str() != "PRD-small" {
        return Ok(false);
    }
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM tasks WHERE prd_id = ?1
         AND substr(task_id, instr(task_id, ':') + 1) = ?2",
        )?
        .exists(params![input.prd_id.as_str(), input.task_id.bare_part()])?)
}

fn task_exists_in_db(conn: &Connection, task_id: &TaskId) -> Result<bool, StoreError> {
    let mut stmt = conn.prepare_cached("SELECT 1 FROM tasks WHERE task_id = ?1")?;
    let exists: Option<i64> = stmt
        .query_row(params![task_id.as_str()], |r| r.get(0))
        .optional()?;
    Ok(exists.is_some())
}

pub(crate) fn load_project_id(conn: &Connection) -> Result<ProjectId, StoreError> {
    let raw: String = conn
        .query_row("SELECT value FROM meta WHERE key = 'project_id'", [], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Project",
            id: "meta.project_id".to_owned(),
        })?;
    Ok(ProjectId::new(raw)?)
}

impl PrdView {
    /// Read the current PRD in the caller's existing read transaction.
    pub fn load(conn: &Connection, prd_id: &PrdId) -> Result<Self, StoreError> {
        projection::load_prd(conn, prd_id)
    }

    /// Check the complete approval lineage without loading historical revisions.
    pub fn validate_approval(&self) -> Result<(), TransitionError> {
        prd_approval_lineage_from_view(self).validate_approved(&self.prd_id)
    }
}

fn prd_approval_lineage_from_view(prd: &PrdView) -> PrdApprovalLineage {
    let content_event_matches = prd.content_event_id == prd.approved_content_event_id;
    PrdApprovalLineage {
        status: prd.status,
        current_revision: prd.revision,
        current_content_sha256: prd.content_sha256.clone(),
        current_material_sha256: prd.material_sha256.clone(),
        approved_revision: if content_event_matches {
            prd.approved_revision
        } else {
            None
        },
        approved_content_sha256: prd.approved_content_sha256.clone(),
        approved_material_sha256: prd.approved_material_sha256.clone(),
    }
}

fn record_store_notice_best_effort(
    state_dir: &Path,
    code: &str,
    loss: String,
    next_command: &str,
    now: Timestamp,
) {
    let input = anvil_core::NoticeInput {
        kind: anvil_core::NoticeKind::OneTimeEvent,
        code: code.to_owned(),
        source: "anvil-store".to_owned(),
        audience: None,
        loss,
        next_command: next_command.to_owned(),
    };
    if let Err(err) = anvil_core::record_notice(state_dir, input, now) {
        let _ = err;
    }
}

/// Strictly read-only diagnostic report across `state.db` and `events.jsonl` (`T109` / `R011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoreHealthInspection {
    /// Whether `state.db` exists as a regular non-symlink file.
    pub db_exists: bool,
    /// `PRAGMA user_version` read from `state.db` strictly read-only, if readable.
    pub db_schema_version: Option<u32>,
    /// Head event sequence recorded in `state.db` (`events_index`), if readable.
    pub db_head_seq: Option<u64>,
    /// Head event ID recorded in `state.db` (`events_index`), if readable.
    pub db_head_event_id: Option<String>,
    /// Whether `events.jsonl` exists as a regular non-symlink file.
    pub events_exists: bool,
    /// Number of valid hash-chained events in `events.jsonl`'s verified prefix.
    pub log_valid_events: u64,
    /// Last valid sequence number in `events.jsonl` (`0` if empty).
    pub log_last_valid_seq: u64,
    /// Last valid `EventId` in `events.jsonl`, if non-empty.
    pub log_last_valid_event_id: Option<String>,
    /// Timestamp of the last valid event in `events.jsonl`, if non-empty.
    pub log_last_valid_timestamp: Option<String>,
    /// True when `events.jsonl` ends with a crash-truncated/malformed/invalid-UTF-8 final line.
    pub log_tail_truncated: bool,
    /// Byte length of the truncated final line when `log_tail_truncated` is true.
    pub log_tail_truncated_bytes: u64,
    /// Non-recoverable interior log corruption, hash mismatch, or valid-JSON unknown action error.
    pub log_interior_error: Option<String>,
    /// Count of events present in `state.db` but missing from `events.jsonl` (shorter log).
    pub missing_events_count: Option<u64>,
    /// Starting sequence number of missing events (`log_last_valid_seq + 1`) when log is shorter.
    pub missing_events_start_seq: Option<u64>,
    /// Timestamp of the first missing event recorded in `state.db` (`events_index`), if available.
    pub missing_events_start_timestamp: Option<String>,
    /// Count of verified events in `events.jsonl` ahead of a lagging `state.db`.
    pub lagging_db_events_count: Option<u64>,
}

/// Summary returned by [`Store::repair_from_verified_log`] (`T110` / `R012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepairReport {
    /// Directory containing the `0o600` pre-repair backup copies created under `state.lock`.
    pub backup_dir: PathBuf,
    /// Filenames backed up into `backup_dir` before any destructive repair step.
    pub backed_up_files: Vec<String>,
    /// Total verified events replayed into the rebuilt `state.db`.
    pub events_replayed: u64,
    /// Final head sequence after repair.
    pub last_event_seq: u64,
    /// Final head `EventId` after repair.
    pub last_event_id: Option<String>,
    /// Canonical SHA-256 digest of the rebuilt SQLite projection.
    pub state_sha256: String,
    /// Path of the `0o600` quarantine file if a truncated tail was quarantined.
    pub quarantined_path: Option<PathBuf>,
}

fn create_repair_backup_locked(
    state_dir: &Path,
    _lock: &SidecarLockGuard,
    now: Timestamp,
) -> Result<(PathBuf, Vec<String>), StoreError> {
    let backups_root = state_dir.join("backups");
    match fs::symlink_metadata(&backups_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "repair backup failed: {} must be a regular non-symlink directory",
                        backups_root.display()
                    ),
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            anvil_core::fs_safe::create_private_dir(&backups_root).map_err(|e| {
                StoreError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "repair backup failed: could not create {}: {e}",
                        backups_root.display()
                    ),
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&backups_root, fs::Permissions::from_mode(0o700)).map_err(
                    |e| {
                        StoreError::Io(std::io::Error::new(
                            e.kind(),
                            format!(
                                "repair backup failed: could not enforce 0700 permissions on {}: {e}",
                                backups_root.display()
                            ),
                        ))
                    },
                )?;
            }
        }
        Err(err) => {
            return Err(StoreError::Io(std::io::Error::new(
                err.kind(),
                format!(
                    "repair backup failed: could not inspect {}: {err}",
                    backups_root.display()
                ),
            )));
        }
    }

    let ts_tag: String = now
        .to_string()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    const MAX_ATTEMPTS: u32 = 1024;
    let mut chosen_dir: Option<PathBuf> = None;
    for attempt in 0..MAX_ATTEMPTS {
        let name = if attempt == 0 {
            format!("repair-{ts_tag}")
        } else {
            format!("repair-{ts_tag}-{attempt}")
        };
        let candidate = backups_root.join(name);
        match anvil_core::fs_safe::create_private_dir(&candidate) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).map_err(
                        |e| {
                            StoreError::Io(std::io::Error::new(
                                e.kind(),
                                format!(
                                    "repair backup failed: could not enforce 0700 permissions on {}: {e}",
                                    candidate.display()
                                ),
                            ))
                        },
                    )?;
                }
                chosen_dir = Some(candidate);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(StoreError::Io(std::io::Error::new(
                    err.kind(),
                    format!(
                        "repair backup failed: could not create backup directory {}: {err}",
                        candidate.display()
                    ),
                )));
            }
        }
    }
    let backup_dir = chosen_dir.ok_or_else(|| {
        StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "repair backup failed: exhausted {MAX_ATTEMPTS} backup directory names under {}",
                backups_root.display()
            ),
        ))
    })?;

    let mut backed_up_files = Vec::new();
    for filename in [
        STATE_DB_FILENAME,
        "state.db-wal",
        "state.db-shm",
        EVENTS_LOG_FILENAME,
    ] {
        let src = state_dir.join(filename);
        let meta = match fs::symlink_metadata(&src) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(StoreError::Io(std::io::Error::new(
                    err.kind(),
                    format!(
                        "repair backup failed: could not inspect {}: {err}",
                        src.display()
                    ),
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "repair backup failed: refusing to copy non-regular or symlink file {}",
                    src.display()
                ),
            )));
        }
        // Open source under `state.lock` with `O_NOFOLLOW | O_NONBLOCK` + post-open fstat
        // regular-file check (supports backing up even corrupted/unopenable SQLite files safely).
        let mut src_opts = OpenOptions::new();
        src_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            src_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut src_file = src_opts.open(&src).map_err(|io_err| {
            StoreError::Io(std::io::Error::new(
                io_err.kind(),
                format!(
                    "repair backup failed: could not read {}: {io_err}",
                    src.display()
                ),
            ))
        })?;
        let src_meta = src_file.metadata().map_err(|io_err| {
            StoreError::Io(std::io::Error::new(
                io_err.kind(),
                format!(
                    "repair backup failed: could not stat {}: {io_err}",
                    src.display()
                ),
            ))
        })?;
        if !src_meta.is_file() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "repair backup failed: {} is not a regular file",
                    src.display()
                ),
            )));
        }

        let dst = backup_dir.join(filename);
        let mut dst_opts = OpenOptions::new();
        dst_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dst_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut dst_file = dst_opts.open(&dst).map_err(|e| {
            StoreError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "repair backup failed: could not create {}: {e}",
                    dst.display()
                ),
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dst_file
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    StoreError::Io(std::io::Error::new(
                        e.kind(),
                        format!(
                            "repair backup failed: could not set 0600 permissions on {}: {e}",
                            dst.display()
                        ),
                    ))
                })?;
        }
        std::io::copy(&mut src_file, &mut dst_file).map_err(|e| {
            StoreError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "repair backup failed: could not copy {} to {}: {e}",
                    src.display(),
                    dst.display()
                ),
            ))
        })?;
        dst_file.sync_all().map_err(|e| {
            StoreError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "repair backup failed: could not fsync {}: {e}",
                    dst.display()
                ),
            ))
        })?;
        backed_up_files.push(filename.to_owned());
    }

    sync_dir(&backup_dir)?;
    sync_dir(&backups_root)?;
    Ok((backup_dir, backed_up_files))
}

/// Inspect `state.db` and `events.jsonl` strictly read-only without acquiring `state.lock`
/// or modifying any file (`T109` / `R011`).
pub fn inspect_store_health_readonly(
    state_dir: impl AsRef<Path>,
) -> Result<StoreHealthInspection, StoreError> {
    let dir = state_dir.as_ref();
    crate::prd_store::validate_native_state_path(dir)?;
    let db_path = dir.join(STATE_DB_FILENAME);
    let events_path = dir.join(EVENTS_LOG_FILENAME);

    let db_exists = inspect_sqlite_files(&db_path)?;
    let events_exists = inspect_regular_file(&events_path)?;

    let db_schema_version = if db_exists {
        crate::schema::inspect_readonly_schema_version(&db_path).ok()
    } else {
        None
    };

    let mut ro_conn = None;
    let (db_head_seq, db_head_event_id) = if db_exists && db_schema_version == Some(SCHEMA_VERSION)
    {
        match crate::schema::open_readonly_connection(&db_path) {
            Ok(conn) => {
                let head_res: rusqlite::Result<Option<(u64, String)>> = conn
                    .query_row(
                        "SELECT seq, event_id FROM events_index ORDER BY seq DESC LIMIT 1",
                        [],
                        |row| {
                            let seq_i64: i64 = row.get(0)?;
                            let id: String = row.get(1)?;
                            let seq = u64::try_from(seq_i64).unwrap_or(0);
                            Ok((seq, id))
                        },
                    )
                    .optional();
                ro_conn = Some(conn);
                match head_res {
                    Ok(Some((seq, id))) => (Some(seq), Some(id)),
                    Ok(None) => (Some(0), None),
                    Err(_) => (None, None),
                }
            }
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    let mut log_valid_events = 0u64;
    let mut log_last_valid_seq = 0u64;
    let mut log_last_valid_event_id = None;
    let mut log_last_valid_timestamp = None;
    let mut log_tail_truncated = false;
    let mut log_tail_truncated_bytes = 0u64;
    let mut log_interior_error = None;

    if events_exists {
        match scan_and_verify_event_log(&events_path, ScanMode::InspectOnly) {
            Ok(scan) => {
                log_valid_events = scan.events.len() as u64;
                if let Some((_, last)) = scan.events.last() {
                    log_last_valid_seq = last.seq;
                    log_last_valid_event_id = Some(last.id.to_string());
                    log_last_valid_timestamp = Some(last.timestamp.to_string());
                }
                if scan.truncated_tail_bytes > 0 {
                    log_tail_truncated = true;
                    log_tail_truncated_bytes = scan.truncated_tail_bytes;
                }
            }
            Err(err) => {
                log_interior_error = Some(err.to_string());
            }
        }
    }

    let mut missing_events_count = None;
    let mut missing_events_start_seq = None;
    let mut missing_events_start_timestamp = None;
    let mut lagging_db_events_count = None;

    if log_interior_error.is_none()
        && let Some(db_seq) = db_head_seq
    {
        if db_seq > log_last_valid_seq {
            let start_seq = log_last_valid_seq.saturating_add(1);
            missing_events_count = Some(db_seq - log_last_valid_seq);
            missing_events_start_seq = Some(start_seq);
            if let Some(conn) = ro_conn.as_ref()
                && let Ok(start_i64) = i64::try_from(start_seq)
            {
                missing_events_start_timestamp = conn
                    .query_row(
                        "SELECT timestamp FROM events_index WHERE seq = ?1",
                        [start_i64],
                        |row| row.get::<_, String>(0),
                    )
                    .ok();
            }
        } else if log_last_valid_seq > db_seq {
            lagging_db_events_count = Some(log_last_valid_seq - db_seq);
        }
    }

    Ok(StoreHealthInspection {
        db_exists,
        db_schema_version,
        db_head_seq,
        db_head_event_id,
        events_exists,
        log_valid_events,
        log_last_valid_seq,
        log_last_valid_event_id,
        log_last_valid_timestamp,
        log_tail_truncated,
        log_tail_truncated_bytes,
        log_interior_error,
        missing_events_count,
        missing_events_start_seq,
        missing_events_start_timestamp,
        lagging_db_events_count,
    })
}

struct VerifiedLogScan {
    events: Vec<(usize, Event)>,
    quarantined_path: Option<PathBuf>,
    truncated_tail_bytes: u64,
}

enum ScanMode<'a> {
    Strict,
    CommittedPrefix {
        max_seq: u64,
    },
    InspectOnly,
    RecoverTruncatedTail {
        state_dir: &'a Path,
        lock: &'a SidecarLockGuard,
        now: Timestamp,
    },
}

/// Single shared full-log verifier used by strict replay (`read_and_verify_event_log`),
/// lock-free committed-prefix reads (`read_committed_events_on_conn`), read-only health
/// inspection (`inspect_store_health_readonly`), and under-lock crash recovery
/// (`ensure_store_recovered_locked`).
fn scan_and_verify_event_log(
    events_path: &Path,
    mode: ScanMode<'_>,
) -> Result<VerifiedLogScan, StoreError> {
    if !matches!(mode, ScanMode::Strict | ScanMode::CommittedPrefix { .. })
        && !inspect_regular_file(events_path)?
    {
        return Ok(VerifiedLogScan {
            events: Vec::new(),
            quarantined_path: None,
            truncated_tail_bytes: 0,
        });
    }
    let committed_max_seq = match mode {
        ScanMode::CommittedPrefix { max_seq } => Some(max_seq),
        _ => None,
    };
    if committed_max_seq == Some(0) {
        let _ = inspect_regular_file(events_path)?;
        return Ok(VerifiedLogScan {
            events: Vec::new(),
            quarantined_path: None,
            truncated_tail_bytes: 0,
        });
    }
    let (file, _) = open_regular_file(events_path, RegularOpenMode::ReadOnly)?;
    let file_len = file.metadata()?.len();
    if file_len == 0 {
        return Ok(VerifiedLogScan {
            events: Vec::new(),
            quarantined_path: None,
            truncated_tail_bytes: 0,
        });
    }

    let mut reader = BufReader::new(file);
    let mut events = Vec::new();
    let mut offset = 0u64;
    let mut last_valid_end = 0u64;
    let mut expected_seq = 1u64;
    let mut prev_id: Option<EventId> = None;
    let mut line_no = 0usize;
    let mut raw_buf = Vec::new();
    let mut needs_quarantine = false;
    let allow_tail_quarantine = matches!(
        mode,
        ScanMode::InspectOnly | ScanMode::RecoverTruncatedTail { .. }
    );

    let read_cap = u64::try_from(MAX_EVENT_LINE_BYTES.saturating_add(2)).unwrap_or(u64::MAX);
    loop {
        raw_buf.clear();
        let bytes_read = reader
            .by_ref()
            .take(read_cap)
            .read_until(b'\n', &mut raw_buf)?;
        if bytes_read == 0 {
            break;
        }
        line_no += 1;
        if raw_buf.len() > MAX_EVENT_LINE_BYTES.saturating_add(1) {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::LineEncoding,
                reason: format!(
                    "events.jsonl line {line_no} exceeds maximum size ({MAX_EVENT_LINE_BYTES} bytes)"
                ),
            });
        }
        let next_offset = offset.saturating_add(bytes_read as u64);
        let is_last_line = next_offset >= file_len;
        let ends_with_newline = raw_buf.ends_with(b"\n");

        if !ends_with_newline {
            if allow_tail_quarantine {
                needs_quarantine = true;
                break;
            }
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::UnterminatedLine,
                reason: "events.jsonl ends with an unterminated line (missing trailing newline)"
                    .to_owned(),
            });
        }

        let line_str = match std::str::from_utf8(&raw_buf) {
            Ok(s) => s.trim_end_matches(['\r', '\n']),
            Err(utf8_err) => {
                if allow_tail_quarantine && is_last_line {
                    needs_quarantine = true;
                    break;
                }
                return Err(StoreError::CorruptEventLog {
                    line: line_no,
                    kind: EventLogCorruptionKind::LineEncoding,
                    reason: format!("events.jsonl line {line_no} is not valid UTF-8: {utf8_err}"),
                });
            }
        };

        if line_str.trim().is_empty() {
            offset = next_offset;
            last_valid_end = next_offset;
            continue;
        }

        let event = match parse_event_line(line_str, line_no) {
            Ok(ev) => ev,
            Err(StoreError::CorruptEventLog {
                kind: EventLogCorruptionKind::MalformedJson,
                ..
            }) if allow_tail_quarantine
                && is_last_line
                && serde_json::from_str::<serde_json::Value>(line_str).is_err() =>
            {
                needs_quarantine = true;
                break;
            }
            Err(err) => return Err(err),
        };

        if event.seq != expected_seq {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::SequenceGap,
                reason: format!(
                    "non-monotonic sequence: expected {expected_seq}, got {}",
                    event.seq
                ),
            });
        }
        if event.parent_id != prev_id {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::BrokenHashChain,
                reason: format!(
                    "broken parent_id chain: expected {:?}, got {:?}",
                    prev_id, event.parent_id
                ),
            });
        }
        if expected_seq == 1 && !matches!(event.payload, EventPayload::ProjectInitialized(_)) {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::InvalidGenesis,
                reason: format!(
                    "event seq 1 must be project_initialized, got {}",
                    event.payload.action_name()
                ),
            });
        }
        if expected_seq > 1 && matches!(event.payload, EventPayload::ProjectInitialized(_)) {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::InvalidGenesis,
                reason: format!("duplicate project_initialized at seq {}", event.seq),
            });
        }
        let recomputed_id = Event::compute_id_from_stored_json(line_str).map_err(|e| {
            StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::EventIdMismatch,
                reason: format!("failed to recompute EventId: {e}"),
            }
        })?;
        if recomputed_id != event.id {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::EventIdMismatch,
                reason: format!(
                    "EventId digest mismatch at seq {}: expected {}, got {}",
                    event.seq, recomputed_id, event.id
                ),
            });
        }

        prev_id = Some(event.id.clone());
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::SequenceGap,
                reason: "event sequence overflow during replay".to_owned(),
            })?;
        let event_seq = event.seq;
        offset = next_offset;
        last_valid_end = next_offset;
        events.push((line_no, event));
        if committed_max_seq == Some(event_seq) {
            break;
        }
    }

    if !needs_quarantine {
        return Ok(VerifiedLogScan {
            events,
            quarantined_path: None,
            truncated_tail_bytes: 0,
        });
    }

    if last_valid_end == 0 || prev_id.is_none() {
        return Err(StoreError::CorruptEventLog {
            line: line_no,
            kind: EventLogCorruptionKind::UnterminatedLine,
            reason: "genesis line in events.jsonl is incomplete; refusing to empty event log"
                .to_owned(),
        });
    }

    if matches!(mode, ScanMode::InspectOnly) {
        return Ok(VerifiedLogScan {
            events,
            quarantined_path: None,
            truncated_tail_bytes: raw_buf.len() as u64,
        });
    }

    let ScanMode::RecoverTruncatedTail {
        state_dir,
        lock: _lock,
        now,
    } = mode
    else {
        return Err(StoreError::CorruptEventLog {
            line: line_no,
            kind: EventLogCorruptionKind::UnterminatedLine,
            reason: "events.jsonl ends with an unterminated line".to_owned(),
        });
    };

    // Close the read-only handle before persisting `raw_buf` directly to a timestamped 0600
    // quarantine file using `O_CREAT | O_EXCL | O_NOFOLLOW` and truncating `events.jsonl`.
    drop(reader);

    let ts_tag: String = now
        .to_string()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    const MAX_QUARANTINE_RETRIES: u32 = 1024;
    let mut chosen: Option<(String, PathBuf, File)> = None;
    for attempt in 0..MAX_QUARANTINE_RETRIES {
        let candidate_name = if attempt == 0 {
            format!("events.quarantine.{ts_tag}.jsonl")
        } else {
            format!("events.quarantine.{ts_tag}-{attempt}.jsonl")
        };
        let candidate_path = state_dir.join(&candidate_name);
        let mut q_opts = OpenOptions::new();
        q_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            q_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match q_opts.open(&candidate_path) {
            Ok(q_file) => {
                chosen = Some((candidate_name, candidate_path, q_file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(StoreError::Io(err)),
        }
    }
    let (quarantine_name, quarantine_path, mut q_file) = chosen.ok_or_else(|| {
        StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "exhausted {MAX_QUARANTINE_RETRIES} quarantine filename attempts in {}",
                state_dir.display()
            ),
        ))
    })?;
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            q_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        q_file.write_all(&raw_buf)?;
        q_file.sync_all()?;
    }
    drop(q_file);
    sync_dir(state_dir)?;

    let (rw_file, _) = open_regular_file(events_path, RegularOpenMode::ReadWriteOrCreate)?;
    rw_file.set_len(last_valid_end)?;
    rw_file.sync_all()?;

    record_store_notice_best_effort(
        state_dir,
        "event_log_tail_quarantined",
        format!(
            "Quarantined truncated final line ({} bytes) from events.jsonl into {quarantine_name}.",
            raw_buf.len()
        ),
        "anvil-rs doctor",
        now,
    );

    Ok(VerifiedLogScan {
        events,
        quarantined_path: Some(quarantine_path),
        truncated_tail_bytes: raw_buf.len() as u64,
    })
}

fn rebuild_projection_from_events_locked(
    state_dir: &Path,
    db_path: &Path,
    events: &[(usize, Event)],
    _lock: &SidecarLockGuard,
) -> Result<(Connection, u64), StoreError> {
    if events.is_empty() {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::EmptyLog,
            reason: "events.jsonl is empty; cannot rebuild SQLite projection".to_owned(),
        });
    }
    let staging_db = state_dir.join(format!(".state.db.recover.{}.tmp", std::process::id()));
    replay_events_into_staging_db(events, &staging_db)?;
    remove_wal_sidecars(db_path)?;
    fs::rename(&staging_db, db_path)?;
    sync_dir(state_dir)?;
    let conn = open_store_db(db_path, false)?;
    Ok((conn, events.len() as u64))
}

fn write_batch_or_truncate_with<F>(
    log_file: &mut File,
    prev_len: u64,
    writer: F,
) -> Result<(), StoreError>
where
    F: FnOnce(&mut File) -> std::io::Result<()>,
{
    if let Err(io_err) = writer(log_file) {
        if log_file.metadata().is_ok_and(|m| m.len() > prev_len) {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort event log partial-write truncation must not mask the original write IO error"
            )]
            let _ = log_file.set_len(prev_len);
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort event log rollback sync must not mask the original write IO error"
            )]
            let _ = log_file.sync_all();
        }
        return Err(StoreError::Io(io_err));
    }
    Ok(())
}

fn validate_safe_text_field(
    field: &str,
    value: &str,
    min_trimmed_len: usize,
    max_bytes: usize,
) -> Result<(), StoreError> {
    let trimmed = value.trim();
    if trimmed.len() < min_trimmed_len {
        return Err(StoreError::InvalidCheckResult {
            reason: format!("{field} must be non-empty"),
        });
    }
    if value.len() > max_bytes {
        return Err(StoreError::InvalidCheckResult {
            reason: format!("{field} exceeds {max_bytes} bytes"),
        });
    }
    if value
        .chars()
        .any(|c| c.is_control() || anvil_core::is_bidi_control(c))
    {
        return Err(StoreError::InvalidCheckResult {
            reason: format!("{field} cannot contain control or bidirectional characters"),
        });
    }
    if contains_disallowed_secret_input(value) {
        return Err(StoreError::InvalidCheckResult {
            reason: format!("{field} cannot contain secret literals"),
        });
    }
    Ok(())
}

fn validate_safe_multiline_text_field(
    field: &str,
    value: &str,
    max_bytes: usize,
    reject_secrets: bool,
) -> Result<(), StoreError> {
    if value.len() > max_bytes {
        return Err(StoreError::InvalidCheckResult {
            reason: format!("{field} exceeds {max_bytes} bytes"),
        });
    }
    if value.chars().any(|c| {
        anvil_core::is_bidi_control(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    }) {
        return Err(StoreError::InvalidCheckResult {
            reason: format!("{field} cannot contain control or bidirectional characters"),
        });
    }
    if reject_secrets && contains_disallowed_secret_input(value) {
        return Err(StoreError::InvalidCheckResult {
            reason: format!("{field} cannot contain secret literals"),
        });
    }
    Ok(())
}

fn validate_safe_oid(field: &str, raw: &str) -> Result<(), StoreError> {
    let trimmed = raw.trim();
    let valid = (trimmed.len() == 40 || trimmed.len() == 64)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && trimmed.bytes().any(|b| b != b'0');
    if !valid {
        return Err(StoreError::InvalidCheckResult {
            reason: format!("{field} must be a valid non-zero 40- or 64-character hex Git OID"),
        });
    }
    Ok(())
}

fn verify_pending_checks_not_cancelled(
    conn: &Connection,
    task_id: &TaskId,
    check_ids: &std::collections::BTreeSet<&str>,
) -> Result<(), StoreError> {
    if check_ids.is_empty() {
        return Ok(());
    }
    for row in projection::list_pending_checks(conn, Some(task_id))? {
        if check_ids.contains(row.check_id.as_str())
            && matches!(
                row.status,
                PendingCheckStatus::Cancelled | PendingCheckStatus::Superseded
            )
        {
            return Err(StoreError::Transition(
                TransitionError::EvidenceGateFailed {
                    reason: format!(
                        "pending check `{}` for task {task_id} is no longer active (status={:?})",
                        row.check_id, row.status
                    ),
                },
            ));
        }
    }
    Ok(())
}

fn validate_task_label_data(data: &TaskLabelRecordedData) -> Result<(), StoreError> {
    validate_safe_text_field("task label", &data.label, 1, 128)?;
    if let Some(ref commit) = data.commit_sha {
        validate_safe_oid("commit_sha", commit)?;
    }
    if let Some(ref detail) = data.detail {
        validate_safe_text_field("task label detail", detail, 0, 2048)?;
    }
    if let Some(ref old_cmd) = data.replaced_check_old {
        validate_safe_text_field("replaced_check_old", old_cmd, 0, MAX_COMMAND_BYTES)?;
    }
    if let Some(ref new_cmd) = data.replaced_check_new {
        validate_safe_text_field("replaced_check_new", new_cmd, 1, MAX_COMMAND_BYTES)?;
    }
    if let Some(ref rev_cmd) = data.review_command {
        validate_safe_text_field("review_command", rev_cmd, 0, 1024)?;
    }
    Ok(())
}

fn is_collect_only_command_text(cmd: &str) -> bool {
    if anvil_core::is_collect_only_test_command(cmd) {
        return true;
    }
    // Check unambiguous dry-run/list flags with basic shell-quote stripping; never reject `-n`
    // so `pytest -n auto` (pytest-xdist) remains valid (`R2-09`).
    for raw_token in cmd.split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&')) {
        let token = raw_token.trim_matches(|c| matches!(c, '\'' | '"'));
        if matches!(
            token.to_ascii_lowercase().as_str(),
            "--no-run" | "--list" | "--list-tests" | "--dry-run"
        ) {
            return true;
        }
    }
    false
}

fn latest_submitted_head_commit(evidence: &EvidenceBundle) -> Option<&str> {
    evidence.diff_proofs.iter().rev().find_map(|diff| {
        diff.head_commit
            .as_deref()
            .map(str::trim)
            .filter(|sha| !sha.is_empty())
    })
}

/// Compute the deterministic PRD prerequisite graph and topological build order
/// on an already-open SQLite connection (`R011`).
pub fn prd_prerequisite_graph_on_conn(
    conn: &Connection,
) -> Result<PrdPrerequisiteGraph, StoreError> {
    projection::compute_prd_prerequisite_graph(conn)
}

/// Read-only projection helper matching [`require_passing_local_check_results`] (`T108`).
///
/// Returns `Ok(true)` iff `task_id` has passing local `check_results` scoped to `claim_id` and
/// the latest submitted commit (from `evidence_submitted.commit_sha` or `diff_proofs.head_commit`,
/// falling back to the claim's most recent checked commit when absent).
pub fn task_has_passing_local_check_results_on_conn(
    conn: &Connection,
    task_id: &TaskId,
    claim_id: &ClaimId,
    contract: &VerificationContract,
) -> Result<bool, StoreError> {
    let submitted_evidence = projection::load_evidence_bundle(conn, task_id, claim_id)?;
    let submitted_commit = projection::load_latest_submitted_commit_sha(conn, task_id, claim_id)?;
    let target_commit = submitted_commit
        .as_deref()
        .or_else(|| latest_submitted_head_commit(&submitted_evidence));
    has_passing_local_check_results(conn, task_id, contract, claim_id, target_commit)
}

fn has_passing_local_check_results(
    conn: &Connection,
    task_id: &TaskId,
    contract: &VerificationContract,
    claim_id: &ClaimId,
    submitted_commit: Option<&str>,
) -> Result<bool, StoreError> {
    let all_results = projection::list_check_results(conn, Some(task_id))?;
    let claim_results: Vec<_> = all_results
        .into_iter()
        .filter(|r| r.claim_id.as_ref() == Some(claim_id))
        .collect();
    let required_cmds: Vec<&str> = contract
        .required_commands
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .collect();
    if required_cmds.is_empty() {
        let latest_outcome = if let Some(target_sha) = submitted_commit {
            claim_results
                .iter()
                .rev()
                .find(|r| r.commit_sha.as_deref() == Some(target_sha))
                .map(|r| r.outcome)
        } else {
            claim_results.last().map(|r| r.outcome)
        };
        return Ok(latest_outcome.is_some_and(|outcome| outcome.is_reusable_pass()));
    }
    let Some(target_commit) = (match submitted_commit {
        Some(target_sha) => Some(target_sha),
        None => claim_results
            .iter()
            .rev()
            .find_map(|r| r.commit_sha.as_deref()),
    }) else {
        return Ok(false);
    };
    let mut latest_for_commit: std::collections::BTreeMap<&str, anvil_core::CheckOutcomeKind> =
        std::collections::BTreeMap::new();
    for r in &claim_results {
        if r.commit_sha.as_deref() == Some(target_commit) {
            latest_for_commit.insert(r.command.trim(), r.outcome);
        }
    }
    Ok(required_cmds.iter().all(|cmd| {
        latest_for_commit
            .get(*cmd)
            .is_some_and(|outcome| outcome.is_reusable_pass())
    }))
}

/// Enforce `T108` criterion 2: old `evidence_bundles` / `verified_proofs` records (or stale
/// checks from an earlier claim or earlier commit) can NEVER authorize or complete an unchecked
/// commit lacking passing local `check_results` rows for the active claim and target commit.
fn require_passing_local_check_results(
    conn: &Connection,
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    submitted_commit: Option<&str>,
) -> Result<(), StoreError> {
    if !has_passing_local_check_results(
        conn,
        &ctx.task_id,
        &ctx.verification_contract,
        claim_id,
        submitted_commit,
    )? {
        let detail = match submitted_commit {
            Some(sha) => format!(
                "task {} has no passing local check results for commit {} on claim {}; legacy proof records do not authorize completion",
                ctx.task_id, sha, claim_id
            ),
            None => format!(
                "task {} has no commit where all required local checks passed for claim {}; legacy proof records do not authorize completion",
                ctx.task_id, claim_id
            ),
        };
        return Err(StoreError::Transition(
            TransitionError::EvidenceGateFailed { reason: detail },
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod batch_unit_tests {
    use super::*;
    use anvil_core::sha256_hex;

    #[test]
    fn write_batch_or_truncate_rolls_back_partial_uncommitted_lines() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Timestamp::parse_rfc3339_z("2026-12-08T10:00:00Z").unwrap();
        let actor = ActorId::new("human:lead").unwrap();
        let store = Store::init(
            dir.path(),
            ProjectId::new("trunc-test").unwrap(),
            "Truncation Test",
            actor.clone(),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let events_path = store.events_log_path();
        let initial_bytes = fs::read(&events_path).unwrap();
        let prev_len = u64::try_from(initial_bytes.len()).unwrap();

        let (mut log_file, _) =
            open_regular_file(&events_path, RegularOpenMode::AppendOrCreate).unwrap();
        let err = write_batch_or_truncate_with(&mut log_file, prev_len, |file| {
            file.write_all(b"{\"partial\":1}\n{\"truncated\":")?;
            Err(std::io::Error::other("simulated disk full mid-batch"))
        })
        .unwrap_err();
        assert!(matches!(err, StoreError::Io(_)));
        drop(log_file);

        // File must be truncated cleanly back to `prev_len` with exact original bytes and head parity!
        assert_eq!(fs::read(&events_path).unwrap(), initial_bytes);
        let (seq, _) = store.verify_head_parity().unwrap();
        assert_eq!(seq, 1);

        // Subsequent normal writes still succeed cleanly.
        store
            .create_prd(
                PrdId::new("PRD-001").unwrap(),
                "After Truncate",
                sha256_hex(b"after"),
                actor,
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        let (seq_after, _) = store.verify_head_parity().unwrap();
        assert_eq!(seq_after, 2);
    }

    #[test]
    fn append_and_project_batch_locked_rejects_duplicate_genesis_pre_log() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Timestamp::parse_rfc3339_z("2026-12-08T10:00:00Z").unwrap();
        let actor = ActorId::new("human:lead").unwrap();
        let store = Store::init(
            dir.path(),
            ProjectId::new("genesis-test").unwrap(),
            "Genesis Test",
            actor.clone(),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let prd_id = PrdId::new("PRD-001").unwrap();
        let initial_bytes = fs::read(store.events_log_path()).unwrap();

        let err = store
            .run_locked_mutation(&actor, "raw_batch", "*", t0, |lock, conn| {
                store.append_and_project_batch_locked(
                    lock,
                    conn,
                    actor.clone(),
                    t0.checked_add_secs(1).unwrap(),
                    vec![
                        EventPayload::PrdCreated(PrdCreatedData {
                            prd_id: prd_id.clone(),
                            title: "Valid First".to_owned(),
                            content_sha256: sha256_hex(b"prd"),
                        }),
                        EventPayload::ProjectInitialized(ProjectInitializedData {
                            project_id: ProjectId::new("genesis-test").unwrap(),
                            name: "Dup Genesis".to_owned(),
                            policy: EvidenceGatePolicy::default(),
                        }),
                    ],
                )
            })
            .unwrap_err();

        assert!(matches!(
            err,
            StoreError::CorruptEventLog {
                kind: EventLogCorruptionKind::InvalidGenesis,
                ..
            }
        ));
        assert_eq!(fs::read(store.events_log_path()).unwrap(), initial_bytes);
        assert!(store.list_prds().unwrap().is_empty());
        assert_eq!(store.verify_head_parity().unwrap().0, 1);
    }

    #[test]
    fn sidecar_lock_drop_unlocks_even_when_open_file_description_is_duplicated() {
        let dir = tempfile::tempdir().unwrap();
        let guard = acquire_sidecar_lock(dir.path()).unwrap();
        // Simulate a concurrent Unix `fork()` duplicating the open file description of
        // `state.lock` before `exec()` closes `O_CLOEXEC` descriptors.
        let inherited = guard._file.try_clone().unwrap();
        drop(guard);

        let probe = OpenOptions::new()
            .read(true)
            .open(dir.path().join(STATE_LOCK_FILENAME))
            .unwrap();
        probe
            .try_lock_shared()
            .expect("SidecarLockGuard::drop must explicitly unlock state.lock even if a duplicated descriptor outlives drop");
        probe.unlock().unwrap();
        drop(inherited);
    }
}
