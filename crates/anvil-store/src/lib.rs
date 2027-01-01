//! Event-sourced storage engine for Anvil State-RS.
//!
//! Appends hash-chained canonical JSON events log-first to `events.jsonl`, synchronizes
//! cross-process mutations through a dedicated sidecar `state.lock` (`std::fs::File::lock`),
//! and projects into a clean v2 bundled SQLite WAL database via `BEGIN IMMEDIATE`.

pub mod backend;
pub mod backup;
pub mod claims;
pub mod error;
pub mod prd_store;
mod projection;
pub mod read_pool;
pub mod schema;
pub mod snapshot;
pub mod store;
pub mod timeline;

/// Typed projection queries for callers managing a read-only SQLite transaction.
/// Each query uses the supplied connection and leaves the transaction open.
pub mod read_projection {
    pub use crate::projection::{
        list_blocking_claims, list_claims, list_prds, list_task_questions, list_tasks,
        list_tasks_for_prd, list_unanswered_questions, load_evidence_bundle, load_prd, load_status,
        load_task,
    };
}

pub use anvil_core::claim_paths_overlap;
pub use backend::{
    ClaimTx, ClaimTxOutcome, PrdStoreBackend, ProjectionQuery, ProjectionResult,
    SqliteStoreBackend, StoreBackend,
};
pub use backup::{
    BackupReport, RestoreReport, SNAPSHOT_DB_FILENAME, SNAPSHOT_EVENTS_FILENAME,
    SNAPSHOT_MANIFEST_FILENAME, SNAPSHOT_MANIFEST_SCHEMA_VERSION, SnapshotBackupManifest,
    restore_from_snapshot_backup, verify_snapshot_backup,
};
pub use claims::{
    AttestProgressInput, CONFLICT_GROUP_LOCK_PREFIX, ClaimAvailability, ClaimIdentity,
    ConflictHolderDiagnostics, ConflictKind, ForcedRelease, MAX_ATTESTATION_SUMMARY_BYTES,
    MAX_CLAIM_AGE_MULTIPLIER, MAX_CONFLICT_GROUP_BYTES, MAX_IDENTITY_FIELD_BYTES, RenewalOutcome,
    decode_conflict_group_lock, encode_conflict_group_lock, normalize_branch_name,
    normalize_conflict_group_id, normalize_unique_conflict_groups, validate_attestation_fields,
    validate_lease_window, verify_claim_discriminator,
};
pub use error::{EventLogCorruptionKind, PrdConflictDetails, PrdConflictKind, StoreError};
pub use prd_store::{
    ANVIL_RS_HOME_ENV, ANVIL_STATE_DIRNAME, ApprovedPrdRevision, DivergentLocalPolicy,
    LEGACY_ANVIL_STATE_DIRNAME, MANAGED_PRDS_DIRNAME, MAX_WORKSPACE_SLUG_BYTES,
    ParsedPrdSyncMetadata, PrdLineageView, PrdRevisionLineage, PrdSyncOutcome, PrdWriteBase,
    RecordEvidenceAttemptInput, VERIFIED_PRD_SOURCES_DIRNAME, VerifiedPrdSource,
    VerifiedPrdSourceOrigin, WorkspacePaths, canonicalize_repo_root, is_directory_ancestor,
    is_initialized_state_dir, is_system_directory_alias, local_rust_state_dir,
    path_has_legacy_dot_anvil_component, resolve_rust_home_dir, resolve_rust_home_dir_from_env,
    resolve_workspace_paths, resolve_workspace_paths_from_env,
    resolve_workspace_paths_in_rust_home, validate_direct_rust_state_dir, workspace_key_for_root,
};
pub use projection::{TaskLocalCheckMutation, checkout_overlaps, small_list_owner};
pub use read_pool::{DEFAULT_STORE_READ_POOL_SIZE, PooledReadOnlyStore, StoreReadPool};
pub use schema::{
    BUSY_TIMEOUT_MS, DERIVED_INDEX_TABLES, REQUIRED_TABLES, SCHEMA_V2_DDL, SCHEMA_VERSION,
    SchemaPragmas, inspect_pragmas, inspect_readonly_schema_version, open_connection,
    open_readonly_connection, verify_foreign_keys,
};
pub use snapshot::{
    CanonicalStateDocument, CanonicalStateSnapshot, CheckResultView, ClaimView,
    ClosingFindingTestView, ClosingFindingView, ClosingOwnerDecisionView, ClosingReviewAttemptView,
    ClosingReviewView, ConflictLockView, EventIndexView, EvidenceAttemptView, EvidenceRecordView,
    PendingCheckView, PrdEligibility, PrdPrerequisiteGraph, PrdRequirementStatus,
    PrdRequirementView, PrdRevisionView, PrdView, ProgressView, ProjectStatus, ReplayReport,
    SNAPSHOT_COVERED_TABLES, TaskLabelView, TaskLandingView, TaskQuestionView, TaskView,
    TimelineRefView, UNCHECKED_OVERLAP_WARNING, UnmetPrdPrerequisite,
};
pub use store::{
    AUDIT_LOG_FILENAME, AnswerTaskQuestionInput, AnswerTaskQuestionOutcome,
    AnswerTaskQuestionResult, AskTaskQuestionInput, AskTaskQuestionOutcome, AskTaskQuestionResult,
    AuditKind, AuditRecord, BatchMutation, ClaimPreparation, ClaimTaskInput, CreateTaskInput,
    EVENTS_LOG_FILENAME, ExpectedPrdRevision, MAX_TASK_ACCEPTANCE_CRITERIA,
    MAX_TASK_CONFLICT_FILES, MAX_TASK_CRITERION_BYTES, MAX_TASK_DESCRIPTION_BYTES,
    MAX_TASK_REVISION_NOTE_BYTES, ReadOnlyStore, RecordProgressInput, RenewClaimInput,
    ReopenClaimInput, RepairReport, ReplayEquivalenceReport, ReviseTaskInput, STATE_DB_FILENAME,
    STATE_LOCK_FILENAME, ScopedAttemptSummary, Store, StoreHealthInspection, TransitionTaskInput,
    inspect_store_health_readonly, prd_prerequisite_graph_on_conn,
    task_has_passing_local_check_results_on_conn,
};
pub use timeline::{
    TimelineCursorErrorKind, TimelinePage, TimelinePageOutput, TimelinePageQuery, TimelinePosition,
    TimelineRangeQuery, TimelineRangeResult, TimelineRangeStopReason, TimelineReadError,
    TimelineReadTelemetry, TimelineScopeFilter, TimelineSnapshotAnchor, TimelineUnavailableReason,
    map_store_error_to_unavailable, read_timeline_page_readonly,
    read_timeline_page_readonly_with_timeout, read_timeline_range_readonly,
    read_timeline_range_readonly_with_timeout,
};
