//! Event-sourced storage engine for Anvil State-RS.
//!
//! Appends hash-chained canonical JSON events log-first to `events.jsonl`, synchronizes
//! cross-process mutations through a dedicated sidecar `state.lock` (`std::fs::File::lock`),
//! and projects into a clean v2 bundled SQLite WAL database via `BEGIN IMMEDIATE`.

pub mod backup;
pub mod bundles;
pub mod claims;
pub mod error;
pub mod prd_store;
mod projection;
pub mod schema;
pub mod snapshot;
pub mod store;

pub use backup::{
    BackupReport, RestoreReport, SNAPSHOT_DB_FILENAME, SNAPSHOT_EVENTS_FILENAME,
    SNAPSHOT_MANIFEST_FILENAME, SNAPSHOT_MANIFEST_SCHEMA_VERSION, SnapshotBackupManifest,
    restore_from_snapshot_backup, verify_snapshot_backup,
};
pub use bundles::{
    BundleCheckpointInput, BundleDetailView, BundleGraphAnalysis, BundleMemberDetail,
    BundleProgressInput, BundleReconcileInput, BundleReconcileOutcome, BundleReviewGateEvaluation,
    ClaimBundleInput, CompleteBundleInput, CreateBundleInput, FinalizeBundleReviewInput,
    MAX_BUNDLE_ID_BYTES, MAX_BUNDLE_INDEPENDENT_REVIEWERS, MAX_BUNDLE_LABEL_BYTES,
    MAX_BUNDLE_NOTE_BYTES, MAX_BUNDLE_PR_URL_BYTES, MAX_BUNDLE_REVIEW_ROUNDS,
    MAX_BUNDLE_SERIAL_STAGES, MAX_BUNDLE_TASKS, RecordBundleReviewInput, ReleaseBundleClaimInput,
    RenewBundleClaimInput, SupersedeBundleInput, WithdrawBundleInput, analyze_bundle_graph,
    evaluate_bundle_review_gate, validate_bundle_id, validate_review_policy,
};
pub use claims::{
    AttestProgressInput, CONFLICT_GROUP_LOCK_PREFIX, ClaimIdentity, ConflictHolderDiagnostics,
    ConflictKind, MAX_ATTESTATION_SUMMARY_BYTES, MAX_CLAIM_AGE_MULTIPLIER,
    MAX_CONFLICT_GROUP_BYTES, MAX_IDENTITY_FIELD_BYTES, RenewalOutcome, decode_conflict_group_lock,
    encode_conflict_group_lock, normalize_branch_name, normalize_conflict_group_id,
    normalize_unique_conflict_groups, validate_lease_window,
};
pub use error::{EventLogCorruptionKind, StoreError};
pub use prd_store::{
    ANVIL_RS_HOME_ENV, ANVIL_STATE_DIRNAME, LEGACY_ANVIL_STATE_DIRNAME, MANAGED_PRDS_DIRNAME,
    MAX_WORKSPACE_SLUG_BYTES, ParsedPrdSyncMetadata, PrdLineageView, PrdRevisionLineage,
    PrdSyncOutcome, RecordEvidenceAttemptInput, WorkspacePaths, canonicalize_repo_root,
    is_directory_ancestor, is_initialized_state_dir, is_system_directory_alias,
    local_rust_state_dir, path_has_legacy_dot_anvil_component, resolve_rust_home_dir,
    resolve_rust_home_dir_from_env, resolve_workspace_paths, resolve_workspace_paths_from_env,
    resolve_workspace_paths_in_rust_home, validate_direct_rust_state_dir, workspace_key_for_root,
};
pub use schema::{
    BUSY_TIMEOUT_MS, REQUIRED_TABLES, SCHEMA_V2_DDL, SCHEMA_VERSION, SchemaPragmas,
    inspect_pragmas, inspect_readonly_schema_version, open_connection, open_readonly_connection,
    verify_foreign_keys,
};
pub use snapshot::{
    BundleClaimView, BundleMemberView, BundleReviewVerdictView, BundleView, CanonicalStateDocument,
    CanonicalStateSnapshot, ClaimView, ConflictLockView, EventIndexView, EvidenceAttemptView,
    EvidenceRecordView, PrdRequirementStatus, PrdRequirementView, PrdRevisionView, PrdView,
    ProgressView, ProjectStatus, ReplayReport, SNAPSHOT_COVERED_TABLES, TaskView,
};
pub use store::{
    AUDIT_LOG_FILENAME, AuditKind, AuditRecord, BatchMutation, ClaimTaskInput, CreateTaskInput,
    EVENTS_LOG_FILENAME, MAX_TASK_ACCEPTANCE_CRITERIA, MAX_TASK_CONFLICT_FILES,
    MAX_TASK_CRITERION_BYTES, MAX_TASK_DESCRIPTION_BYTES, MAX_TASK_REVISION_NOTE_BYTES,
    ReadOnlyStore, RecordProgressInput, RenewClaimInput, ReplayEquivalenceReport, ReviseTaskInput,
    STATE_DB_FILENAME, STATE_LOCK_FILENAME, Store, TransitionTaskInput,
};
