//! External tracker synchronization projections (`beads` / `bd` interop and `github_issues`)
//! and read-only three-source reconciliation for Anvil State-RS (`F008`, `R024`, `A006`).
//!
//! # Architectural Boundaries
//! - Local `state.db` + hash-chained `events.jsonl` remains the sole authoritative source of
//!   task state and verification/acceptance proofs.
//! - Sync mappings, structured sync audit records, and manual-merge conflict artifacts persist
//!   under `<state_dir>/sync/` guarded by a dedicated sidecar `sync.lock`.
//! - No-op sync pulls emit zero `sync.pull.completed` audit events; deferred conflicts and
//!   `local_ahead` pulls emit `sync.pull.deferred` while preserving `local_ahead`, `remote_ahead`,
//!   or `conflict` state.
//! - Standalone crate boundary (`A006`): zero `reqwest`/`oauth2` dependencies, keeping
//!   `anvil-cli` completely decoupled from tracker sync code.

pub mod beads;
pub mod engine;
pub mod error;
pub mod github;
pub mod mapping_store;
pub mod process;
pub mod provider;
pub mod reconcile;

pub use beads::{
    BEADS_DISPLAY_NAME, BEADS_PROVIDER_ID, BdCliTransport, BeadsIssuePayload, BeadsIssueUpsert,
    BeadsProvider, BeadsTransport, MAX_LISTED_BEADS_ISSUES, RecordedBeadsTransport,
    map_beads_status, status_to_beads_status,
};
pub use engine::{
    BatchSyncReport, BatchTaskError, PullOutcome, PushOutcome, SyncEngine,
    check_local_proof_authority, is_immutable_local_status, is_proof_gated_status,
};
pub use error::SyncError;
pub use github::{
    GITHUB_ISSUES_DISPLAY_NAME, GITHUB_ISSUES_PROVIDER_ID, GhCliTransport, GitHubIssuePayload,
    GitHubIssueUpsert, GitHubIssuesProvider, GitHubIssuesTransport, MAX_LISTED_GITHUB_ISSUES,
    RecordedGitHubTransport, compose_anvil_body, extract_anvil_task_id, is_managed_status_label,
    label_to_status, parse_issue_number, status_to_issue_state, status_to_label,
    status_to_state_reason, strip_anvil_footer, validate_github_repo,
};
pub use mapping_store::{
    MAX_CONFLICT_ARTIFACT_BYTES, MAX_MAPPINGS_FILE_BYTES, MAX_SYNC_AUDIT_LINE_BYTES,
    MappingsDocument, SYNC_AUDIT_FILENAME, SYNC_CONFLICTS_DIRNAME, SYNC_DIRNAME,
    SYNC_LOCK_FILENAME, SYNC_MAPPINGS_FILENAME, SYNC_MAPPINGS_SCHEMA_VERSION, SyncMappingStore,
};
pub use process::{
    BASE_SAFE_ENV_VARS, CliCommandOutput, CliExecSpec, DEFAULT_CLI_TIMEOUT_SECS,
    MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES, MAX_CLI_TIMEOUT_SECS, format_cli_failure_detail,
    resolve_safe_executable, run_cli_command,
};
pub use provider::{
    ConflictResolutionStrategy, ExternalRef, ExternalTask, MAX_EXTERNAL_BODY_BYTES,
    MAX_EXTERNAL_DEPENDENCIES, MAX_EXTERNAL_ID_BYTES, MAX_EXTERNAL_TITLE_BYTES,
    MAX_EXTERNAL_URL_BYTES, MAX_OBSERVED_BODY_BYTES, MAX_PROVIDER_ID_BYTES, ProviderHealth,
    RecordedProviderOp, RecordedSyncProvider, SyncAuditAction, SyncAuditEntry, SyncMapping,
    SyncProvider, SyncState, compute_local_task_digest, compute_remote_task_digest,
    parse_task_status_str, redact_observed_body, redact_provider_metadata, sanitize_sync_text,
    validate_external_id, validate_external_url, validate_no_secrets, validate_provider_id,
};
pub use reconcile::{
    DEFAULT_DRIFT_THRESHOLD_DAYS, Discrepancy, DiscrepancyKind, DiscrepancySeverity,
    DiscrepancyTargetKind, ReconciliationConfig, ReconciliationEngine, ReconciliationReport,
};
