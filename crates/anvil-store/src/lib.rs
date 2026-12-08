//! Event-sourced storage engine for Anvil State-RS.
//!
//! Appends hash-chained canonical JSON events log-first to `events.jsonl`, synchronizes
//! cross-process mutations through a dedicated sidecar `state.lock` (`std::fs::File::lock`),
//! and projects into a clean v2 bundled SQLite WAL database via `BEGIN IMMEDIATE`.

pub mod error;
mod projection;
pub mod schema;
pub mod snapshot;
pub mod store;

pub use error::{EventLogCorruptionKind, StoreError};
pub use schema::{
    BUSY_TIMEOUT_MS, REQUIRED_TABLES, SCHEMA_V2_DDL, SCHEMA_VERSION, SchemaPragmas,
    inspect_pragmas, open_connection, verify_foreign_keys,
};
pub use snapshot::{
    BundleClaimView, BundleMemberView, BundleReviewVerdictView, BundleView, CanonicalStateDocument,
    CanonicalStateSnapshot, ClaimView, ConflictLockView, EventIndexView, EvidenceRecordView,
    PrdView, ProgressView, ProjectStatus, ReplayReport, SNAPSHOT_COVERED_TABLES, TaskView,
};
pub use store::{
    AUDIT_LOG_FILENAME, AuditKind, AuditRecord, ClaimTaskInput, CreateTaskInput,
    EVENTS_LOG_FILENAME, RecordProgressInput, RenewClaimInput, STATE_DB_FILENAME,
    STATE_LOCK_FILENAME, Store,
};
