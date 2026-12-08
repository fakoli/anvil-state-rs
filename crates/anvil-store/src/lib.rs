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

pub use error::StoreError;
pub use schema::{BUSY_TIMEOUT_MS, SCHEMA_V2_DDL, SCHEMA_VERSION};
pub use snapshot::{
    CanonicalStateDocument, CanonicalStateSnapshot, ClaimView, ConflictLockView,
    EvidenceRecordView, PrdView, ProgressView, ProjectStatus, ReplayReport, TaskView,
};
pub use store::{
    ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME, RecordProgressInput, RenewClaimInput,
    STATE_DB_FILENAME, STATE_LOCK_FILENAME, Store,
};
