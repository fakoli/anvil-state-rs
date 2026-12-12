//! Explicit one-way import inventory, read-only preview, and staged configuration
//! transformation (`anvil-rs import --source`, `v0.4 R008`, `R009`, `T007`, `T017`).
//!
//! Safety & isolation invariants:
//! - **Preview by default with zero writes:** Preview mode never creates directories, opens SQLite
//!   connections (zero `-shm`/`-wal` side effects), modifies legacy sources, or mutates Rust targets.
//! - **Staged config apply (`T017`) with project apply gated until `T018`–`T020`:** Configuration
//!   conversion (`--config-only --apply` or direct config file sources with `--apply`) validates
//!   every selected config in memory, rejects ambiguity/secrets/conflicts before touching disk,
//!   writes `0600` symlink-safe separate Rust files (`config.yaml`, `web-settings.yaml`,
//!   `serve-catalog.json`), backs up replaced destinations on `--replace`, and is an idempotent
//!   no-op when run twice on identical input.
//! - **Explicit source scope only:** Only explicitly selected `--source` paths and registered entries
//!   inside a selected home (`web/workspaces.json`, `web/config.json`, `serve-catalog.json`,
//!   `workspaces/<entry>`) are inspected; unrelated directories are never scanned.
//! - **Zero configuration content disclosure:** Configuration files (`config.yaml`, `web-settings.yaml`,
//!   `web/config.json`, `serve-catalog.json`) are classified by pinned schema only; raw contents,
//!   parsed values, and secrets are never printed or returned in JSON. Sensitive files (`keys/`,
//!   `.env*`, `*.pem`, account/auth state) are recorded as excluded without reading or copying them.
//! - **Canonical linked-worktree deduplication:** Multiple checkouts or linked Git worktrees of the
//!   same repository collapse into a single canonical project entry.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anvil_core::{
    ActorId, ClosureResolution, ConfigLayer, ConfigLoadOptions, Event, EvidenceGatePolicy,
    MAX_CONFIG_BYTES, MAX_PRD_BYTES, MAX_TITLE_BYTES, PrdId, PrdStatus, ProjectId, StateLayout,
    TaskId, TaskPriority, TaskStatus, Timestamp, VerificationContract, YamlLimits,
    contains_secret_literal, load_config, normalize_conflict_path, parse_bounded_yaml_default,
    parse_prd, redact_json_value, redact_text, sha256_hex,
};
use anvil_mcp::serve_catalog::{
    CatalogRemoteHostEntry, CatalogWorkspaceEntry, CatalogWorkspaceSource,
    MAX_ALLOWED_HTTPS_ORIGINS, MAX_MERGED_WORKSPACES, MAX_REMOTE_HOSTS, SERVE_CATALOG_FILENAME,
    SERVE_CATALOG_SCHEMA_V2, ServeCatalogFile, acquire_serve_catalog_lock, load_serve_catalog,
    repository_id_for_root, save_serve_catalog, validate_https_origin, validate_remote_host_id,
    validate_remote_host_url, validate_serve_catalog, validate_workspace_label,
};
use anvil_server::settings::{
    StoredGlobalSettings, WEB_SETTINGS_FILENAME, ensure_no_symlink_target, load_global_settings,
    reject_secret_or_control, save_global_settings,
};
use anvil_store::{
    ANVIL_RS_HOME_ENV, ANVIL_STATE_DIRNAME, CreateTaskInput, EVENTS_LOG_FILENAME,
    LEGACY_ANVIL_STATE_DIRNAME, MANAGED_PRDS_DIRNAME, ParsedPrdSyncMetadata, ReadOnlyStore,
    SCHEMA_VERSION, SNAPSHOT_DB_FILENAME, SNAPSHOT_EVENTS_FILENAME, SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION, STATE_DB_FILENAME, STATE_LOCK_FILENAME, Store, StoreError,
    canonicalize_repo_root, normalize_conflict_group_id,
    prd_store::{
        SourceClaimPreviewStatus, inspect_python_v28_claims_immutable,
        inspect_rust_events_claims_in_memory, read_python_v28_snapshot_readonly,
    },
    resolve_rust_home_dir_from_env, resolve_workspace_paths_in_rust_home,
    restore_from_snapshot_backup,
    snapshot::{ActiveClaimBlocker, ActiveClaimBlockerKind},
    validate_direct_rust_state_dir, verify_snapshot_backup, workspace_key_for_root,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::commands::{CommandOutput, LayoutArg};
use crate::workspace::{
    CliError, GlobalOpts, normalize_prd_input, resolve_actor, resolve_cli_rust_home_dir,
};

static CONFIG_WRITE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Pinned supported Python Anvil SQLite `PRAGMA user_version` (`anvil 0.6.38`).
pub const PINNED_PYTHON_SCHEMA_VERSION: u32 = 28;
/// Pinned Python Web workspaces registry `schema_id`.
pub const PINNED_WEB_WORKSPACES_SCHEMA_ID: &str = "anvil.web.workspaces.v1";
/// Pinned Python Web config `schema_id`.
pub const PINNED_WEB_CONFIG_SCHEMA_ID: &str = "anvil.web.config.v1";
/// Pinned legacy workspace-owner marker filename.
pub const WORKSPACE_OWNER_MARKER_FILENAME: &str = "workspace-owner.json";
/// Canonical manifest written inside an unactivated staging directory (`T018`).
pub const STAGE_MANIFEST_FILENAME: &str = "stage-manifest.json";
/// Pinned schema version for `stage-manifest.json`.
pub const STAGE_MANIFEST_VERSION: u32 = 1;
/// Subdirectory inside a staged Rust state directory holding import provenance & attributed history (`T019`).
pub const IMPORT_PROVENANCE_DIRNAME: &str = "import-provenance";
/// Persistent import receipt written inside an activated Rust state directory (`T020`).
pub const IMPORT_RECEIPT_FILENAME: &str = "import-receipt.json";
/// Pinned schema version for `import-receipt.json`.
pub const IMPORT_RECEIPT_VERSION: u32 = 1;
/// Manifest written inside a verified destination replacement backup directory (`T020`).
pub const BACKUP_MANIFEST_FILENAME: &str = "backup-manifest.json";
/// Pinned schema version for replacement transaction journals.
pub const IMPORT_TXN_VERSION: u32 = 1;

const MAX_OWNER_MARKER_BYTES: usize = 4 * 1024;
const MAX_WEB_JSON_BYTES: usize = 64 * 1024;
const MAX_SERVE_CATALOG_BYTES: usize = 1024 * 1024;
const MAX_EVENT_LINE_PROBE_BYTES: usize = 64 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_STAGED_EVENTS_BYTES: usize = 64 * 1024 * 1024;
const MAX_STAGED_DB_BYTES: usize = 256 * 1024 * 1024;
const MAX_STAGED_ARTIFACTS: usize = 128;
const MAX_ACTIVE_CLAIM_BLOCKERS_REPORTED: usize = 32;
const MAX_INVENTORY_ENTRIES: usize = 512;
const MAX_PRDS_PER_PROJECT: usize = 256;
const MAX_DIAGNOSTICS: usize = 128;
const MAX_DIAGNOSTIC_MSG_BYTES: usize = 512;

/// Long help text documenting selection, mapping, staging, apply, and replacement for `anvil-rs import --help`.
pub const IMPORT_LONG_ABOUT: &str = "Explicit one-way importer from legacy `.anvil` homes, project-local `.anvil` states, native Rust snapshot backups, configuration files, or standalone PRD Markdown files into isolated Rust `.anvil-rs` state.\n\n\
SELECTION:\n\
  Pass one or more `--source <PATH>` targets (legacy home directory such as `~/.anvil` or `/host-anvil`, repository root, direct `.anvil` state directory, snapshot backup directory, configuration file such as `config.yaml`/`web-settings.yaml`/`web/config.json`/`serve-catalog.json`, or standalone `.md` PRD file). Use `--project <FILTER>` to narrow a home inventory to selected workspace keys, project IDs, or repository paths, `--prd <ID>` to scope PRDs, and `--config-only` to limit selection to configuration files. Unrelated directories are never scanned.\n\n\
MAPPING:\n\
  Use `--map-path <FROM=TO>` to remap host repository path prefixes recorded in a legacy home (for example `/host/repos=/workspaces`) onto mounted paths, `--target-root <DIR>` for standalone PRDs or unmapped state directories, and `--layout <home|local>` to target `$ANVIL_RS_HOME/workspaces/<key>/.anvil-rs` or `<repo>/.anvil-rs`. Linked Git worktrees collapse into their canonical main repository project.\n\n\
STAGING, APPLY & REPLACEMENT:\n\
  Preview is the default and writes zero files to source or destination paths, reporting active source claim blockers and every existing PRD/artifact that `--replace` would remove. Pass `--stage` (optionally with `--stage-dir <DIR>`) to verify and stage supported Python Anvil v28 snapshots, prior native Rust `.anvil` state, native Rust snapshot backups, or standalone `.md` PRDs into an unactivated Rust staging directory. Pass `--apply` to stage, validate, and activate selected projects, standalone PRDs, and configurations into isolated `.anvil-rs` state with a persistent `import-receipt.json` and automatic crash recovery. Existing Rust destinations are protected by default (identical completed imports whose destination still matches its recorded imported revision return an idempotent no-op; subsequent Rust changes or changed sources refuse without `--replace`). Pass `--replace --apply` (optionally with `--expected-revision <REV>`) to verify destination quiescence (excluding active writers/claims), create a verified unit backup, and atomically replace the destination without merging event histories or modifying source state.";

/// Explicit one-way importer CLI arguments (`anvil-rs import --source ...`).
#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Explicit source path(s) to inventory/preview: legacy home dir (e.g. `~/.anvil` or `/host-anvil`),
    /// repository root, direct `.anvil` state dir, native snapshot backup dir, config file, or standalone PRD `.md` file.
    #[arg(long = "source", value_name = "PATH", required = true)]
    pub sources: Vec<PathBuf>,

    /// Optional project filter(s) selecting specific workspace keys, project IDs, or repo paths from a home source.
    #[arg(long = "project", value_name = "FILTER")]
    pub projects: Vec<String>,

    /// Explicit path prefix remapping (`FROM=TO`, e.g. `/host/repos=/workspaces`) for host-to-container repository identity mapping.
    #[arg(long = "map-path", value_name = "FROM=TO")]
    pub map_paths: Vec<String>,

    /// Explicit target repository root when importing a standalone PRD or an unmapped direct state directory.
    #[arg(long = "target-root", value_name = "DIR")]
    pub target_root: Option<PathBuf>,

    /// Target Rust state layout (`home` for `$ANVIL_RS_HOME/workspaces/<key>/.anvil-rs`, `local` for `<repo>/.anvil-rs`).
    #[arg(long, value_enum, default_value_t = LayoutArg::Home)]
    pub layout: LayoutArg,

    /// Limit import preview/apply strictly to selected CLI and Web configuration files.
    #[arg(long)]
    pub config_only: bool,

    /// Stage supported Python v28 snapshots, native Rust state, snapshot backups, or standalone PRDs into an unactivated Rust staging directory without touching legacy state or the final destination.
    #[arg(long)]
    pub stage: bool,

    /// Optional explicit unactivated staging directory path (requires `--stage`; must not overlap source or destination).
    #[arg(long = "stage-dir", value_name = "DIR")]
    pub stage_dir: Option<PathBuf>,

    /// Explicitly stage, verify, and activate selected projects, standalone PRDs, or configurations into isolated Rust state (preview is default).
    #[arg(long)]
    pub apply: bool,

    /// Explicitly preview or request recoverable unit replacement of an existing Rust destination (never overwrites without `--replace --apply`).
    #[arg(long)]
    pub replace: bool,

    /// Optional expected destination revision (`state_sha256`, `events_sha256`, `last_event_id`, `last_event_seq`, or `<seq>:<state_sha256>`) checked before `--replace --apply`.
    #[arg(long = "expected-revision", value_name = "REV")]
    pub expected_revision: Option<String>,
}

#[derive(Debug, Clone)]
struct PathMappingRule {
    from: PathBuf,
    to: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DiagnosticSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize)]
struct ImportDiagnostic {
    severity: DiagnosticSeverity,
    code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SourceKind {
    LegacyHome,
    ProjectRepo,
    StateDir,
    SnapshotBackup,
    ConfigFile,
    StandalonePrd,
    Missing,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PinnedFormat {
    PythonAnvilV28,
    RustV2State,
    RustSnapshotBackupV1,
    StandalonePrdMarkdownV1,
    Ambiguous,
    Unsupported,
    Corrupt,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MappingStatus {
    Mapped,
    Unchanged,
    Conflict,
    ReplacePreview,
    Ambiguous,
    Unsupported,
    Missing,
    Blocked,
}

#[derive(Debug, Clone, Serialize)]
struct SourceInspectionEntry {
    source_path: String,
    source_kind: SourceKind,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct TargetRevisionSnapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    state_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    events_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_event_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_receipt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_source_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct TargetConflictInfo {
    kind: &'static str,
    replace_requested: bool,
    existing_entries: Vec<String>,
    existing_prds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    existing_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    removed_on_replace: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_revision: Option<TargetRevisionSnapshot>,
    remediation: String,
}

#[derive(Debug, Clone, Serialize)]
struct ProjectMappingEntry {
    project_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mapped_from_repo_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    linked_worktree_sources: Vec<String>,
    source_origins: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_state_dir: Option<String>,
    detected_format: PinnedFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    detected_sqlite_user_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    discovered_prds: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_workspace_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_state_dir: Option<String>,
    target_exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    conflict: Option<TargetConflictInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    active_claim_blockers: Vec<ActiveClaimBlocker>,
    status: MappingStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct StandalonePrdMappingEntry {
    source_path: String,
    prd_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    requirement_count: usize,
    task_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_sha256: Option<String>,
    detected_format: PinnedFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_state_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_managed_prd_path: Option<String>,
    target_exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    conflict: Option<TargetConflictInfo>,
    status: MappingStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ConfigClassification {
    RustCliConfigYaml,
    RustWebSettingsYaml,
    LegacyWebConfigJsonV1,
    RustServeCatalogV1,
    RustServeCatalogV2,
    AmbiguousConfigYaml,
    AmbiguousMixedConfigYaml,
    UnsupportedConfigFormat,
    MalformedConfig,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigInventoryEntry {
    source_path: String,
    scope: &'static str,
    classification: ConfigClassification,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_path: Option<String>,
    target_exists: bool,
    contains_secret_indicator: bool,
    contents_displayed: bool,
    status: MappingStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ExcludedSensitiveEntry {
    source_path: String,
    reason: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct UnsupportedOrMissingItem {
    source_path: String,
    category: &'static str,
    code: &'static str,
    message: String,
}

#[derive(Debug, Clone)]
struct HomeRegistryRecord {
    origin: &'static str,
    repo_root_raw: PathBuf,
    state_dir_hint: Option<PathBuf>,
    project_id: Option<String>,
    label: Option<String>,
}

#[derive(Debug, Clone)]
struct StateDirProbe {
    format: PinnedFormat,
    sqlite_user_version: Option<u32>,
    prds: Vec<String>,
    diagnostics: Vec<(DiagnosticSeverity, &'static str, String)>,
}

#[derive(Debug, Deserialize)]
struct LegacyWorkspaceOwnerMarker {
    version: u32,
    canonical_root: String,
}

#[derive(Debug, Deserialize)]
struct LegacyWebWorkspacesDoc {
    schema_id: String,
    #[serde(default)]
    repositories: Vec<LegacyWebWorkspaceEntry>,
}

#[derive(Debug, Deserialize)]
struct LegacyWebWorkspaceEntry {
    #[serde(default)]
    label: Option<String>,
    root: String,
    #[serde(default)]
    project_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct RemappedReferenceEntry {
    source_path: String,
    field: String,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_path: Option<String>,
    note: String,
}

#[derive(Debug, Clone, Serialize)]
struct SecretReferenceEntry {
    source_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_path: Option<String>,
    field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    env_var: Option<String>,
    resolved: bool,
    action_required: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StagedConfigPayload {
    CliYaml {
        layer: Box<ConfigLayer>,
        rendered_yaml: String,
    },
    WebSettingsYaml {
        settings: Box<StoredGlobalSettings>,
    },
    ServeCatalogJson {
        catalog: Box<ServeCatalogFile>,
    },
}

#[derive(Debug, Clone)]
struct StagedConfigTarget {
    source_paths: Vec<String>,
    source_sha256s: Vec<String>,
    scope: &'static str,
    classification: ConfigClassification,
    dest_path: PathBuf,
    payload: StagedConfigPayload,
    target_exists: bool,
    no_op: bool,
    conflicting_sources: bool,
}

#[derive(Debug, Clone, Serialize)]
struct AppliedConfigOutcome {
    destination_path: String,
    classification: ConfigClassification,
    source_paths: Vec<String>,
    source_sha256s: Vec<String>,
    outcome: &'static str,
    wrote: bool,
    no_op: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LegacyWebRemoteHost {
    id: String,
    label: String,
    base_url: String,
}

#[derive(Debug, Deserialize)]
struct LegacyWebConfigDoc {
    schema_id: String,
    #[serde(default)]
    repositories: Vec<LegacyWebWorkspaceEntry>,
    #[serde(default)]
    allowed_https_origins: Vec<String>,
    #[serde(default)]
    remote_hosts: Vec<LegacyWebRemoteHost>,
    #[serde(default)]
    port: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct LegacyServeCatalogDoc {
    schema_version: u32,
    #[serde(default)]
    repositories: Vec<LegacyServeCatalogEntry>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    allowed_https_origins: Vec<String>,
    #[serde(default)]
    remote_hosts: Vec<CatalogRemoteHostEntry>,
}

#[derive(Debug, Deserialize)]
struct LegacyServeCatalogEntry {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    repo_root: String,
    #[serde(default)]
    state_dir: Option<String>,
    #[serde(default)]
    source: CatalogWorkspaceSource,
    #[serde(default)]
    opened_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BackupManifestProbe {
    manifest_version: u32,
    schema_version: u32,
}

#[derive(Debug, Clone)]
struct StagedProjectCandidate {
    project_key: String,
    source_state_dir: PathBuf,
    target_workspace_key: Option<String>,
    target_state_dir: Option<PathBuf>,
    detected_format: PinnedFormat,
    target_exists: bool,
    status: MappingStatus,
    blocked_only_by_claims: bool,
}

#[derive(Debug, Clone)]
struct StagedPrdCandidate {
    source_path: PathBuf,
    prd_id: String,
    source_sha256: String,
    target_workspace_key: Option<String>,
    target_state_dir: Option<PathBuf>,
    target_exists: bool,
    status: MappingStatus,
}

#[derive(Debug, Clone, Serialize)]
struct StagedPrdDigestRecord {
    prd_id: String,
    title: String,
    revision: u64,
    source_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    staged_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    material_sha256: Option<String>,
    source_file_staged: bool,
    digest_matched: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ImportIdMappingRecord {
    kind: &'static str,
    source_id: String,
    target_id: String,
    changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ConversionOutcomeEntry {
    category: &'static str,
    entity_kind: &'static str,
    source_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_id: Option<String>,
    code: &'static str,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct StagedArtifactRecord {
    source_rel_path: String,
    staged_rel_path: String,
    source_sha256: String,
    staged_sha256: String,
    digest_matched: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ConversionReportSummary {
    mapped_count: usize,
    historical_count: usize,
    archived_count: usize,
    unsupported_count: usize,
    missing_count: usize,
    artifacts_count: usize,
    changed_id_count: usize,
}

#[derive(Debug, Clone, Serialize)]
struct ConversionReport {
    source_format: &'static str,
    foreign_sqlite_installed_as_native: bool,
    foreign_events_installed_as_native: bool,
    activation_blocked: bool,
    mapped: Vec<ConversionOutcomeEntry>,
    historical: Vec<ConversionOutcomeEntry>,
    archived: Vec<ConversionOutcomeEntry>,
    unsupported: Vec<ConversionOutcomeEntry>,
    missing: Vec<ConversionOutcomeEntry>,
    artifacts: Vec<StagedArtifactRecord>,
    config_staged: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_source_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_staged_sha256: Option<String>,
    summary: ConversionReportSummary,
}

#[derive(Debug, Clone, Serialize)]
struct StagedStateOutcome {
    item_id: String,
    source_kind: SourceKind,
    detected_format: PinnedFormat,
    source_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_workspace_key: Option<String>,
    target_state_dir: String,
    target_exists: bool,
    requires_replace_on_apply: bool,
    staged_state_dir: String,
    project_id: String,
    events_count: u64,
    last_event_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_event_id: Option<String>,
    events_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_events_sha256: Option<String>,
    events_digest_matched: bool,
    state_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_state_sha256: Option<String>,
    state_digest_matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_db_sha256: Option<String>,
    foreign_sqlite_installed_as_native: bool,
    foreign_events_installed_as_native: bool,
    active_claim_count: usize,
    conflict_lock_count: usize,
    prds: Vec<StagedPrdDigestRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    id_mappings: Vec<ImportIdMappingRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conversion_report: Option<ConversionReport>,
}

#[derive(Debug, Clone, Serialize)]
struct StageManifestDocument {
    stage_version: u32,
    stage_id: String,
    staged_at: String,
    activated: bool,
    layout: StateLayout,
    active_claim_count: usize,
    conflict_lock_count: usize,
    items: Vec<StagedStateOutcome>,
}

struct PreviewCollector {
    layout: StateLayout,
    rust_home: Option<PathBuf>,
    direct_state_dir: Option<PathBuf>,
    target_root: Option<PathBuf>,
    prd_filter: Option<String>,
    project_filters: Vec<String>,
    map_rules: Vec<PathMappingRule>,
    config_only: bool,
    replace_requested: bool,
    sources: Vec<SourceInspectionEntry>,
    /// Keyed by canonical grouping identity (`repo:<canon>` or `unmapped:<path>`).
    projects: BTreeMap<String, ProjectMappingEntry>,
    staged_project_candidates: BTreeMap<String, StagedProjectCandidate>,
    standalone_prds: Vec<StandalonePrdMappingEntry>,
    staged_prd_candidates: Vec<StagedPrdCandidate>,
    configs: Vec<ConfigInventoryEntry>,
    staged_configs: BTreeMap<PathBuf, StagedConfigTarget>,
    remapped_references: Vec<RemappedReferenceEntry>,
    secret_references: Vec<SecretReferenceEntry>,
    config_blocking_errors: Vec<String>,
    direct_sensitive_selected: bool,
    excluded_sensitive: Vec<ExcludedSensitiveEntry>,
    unsupported_items: Vec<UnsupportedOrMissingItem>,
    missing_items: Vec<UnsupportedOrMissingItem>,
    diagnostics: Vec<ImportDiagnostic>,
    diagnostics_truncated: bool,
    deduplicated_worktrees: usize,
}

impl PreviewCollector {
    fn push_diagnostic(
        &mut self,
        severity: DiagnosticSeverity,
        code: impl Into<String>,
        source: Option<&Path>,
        target: Option<&Path>,
        message: impl AsRef<str>,
    ) {
        if self.diagnostics.len() >= MAX_DIAGNOSTICS {
            self.diagnostics_truncated = true;
            return;
        }
        self.diagnostics.push(ImportDiagnostic {
            severity,
            code: code.into(),
            source: source.map(|p| redact_text(&p.display().to_string())),
            target: target.map(|p| redact_text(&p.display().to_string())),
            message: bound_redacted(message.as_ref()),
        });
    }

    fn push_unsupported(&mut self, source: &Path, code: &'static str, message: impl AsRef<str>) {
        let msg = bound_redacted(message.as_ref());
        let src_str = redact_text(&source.display().to_string());
        self.unsupported_items.push(UnsupportedOrMissingItem {
            source_path: src_str,
            category: "unsupported",
            code,
            message: msg.clone(),
        });
        self.push_diagnostic(DiagnosticSeverity::Error, code, Some(source), None, &msg);
    }

    fn push_ambiguous(&mut self, source: &Path, code: &'static str, message: impl AsRef<str>) {
        let msg = bound_redacted(message.as_ref());
        let src_str = redact_text(&source.display().to_string());
        self.unsupported_items.push(UnsupportedOrMissingItem {
            source_path: src_str,
            category: "ambiguous",
            code,
            message: msg.clone(),
        });
        self.push_diagnostic(DiagnosticSeverity::Error, code, Some(source), None, &msg);
    }

    fn push_missing(&mut self, source: &Path, code: &'static str, message: impl AsRef<str>) {
        let msg = bound_redacted(message.as_ref());
        let src_str = redact_text(&source.display().to_string());
        self.missing_items.push(UnsupportedOrMissingItem {
            source_path: src_str,
            category: "missing",
            code,
            message: msg.clone(),
        });
        self.push_diagnostic(DiagnosticSeverity::Warning, code, Some(source), None, &msg);
    }

    fn apply_path_mapping(&self, raw: &Path) -> (PathBuf, bool) {
        for rule in &self.map_rules {
            if let Ok(rel) = raw.strip_prefix(&rule.from) {
                let mapped = if rel.as_os_str().is_empty() {
                    rule.to.clone()
                } else {
                    rule.to.join(rel)
                };
                return (mapped, true);
            }
        }
        (raw.to_path_buf(), false)
    }

    fn reverse_path_mapping(&self, mapped: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for rule in &self.map_rules {
            if let Ok(rel) = mapped.strip_prefix(&rule.to) {
                let host_path = if rel.as_os_str().is_empty() {
                    rule.from.clone()
                } else {
                    rule.from.join(rel)
                };
                out.push(host_path);
            }
        }
        out
    }

    fn matches_project_filter(
        &self,
        workspace_key: Option<&str>,
        project_id: Option<&str>,
        repo_root: Option<&Path>,
        raw_root: Option<&Path>,
        dir_name: Option<&str>,
    ) -> bool {
        if self.project_filters.is_empty() {
            return true;
        }
        self.project_filters.iter().any(|flt| {
            let needle = flt.trim();
            if needle.is_empty() {
                return false;
            }
            workspace_key.is_some_and(|k| k == needle)
                || project_id.is_some_and(|id| id == needle)
                || dir_name.is_some_and(|d| d == needle)
                || repo_root.is_some_and(|r| {
                    r.to_string_lossy() == needle
                        || r.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n == needle)
                })
                || raw_root.is_some_and(|r| r.to_string_lossy() == needle)
        })
    }
}

/// Dispatch `anvil-rs import --source ...` (read-only preview by default; `--stage` stages
/// Python v28 snapshots, native Rust state, snapshot backups, and standalone PRDs into an
/// unactivated staging directory; `--apply` commits validated project/PRD or config imports
/// with idempotent receipts, unit backup on `--replace`, and crash recovery).
pub fn handle_import(args: ImportArgs, global: &GlobalOpts) -> Result<CommandOutput, CliError> {
    if args.stage && args.apply {
        return Err(CliError::InvalidInput(
            "cannot combine `--stage` and `--apply`; pass `--stage` to verify into an unactivated staging directory or `--apply` to commit".to_owned(),
        ));
    }
    if args.stage_dir.is_some() && !args.stage {
        return Err(CliError::InvalidInput(
            "`--stage-dir` requires `--stage`".to_owned(),
        ));
    }
    if args.stage && args.config_only {
        return Err(CliError::InvalidInput(
            "`--stage` stages project state and standalone PRDs; use `--config-only --apply` or preview for configuration files".to_owned(),
        ));
    }
    let expected_revision = match args.expected_revision {
        Some(ref raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed
                    .chars()
                    .any(|c| c.is_control() || is_bidi_control(c))
            {
                return Err(CliError::InvalidInput(
                    "`--expected-revision` must be a non-empty revision token without control or bidi characters".to_owned(),
                ));
            }
            if !(args.apply && args.replace) {
                return Err(CliError::InvalidInput(
                    "`--expected-revision` requires `--replace --apply`".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let process_cwd = std::env::current_dir()?;
    let working_dir = match global.cwd {
        Some(ref p) => {
            validate_cli_path_syntax(p, "--cwd")?;
            if p.is_absolute() {
                p.clone()
            } else {
                process_cwd.join(p)
            }
        }
        None => process_cwd,
    };

    // Validate optional `--stage-dir` syntax & ancestor safety early (before touching disk).
    let explicit_stage_dir = match args.stage_dir {
        Some(ref raw) => {
            validate_cli_path_syntax(raw, "--stage-dir")?;
            let resolved = if raw.is_absolute() {
                raw.clone()
            } else {
                working_dir.join(raw)
            };
            if path_has_legacy_dot_anvil_component(&resolved) {
                return Err(CliError::InvalidStateRoot(format!(
                    "refusing legacy `.anvil` path for `--stage-dir`: {}",
                    resolved.display()
                )));
            }
            validate_no_symlink_ancestors(&resolved, "--stage-dir")
                .map_err(CliError::InvalidStateRoot)?;
            Some(resolved)
        }
        None => None,
    };

    // 2. Parse & validate explicit `--map-path` prefix rules.
    let map_rules = parse_map_path_rules(&args.map_paths)?;

    // 3. Validate optional `--target-root`.
    let target_root = match args.target_root {
        Some(ref raw) => {
            validate_cli_path_syntax(raw, "--target-root")?;
            let resolved = if raw.is_absolute() {
                raw.clone()
            } else {
                working_dir.join(raw)
            };
            validate_no_symlink_ancestors(&resolved, "--target-root")
                .map_err(CliError::InvalidInput)?;
            if let Ok(meta) = fs::symlink_metadata(&resolved)
                && (meta.file_type().is_symlink() || !meta.is_dir())
            {
                return Err(CliError::InvalidInput(format!(
                    "refusing symlink or non-directory `--target-root`: {}",
                    resolved.display()
                )));
            }
            Some(resolved)
        }
        None => None,
    };

    // 4. Validate optional global `--state-dir` via `validate_direct_rust_state_dir` (fail closed on `.anvil`/symlinks).
    let direct_state_dir = match global.state_dir {
        Some(ref explicit) => {
            validate_cli_path_syntax(explicit, "--state-dir")?;
            let candidate = if explicit.is_absolute() {
                explicit.clone()
            } else {
                working_dir.join(explicit)
            };
            let validated = validate_direct_rust_state_dir(&candidate)
                .map_err(|err| CliError::InvalidStateRoot(bound_redacted(&err.to_string())))?;
            Some(validated)
        }
        None => None,
    };

    // 5. Resolve isolated Rust home (`ANVIL_RS_HOME` > `$HOME/.anvil-rs`, never reading legacy `ANVIL_HOME`/`ANVIL_ROOT`).
    let layout = StateLayout::from(args.layout);
    let explicit_rs_home_set = std::env::var_os(ANVIL_RS_HOME_ENV).is_some_and(|v| !v.is_empty());
    let rust_home = match layout {
        StateLayout::Home if direct_state_dir.is_none() => Some(resolve_cli_rust_home_dir()?),
        _ => match resolve_rust_home_dir_from_env() {
            Ok(dir) => Some(dir),
            Err(anvil_store::StoreError::Io(err))
                if !explicit_rs_home_set && err.kind() == std::io::ErrorKind::NotFound =>
            {
                None
            }
            Err(err) => {
                return Err(CliError::InvalidStateRoot(bound_redacted(&err.to_string())));
            }
        },
    };

    // 6. Validate optional `--prd` filter early.
    let prd_filter = match global.prd {
        Some(ref raw) => Some(normalize_prd_input(raw)?.as_str().to_owned()),
        None => None,
    };

    // 7. Validate all `--source` syntax before running read-only inventory.
    let mut resolved_sources = Vec::with_capacity(args.sources.len());
    for raw_src in &args.sources {
        validate_cli_path_syntax(raw_src, "--source")?;
        let candidate = if raw_src.is_absolute() {
            raw_src.clone()
        } else {
            working_dir.join(raw_src)
        };
        resolved_sources.push(candidate);
    }

    let mut collector = PreviewCollector {
        layout,
        rust_home,
        direct_state_dir,
        target_root,
        prd_filter,
        project_filters: args.projects,
        map_rules,
        config_only: args.config_only,
        replace_requested: args.replace,
        sources: Vec::new(),
        projects: BTreeMap::new(),
        staged_project_candidates: BTreeMap::new(),
        standalone_prds: Vec::new(),
        staged_prd_candidates: Vec::new(),
        configs: Vec::new(),
        staged_configs: BTreeMap::new(),
        remapped_references: Vec::new(),
        secret_references: Vec::new(),
        config_blocking_errors: Vec::new(),
        direct_sensitive_selected: false,
        excluded_sensitive: Vec::new(),
        unsupported_items: Vec::new(),
        missing_items: Vec::new(),
        diagnostics: Vec::new(),
        diagnostics_truncated: false,
        deduplicated_worktrees: 0,
    };

    // Inspect legacy-home sources first so explicit project/worktree sources passed in any order
    // correlate cleanly against home-registered projects.
    let (home_sources, other_sources): (Vec<&PathBuf>, Vec<&PathBuf>) = resolved_sources
        .iter()
        .partition(|p| is_probable_home_dir(p));
    for src in home_sources.into_iter().chain(other_sources) {
        inspect_selected_source(&mut collector, src, &working_dir);
    }

    // If a single global `--state-dir` was provided with multiple distinct projects, mark ambiguity.
    if let Some(direct_target) = collector.direct_state_dir.clone()
        && collector.projects.len() > 1
    {
        for entry in collector.projects.values_mut() {
            entry.status = MappingStatus::Ambiguous;
            entry
                .diagnostics
                .push("multiple projects cannot target a single `--state-dir`".to_owned());
        }
        for candidate in collector.staged_project_candidates.values_mut() {
            candidate.status = MappingStatus::Ambiguous;
        }
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "ambiguous_direct_state_dir",
            None,
            Some(&direct_target),
            "multiple projects were inventoried while a single global `--state-dir` was set; omit `--state-dir` or select one project via `--project`",
        );
    }

    // If `--stage` was requested, verify and stage supported native Rust state, snapshot
    // backups, or standalone PRDs into an unactivated staging directory (`T018`) without
    // modifying either the legacy source or the final destination.
    if args.stage {
        return stage_native_rust_and_prds(
            collector,
            &resolved_sources,
            explicit_stage_dir,
            global,
        );
    }

    // If `--apply` was requested, dispatch config-only / pure-config sources to
    // `apply_staged_config_conversion` and project/PRD sources to `apply_staged_projects_and_prds`.
    if args.apply {
        let has_project_or_prd_items = !collector.projects.is_empty()
            || !collector.staged_project_candidates.is_empty()
            || !collector.standalone_prds.is_empty()
            || !collector.staged_prd_candidates.is_empty();
        if collector.config_only || !has_project_or_prd_items {
            return apply_staged_config_conversion(collector);
        }
        return apply_staged_projects_and_prds(
            collector,
            &resolved_sources,
            expected_revision,
            global,
        );
    }

    let projects_vec: Vec<ProjectMappingEntry> = collector.projects.into_values().collect();
    let mapped_projects = projects_vec
        .iter()
        .filter(|p| {
            matches!(
                p.status,
                MappingStatus::Mapped | MappingStatus::ReplacePreview | MappingStatus::Unchanged
            )
        })
        .count();
    let conflict_projects = projects_vec.iter().filter(|p| p.conflict.is_some()).count();
    let standalone_mapped = collector
        .standalone_prds
        .iter()
        .filter(|p| {
            matches!(
                p.status,
                MappingStatus::Mapped | MappingStatus::ReplacePreview | MappingStatus::Unchanged
            )
        })
        .count();
    let standalone_conflicts = collector
        .standalone_prds
        .iter()
        .filter(|p| p.conflict.is_some())
        .count();
    let unsupported_count = collector
        .unsupported_items
        .iter()
        .filter(|i| i.category == "unsupported")
        .count();
    let ambiguous_count = collector
        .unsupported_items
        .iter()
        .filter(|i| i.category == "ambiguous")
        .count()
        + projects_vec
            .iter()
            .filter(|p| p.status == MappingStatus::Ambiguous)
            .count();
    let blocking_diagnostics_count = collector
        .diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Error)
        .count();
    let unresolved_secret_setup: Vec<&SecretReferenceEntry> = collector
        .secret_references
        .iter()
        .filter(|r| !r.resolved)
        .collect();

    let summary = json!({
        "total_sources": collector.sources.len(),
        "project_count": projects_vec.len(),
        "mapped_projects": mapped_projects,
        "conflict_projects": conflict_projects,
        "deduplicated_worktrees": collector.deduplicated_worktrees,
        "standalone_prd_count": collector.standalone_prds.len(),
        "mapped_standalone_prds": standalone_mapped,
        "conflict_standalone_prds": standalone_conflicts,
        "config_items": collector.configs.len(),
        "remapped_references_count": collector.remapped_references.len(),
        "unresolved_secret_setup_count": unresolved_secret_setup.len(),
        "excluded_sensitive_count": collector.excluded_sensitive.len(),
        "unsupported_count": unsupported_count,
        "ambiguous_count": ambiguous_count,
        "missing_count": collector.missing_items.len(),
        "blocking_diagnostics_count": blocking_diagnostics_count,
        "diagnostics_truncated": collector.diagnostics_truncated,
    });

    let data = redact_json_value(&json!({
        "mode": "preview",
        "apply_enabled": true,
        "stage_enabled": true,
        "config_apply_enabled": true,
        "replace_requested": collector.replace_requested,
        "wrote_any_files": false,
        "layout": collector.layout,
        "rust_home": collector.rust_home.as_ref().map(|p| p.display().to_string()),
        "direct_state_dir": collector.direct_state_dir.as_ref().map(|p| p.display().to_string()),
        "pinned_formats": [
            "python_anvil_v28",
            "rust_v2_state",
            "rust_snapshot_backup_v1",
            "standalone_prd_markdown_v1",
            "rust_cli_config_yaml",
            "rust_web_settings_yaml",
            "legacy_web_config_json_v1",
            "rust_serve_catalog_v1",
            "rust_serve_catalog_v2"
        ],
        "sources": collector.sources,
        "projects": projects_vec,
        "standalone_prds": collector.standalone_prds,
        "configs": collector.configs,
        "remapped_references": collector.remapped_references,
        "secret_references": collector.secret_references,
        "unresolved_secret_setup": unresolved_secret_setup,
        "excluded_sensitive": collector.excluded_sensitive,
        "unsupported_items": collector.unsupported_items,
        "missing_items": collector.missing_items,
        "diagnostics": collector.diagnostics,
        "summary": summary,
    }));

    let text = format!(
        "Import preview (read-only, wrote 0 files): {} source(s), {} project(s) ({} mapped, {} conflict(s), {} deduplicated worktree(s)), {} standalone PRD(s), {} config item(s), {} unsupported, {} ambiguous, {} missing, {} blocking diagnostic(s)",
        collector.sources.len(),
        projects_vec.len(),
        mapped_projects,
        conflict_projects,
        collector.deduplicated_worktrees,
        collector.standalone_prds.len(),
        collector.configs.len(),
        unsupported_count,
        ambiguous_count,
        collector.missing_items.len(),
        blocking_diagnostics_count,
    );

    Ok(CommandOutput::ok(text, data))
}

fn inspect_selected_source(collector: &mut PreviewCollector, source: &Path, working_dir: &Path) {
    let source_str = redact_text(&source.display().to_string());

    if let Err(msg) = validate_no_symlink_ancestors(source, "--source") {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::Unsupported,
            status: "rejected",
            detail: Some(msg.clone()),
        });
        collector.push_unsupported(source, "symlink_rejected", &msg);
        return;
    }

    let meta = match fs::symlink_metadata(source) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            collector.sources.push(SourceInspectionEntry {
                source_path: source_str,
                source_kind: SourceKind::Missing,
                status: "missing",
                detail: Some("source path does not exist".to_owned()),
            });
            collector.push_missing(
                source,
                "source_not_found",
                format!("selected source does not exist: {}", source.display()),
            );
            return;
        }
        Err(err) => {
            let msg = format!("unable to inspect source {}: {err}", source.display());
            collector.sources.push(SourceInspectionEntry {
                source_path: source_str,
                source_kind: SourceKind::Unsupported,
                status: "error",
                detail: Some(bound_redacted(&msg)),
            });
            collector.push_unsupported(source, "source_unreadable", &msg);
            return;
        }
    };

    if meta.file_type().is_symlink() {
        let msg = format!("refusing symlinked import source: {}", source.display());
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::Unsupported,
            status: "rejected",
            detail: Some(bound_redacted(&msg)),
        });
        collector.push_unsupported(source, "symlink_rejected", &msg);
        return;
    }

    if meta.is_file() {
        inspect_file_source(collector, source, working_dir);
        return;
    }

    if !meta.is_dir() {
        let msg = format!(
            "refusing non-regular, non-directory import source: {}",
            source.display()
        );
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::Unsupported,
            status: "rejected",
            detail: Some(bound_redacted(&msg)),
        });
        collector.push_unsupported(source, "unsupported_source_type", &msg);
        return;
    }

    // Directory classification priority:
    // 1. Native Rust snapshot backup (`snapshot-manifest.json`).
    if fs::symlink_metadata(source.join(SNAPSHOT_MANIFEST_FILENAME)).is_ok() {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::SnapshotBackup,
            status: "inspected",
            detail: Some("native Rust snapshot backup directory".to_owned()),
        });
        inspect_direct_state_source(
            collector,
            source,
            SourceKind::SnapshotBackup,
            "direct_backup",
        );
        return;
    }

    // 2. Direct state directory (`state.db`, `events.jsonl`, `anvil.db`, `tasks.db`, or named `.anvil`).
    let is_named_legacy_dir = source
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == LEGACY_ANVIL_STATE_DIRNAME);
    let has_direct_state_markers = has_any_direct_state_file(source);
    let has_home_markers = has_any_home_marker(source);
    let has_dot_git = fs::symlink_metadata(source.join(".git")).is_ok();
    let has_nested_legacy_dir =
        fs::symlink_metadata(source.join(LEGACY_ANVIL_STATE_DIRNAME)).is_ok();

    if has_direct_state_markers && !has_dot_git {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::StateDir,
            status: "inspected",
            detail: Some("direct state directory".to_owned()),
        });
        inspect_direct_state_source(collector, source, SourceKind::StateDir, "direct_state");
        return;
    }

    // 3. Legacy Anvil home directory (e.g., `~/.anvil` or `/host-anvil`) — only when not a repo root.
    if has_home_markers && !has_dot_git && !has_nested_legacy_dir {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::LegacyHome,
            status: "inspected",
            detail: Some("Anvil home inventory".to_owned()),
        });
        inspect_home_source(collector, source);
        return;
    }

    // 4. Project repository directory (contains `.git` or project-local `.anvil/`).
    if has_dot_git || has_nested_legacy_dir {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::ProjectRepo,
            status: "inspected",
            detail: Some("explicit project repository".to_owned()),
        });
        inspect_project_repo_source(collector, source);
        return;
    }

    // 5. Empty or unrecognized `.anvil` directory vs arbitrary unknown directory.
    if is_named_legacy_dir {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::StateDir,
            status: "unsupported",
            detail: Some("empty or unrecognized `.anvil` directory".to_owned()),
        });
        collector.push_unsupported(
            source,
            "unsupported_source_format",
            format!(
                "source directory {} has no pinned Anvil state, snapshot manifest, or home registry files",
                source.display()
            ),
        );
        return;
    }

    collector.sources.push(SourceInspectionEntry {
        source_path: source_str,
        source_kind: SourceKind::Unsupported,
        status: "unsupported",
        detail: Some("unrecognized source directory".to_owned()),
    });
    collector.push_unsupported(
        source,
        "unsupported_source_format",
        format!(
            "source directory {} is not a recognized Anvil home, project repository, state directory, or snapshot backup",
            source.display()
        ),
    );
}

fn inspect_file_source(collector: &mut PreviewCollector, file_path: &Path, working_dir: &Path) {
    let source_str = redact_text(&file_path.display().to_string());
    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    if is_sensitive_filename(file_name) {
        collector.direct_sensitive_selected = true;
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::Unsupported,
            status: "excluded",
            detail: Some("sensitive credential/key/account file excluded".to_owned()),
        });
        collector.excluded_sensitive.push(ExcludedSensitiveEntry {
            source_path: redact_text(&file_path.display().to_string()),
            reason: "sensitive_file_never_imported",
        });
        collector.push_diagnostic(
            DiagnosticSeverity::Warning,
            "sensitive_file_excluded",
            Some(file_path),
            None,
            format!(
                "excluding sensitive file from import without reading contents: {}",
                file_path.display()
            ),
        );
        return;
    }

    let is_config_ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("yaml")
                || ext.eq_ignore_ascii_case("yml")
                || ext.eq_ignore_ascii_case("json")
        });

    if is_config_ext {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::ConfigFile,
            status: "inspected",
            detail: Some("explicit configuration file (contents withheld)".to_owned()),
        });
        let (scope, project_repo) =
            if collector.direct_state_dir.is_some() || collector.target_root.is_some() {
                let repo = collector.target_root.as_deref().and_then(|r| {
                    match resolve_candidate_repo_identity(r) {
                        CandidateRepoIdentity::Resolved { canonical_repo, .. } => {
                            Some(canonical_repo)
                        }
                        CandidateRepoIdentity::SymlinkRejected(_) => None,
                    }
                });
                ("project", repo)
            } else {
                ("home", None)
            };
        classify_config_file(collector, file_path, scope, project_repo.as_deref());
        return;
    }

    let is_markdown = file_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));

    if !is_markdown {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::Unsupported,
            status: "unsupported",
            detail: Some(
                "unsupported file format (expected config `.yaml`/`.json` or standalone `.md` PRD)"
                    .to_owned(),
            ),
        });
        collector.push_unsupported(
            file_path,
            "unsupported_source_format",
            format!(
                "unsupported file source {} (only pinned `.yaml`/`.json` config files or standalone `.md` PRDs are supported as file sources)",
                file_path.display()
            ),
        );
        return;
    }

    let raw_bytes = match read_regular_file_bounded(file_path, MAX_PRD_BYTES) {
        Ok(b) => b,
        Err(msg) => {
            collector.sources.push(SourceInspectionEntry {
                source_path: source_str,
                source_kind: SourceKind::StandalonePrd,
                status: "unsupported",
                detail: Some(msg.clone()),
            });
            collector.push_unsupported(file_path, "invalid_standalone_prd", &msg);
            return;
        }
    };

    let text = match std::str::from_utf8(&raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            let msg = format!(
                "standalone PRD file is not valid UTF-8: {}",
                file_path.display()
            );
            collector.sources.push(SourceInspectionEntry {
                source_path: source_str,
                source_kind: SourceKind::StandalonePrd,
                status: "unsupported",
                detail: Some(bound_redacted(&msg)),
            });
            collector.push_unsupported(file_path, "invalid_standalone_prd", &msg);
            return;
        }
    };

    let parsed = match parse_prd(text) {
        Ok(p) => p,
        Err(err) => {
            let msg = format!(
                "standalone PRD {} failed pinned Markdown parse ({} error(s))",
                file_path.display(),
                err.diagnostics.len()
            );
            collector.sources.push(SourceInspectionEntry {
                source_path: source_str,
                source_kind: SourceKind::StandalonePrd,
                status: "unsupported",
                detail: Some(bound_redacted(&msg)),
            });
            collector.push_unsupported(file_path, "invalid_standalone_prd", &msg);
            return;
        }
    };

    let prd_id_raw = if let Some(ref flt) = collector.prd_filter {
        flt.clone()
    } else {
        let stem = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("default");
        match normalize_prd_input(stem) {
            Ok(id) => id.as_str().to_owned(),
            Err(_) => "PRD-default".to_owned(),
        }
    };

    let target_state_dir = resolve_target_state_dir_for_standalone_prd(collector, working_dir);
    let target_workspace_key = if collector.direct_state_dir.is_none() {
        let repo_candidate = collector.target_root.as_deref().unwrap_or(working_dir);
        canonicalize_repo_root(repo_candidate)
            .ok()
            .map(|c| workspace_key_for_root(&c))
    } else {
        collector
            .target_root
            .as_deref()
            .and_then(|r| canonicalize_repo_root(r).ok())
            .map(|c| workspace_key_for_root(&c))
    };
    let (target_managed_prd_path, target_exists, conflict, status) = match target_state_dir {
        Ok(ref st_dir) => {
            if paths_overlap(file_path, st_dir) {
                let msg = format!(
                    "standalone PRD source {} overlaps target Rust state directory {}",
                    file_path.display(),
                    st_dir.display()
                );
                collector.push_diagnostic(
                    DiagnosticSeverity::Error,
                    "source_target_overlap",
                    Some(file_path),
                    Some(st_dir),
                    &msg,
                );
                (None, false, None, MappingStatus::Blocked)
            } else if let Err(msg) = validate_target_prds_dir_safe(st_dir) {
                collector.push_diagnostic(
                    DiagnosticSeverity::Error,
                    "unsafe_target_path",
                    Some(file_path),
                    Some(st_dir),
                    &msg,
                );
                (None, true, None, MappingStatus::Blocked)
            } else {
                let managed = st_dir
                    .join(MANAGED_PRDS_DIRNAME)
                    .join(format!("{prd_id_raw}.md"));
                let exists = fs::symlink_metadata(&managed).is_ok();
                if exists {
                    let current_revision = inspect_target_revision_readonly(st_dir);
                    let removed_on_replace = collect_target_relative_artifacts(st_dir)
                        .map(|(_, all)| all)
                        .unwrap_or_else(|_| {
                            vec![format!("{MANAGED_PRDS_DIRNAME}/{prd_id_raw}.md")]
                        });
                    let existing_artifacts = collect_target_relative_artifacts(st_dir)
                        .map(|(arts, _)| arts)
                        .unwrap_or_else(|_| {
                            vec![format!("{MANAGED_PRDS_DIRNAME}/{prd_id_raw}.md")]
                        });
                    let conflict_info = TargetConflictInfo {
                        kind: "target_prd_already_exists",
                        replace_requested: collector.replace_requested,
                        existing_entries: vec![format!("{MANAGED_PRDS_DIRNAME}/{prd_id_raw}.md")],
                        existing_prds: vec![prd_id_raw.clone()],
                        existing_artifacts,
                        removed_on_replace,
                        current_revision,
                        remediation: if collector.replace_requested {
                            "replacement previewed; explicit `--replace --apply` will back up existing target as a unit before replacing".to_owned()
                        } else {
                            "existing Rust managed PRD would be overwritten; pass `--replace --apply` to back up and replace or choose another `--prd` ID".to_owned()
                        },
                    };
                    let st = if collector.replace_requested {
                        MappingStatus::ReplacePreview
                    } else {
                        MappingStatus::Conflict
                    };
                    (
                        Some(managed.display().to_string()),
                        true,
                        Some(conflict_info),
                        st,
                    )
                } else {
                    (
                        Some(managed.display().to_string()),
                        false,
                        None,
                        MappingStatus::Mapped,
                    )
                }
            }
        }
        Err(ref msg) => {
            collector.push_diagnostic(
                DiagnosticSeverity::Error,
                "target_resolution_failed",
                Some(file_path),
                None,
                msg,
            );
            (None, false, None, MappingStatus::Blocked)
        }
    };

    let source_sha256 = sha256_hex(&raw_bytes);
    let target_state_dir_ok = target_state_dir.ok();

    collector.sources.push(SourceInspectionEntry {
        source_path: source_str.clone(),
        source_kind: SourceKind::StandalonePrd,
        status: "inspected",
        detail: Some("pinned standalone PRD Markdown".to_owned()),
    });

    collector.staged_prd_candidates.push(StagedPrdCandidate {
        source_path: file_path.to_path_buf(),
        prd_id: prd_id_raw.clone(),
        source_sha256: source_sha256.clone(),
        target_workspace_key,
        target_state_dir: target_state_dir_ok.clone(),
        target_exists,
        status,
    });

    collector.standalone_prds.push(StandalonePrdMappingEntry {
        source_path: source_str,
        prd_id: prd_id_raw,
        title: Some(redact_text(&parsed.title)),
        requirement_count: parsed.requirements.len(),
        task_count: parsed.tasks.len(),
        source_sha256: Some(source_sha256),
        detected_format: PinnedFormat::StandalonePrdMarkdownV1,
        target_state_dir: target_state_dir_ok.map(|p| p.display().to_string()),
        target_managed_prd_path,
        target_exists,
        conflict,
        status,
    });
}

fn inspect_home_source(collector: &mut PreviewCollector, home_dir: &Path) {
    // 1. Record excluded sensitive entries under the selected home without reading them.
    record_sensitive_entries_in_dir(collector, home_dir);

    // 2. Inventory home-level config candidates (classification + staged transform; NEVER display contents!).
    inspect_home_config_candidates(collector, home_dir);

    if collector.config_only {
        return;
    }

    // 3. Collect registered workspace records from pinned registry files only.
    let mut registered: Vec<HomeRegistryRecord> = Vec::new();
    load_web_workspaces_registry(collector, home_dir, &mut registered);
    load_web_config_registry(collector, home_dir, &mut registered);
    load_serve_catalog_registry(home_dir, &mut registered);

    // 4. Inventory direct child directories under `<home>/workspaces/` (single level, bounded).
    let workspaces_root = home_dir.join("workspaces");
    let mut disk_workspaces: BTreeMap<String, PathBuf> = BTreeMap::new();
    match fs::symlink_metadata(&workspaces_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                collector.push_unsupported(
                    &workspaces_root,
                    "symlink_rejected",
                    format!(
                        "refusing symlinked or non-directory home workspaces path: {}",
                        workspaces_root.display()
                    ),
                );
            } else if let Ok(entries) = fs::read_dir(&workspaces_root) {
                let mut child_names: Vec<(String, PathBuf)> = Vec::new();
                for entry in entries.flatten() {
                    if child_names.len() >= MAX_INVENTORY_ENTRIES {
                        collector.push_diagnostic(
                            DiagnosticSeverity::Warning,
                            "inventory_entry_cap_reached",
                            Some(&workspaces_root),
                            None,
                            format!(
                                "home workspace inventory capped at {MAX_INVENTORY_ENTRIES} entries"
                            ),
                        );
                        break;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') {
                        continue;
                    }
                    child_names.push((name, entry.path()));
                }
                child_names.sort_by(|a, b| a.0.cmp(&b.0));

                for (name, path) in child_names {
                    match fs::symlink_metadata(&path) {
                        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                            collector.push_unsupported(
                                &path,
                                "symlink_rejected",
                                format!(
                                    "refusing symlinked or non-directory workspace entry: {}",
                                    path.display()
                                ),
                            );
                        }
                        Ok(_) => {
                            disk_workspaces.insert(name, path);
                        }
                        Err(err) => {
                            collector.push_unsupported(
                                &path,
                                "workspace_unreadable",
                                format!("unable to inspect workspace {}: {err}", path.display()),
                            );
                        }
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            collector.push_unsupported(
                &workspaces_root,
                "workspace_unreadable",
                format!(
                    "unable to inspect home workspaces directory {}: {err}",
                    workspaces_root.display()
                ),
            );
        }
    }

    let mut matched_disk_keys: BTreeSet<String> = BTreeSet::new();

    // 5. Correlate every registered workspace record against disk state dirs & canonical repo roots.
    for rec in registered {
        let (mapped_root, was_remapped) = collector.apply_path_mapping(&rec.repo_root_raw);
        let mapped_from = was_remapped.then(|| rec.repo_root_raw.clone());

        // Resolve canonical repo root if present on disk (collapses linked git worktrees!).
        // Resolve canonical repo root if present on disk (rejecting symlinks, collapsing linked git worktrees).
        let (canonical_repo, linked_worktree_alias, repo_exists_on_disk) =
            match resolve_candidate_repo_identity(&mapped_root) {
                CandidateRepoIdentity::Resolved {
                    canonical_repo,
                    linked_worktree_alias,
                    exists_on_disk,
                } => (canonical_repo, linked_worktree_alias, exists_on_disk),
                CandidateRepoIdentity::SymlinkRejected(msg) => {
                    collector.push_unsupported(&mapped_root, "symlink_rejected", &msg);
                    continue;
                }
            };

        // Locate matching state directory inside `<home>/workspaces/` (or confined state_dir_hint).
        let reverse_host_roots = collector.reverse_path_mapping(&canonical_repo);
        let lookup = find_home_state_dir_for_record(
            home_dir,
            &rec,
            &mapped_root,
            &canonical_repo,
            repo_exists_on_disk,
            &reverse_host_roots,
            &disk_workspaces,
            &mut matched_disk_keys,
        );

        let target_key = workspace_key_for_root(&canonical_repo);
        if !collector.matches_project_filter(
            Some(&target_key),
            rec.project_id.as_deref(),
            Some(&canonical_repo),
            Some(&rec.repo_root_raw),
            None,
        ) {
            continue;
        }

        match lookup {
            HomeStateLookup::Found(state_dir) => {
                register_project_candidate(
                    collector,
                    ProjectCandidateInput {
                        origin: rec.origin.to_owned(),
                        canonical_repo_root: Some(canonical_repo),
                        mapped_from_repo_root: mapped_from,
                        linked_worktree_source: linked_worktree_alias,
                        repo_exists_on_disk,
                        source_state_dir: Some(state_dir),
                        project_id: rec.project_id,
                        label: rec.label,
                        force_ambiguous: None,
                    },
                );
            }
            HomeStateLookup::Rejected(code, bad_path, msg) => {
                collector.push_unsupported(&bad_path, code, &msg);
            }
            HomeStateLookup::Missing => {
                // Registered workspace whose state directory is missing on disk.
                collector.push_missing(
                    &mapped_root,
                    "registered_workspace_state_missing",
                    format!(
                        "registered workspace '{}' ({}) has no matching state directory in {}",
                        rec.label.as_deref().unwrap_or(&target_key),
                        mapped_root.display(),
                        home_dir.display()
                    ),
                );
            }
        }
    }

    // 6. Inspect remaining disk workspace entries under `<home>/workspaces/` not referenced by a registry.
    for (dir_name, ws_dir) in &disk_workspaces {
        if matched_disk_keys.contains(dir_name) {
            continue;
        }

        let state_dir = match locate_state_dir_in_home_workspace(ws_dir) {
            LocatedHomeState::Found(st) => st,
            LocatedHomeState::SymlinkRejected(bad_path) => {
                if collector.matches_project_filter(None, None, None, None, Some(dir_name)) {
                    collector.push_unsupported(
                        &bad_path,
                        "symlink_rejected",
                        format!(
                            "refusing symlinked or non-directory home workspace state path: {}",
                            bad_path.display()
                        ),
                    );
                }
                continue;
            }
            LocatedHomeState::Missing => {
                if collector.matches_project_filter(None, None, None, None, Some(dir_name)) {
                    collector.push_unsupported(
                        ws_dir,
                        "unsupported_source_format",
                        format!(
                            "home workspace directory {} contains no `.anvil` state directory",
                            ws_dir.display()
                        ),
                    );
                }
                continue;
            }
        };

        // Check `workspace-owner.json` (pinned v1 marker) to see if canonical root is bound.
        match read_workspace_owner_marker(&state_dir) {
            OwnerMarkerOutcome::Valid(raw_owner_root) => {
                let (mapped_root, was_remapped) = collector.apply_path_mapping(&raw_owner_root);
                let mapped_from = was_remapped.then_some(raw_owner_root);
                let (canonical_repo, linked_worktree_alias, repo_exists_on_disk) =
                    match resolve_candidate_repo_identity(&mapped_root) {
                        CandidateRepoIdentity::Resolved {
                            canonical_repo,
                            linked_worktree_alias,
                            exists_on_disk,
                        } => (canonical_repo, linked_worktree_alias, exists_on_disk),
                        CandidateRepoIdentity::SymlinkRejected(msg) => {
                            collector.push_unsupported(&mapped_root, "symlink_rejected", &msg);
                            continue;
                        }
                    };
                let target_key = workspace_key_for_root(&canonical_repo);

                if !collector.matches_project_filter(
                    Some(&target_key),
                    None,
                    Some(&canonical_repo),
                    mapped_from.as_deref(),
                    Some(dir_name),
                ) {
                    continue;
                }

                register_project_candidate(
                    collector,
                    ProjectCandidateInput {
                        origin: format!("home_workspace:{dir_name}"),
                        canonical_repo_root: Some(canonical_repo),
                        mapped_from_repo_root: mapped_from,
                        linked_worktree_source: linked_worktree_alias,
                        repo_exists_on_disk,
                        source_state_dir: Some(state_dir),
                        project_id: None,
                        label: Some(dir_name.clone()),
                        force_ambiguous: None,
                    },
                );
            }
            OwnerMarkerOutcome::Invalid(reason) => {
                if collector.matches_project_filter(None, None, None, None, Some(dir_name)) {
                    collector.push_ambiguous(
                        &state_dir,
                        "invalid_workspace_owner_marker",
                        format!(
                            "home workspace {} has an invalid `{WORKSPACE_OWNER_MARKER_FILENAME}` marker ({reason})",
                            state_dir.display()
                        ),
                    );
                }
            }
            OwnerMarkerOutcome::Missing => {
                if !collector.matches_project_filter(None, None, None, None, Some(dir_name)) {
                    continue;
                }
                // Unregistered disk workspace without an owner marker: probe format, report ambiguity.
                let probe = probe_state_dir(&state_dir);
                let msg = format!(
                    "home workspace `{dir_name}` at {} has no registry entry or `{WORKSPACE_OWNER_MARKER_FILENAME}` binding its repository root; pass the repository via `--source <repo>` or supply explicit mapping",
                    state_dir.display()
                );
                collector.push_ambiguous(&state_dir, "unmapped_home_workspace", &msg);

                let key = format!("unmapped:{dir_name}");
                collector.projects.insert(
                    key.clone(),
                    ProjectMappingEntry {
                        project_key: key,
                        project_id: None,
                        label: Some(dir_name.clone()),
                        repo_root: None,
                        mapped_from_repo_root: None,
                        linked_worktree_sources: Vec::new(),
                        source_origins: vec![format!("home_workspace:{dir_name}")],
                        source_state_dir: Some(redact_text(&state_dir.display().to_string())),
                        detected_format: probe.format,
                        detected_sqlite_user_version: probe.sqlite_user_version,
                        discovered_prds: probe.prds,
                        target_workspace_key: None,
                        target_state_dir: None,
                        target_exists: false,
                        conflict: None,
                        active_claim_blockers: Vec::new(),
                        status: MappingStatus::Ambiguous,
                        diagnostics: vec![bound_redacted(&msg)],
                    },
                );
            }
        }
    }
}

fn inspect_project_repo_source(collector: &mut PreviewCollector, repo_path: &Path) {
    let (canonical_repo, linked_worktree_alias, repo_exists_on_disk) =
        match resolve_candidate_repo_identity(repo_path) {
            CandidateRepoIdentity::Resolved {
                canonical_repo,
                linked_worktree_alias,
                exists_on_disk,
            } => (canonical_repo, linked_worktree_alias, exists_on_disk),
            CandidateRepoIdentity::SymlinkRejected(msg) => {
                collector.push_unsupported(repo_path, "symlink_rejected", &msg);
                return;
            }
        };
    let target_key = workspace_key_for_root(&canonical_repo);

    if !collector.matches_project_filter(
        Some(&target_key),
        None,
        Some(&canonical_repo),
        Some(repo_path),
        None,
    ) {
        return;
    }

    let checkout_legacy = repo_path.join(LEGACY_ANVIL_STATE_DIRNAME);
    let main_legacy = canonical_repo.join(LEGACY_ANVIL_STATE_DIRNAME);

    // Reject symlinked or non-directory `.anvil` state dirs BEFORE reading/enumerating inside them!
    let checkout_has_legacy = match check_optional_non_symlink_dir(&checkout_legacy) {
        OptionalDirCheck::Dir => true,
        OptionalDirCheck::Missing => false,
        OptionalDirCheck::SymlinkOrNonDir => {
            collector.push_unsupported(
                &checkout_legacy,
                "symlink_rejected",
                format!(
                    "refusing symlinked or non-directory project state path: {}",
                    checkout_legacy.display()
                ),
            );
            return;
        }
    };
    let main_has_legacy = if checkout_legacy == main_legacy {
        false
    } else {
        match check_optional_non_symlink_dir(&main_legacy) {
            OptionalDirCheck::Dir => true,
            OptionalDirCheck::Missing => false,
            OptionalDirCheck::SymlinkOrNonDir => {
                collector.push_unsupported(
                    &main_legacy,
                    "symlink_rejected",
                    format!(
                        "refusing symlinked or non-directory project state path: {}",
                        main_legacy.display()
                    ),
                );
                return;
            }
        }
    };

    let (source_state_dir, force_ambiguous) = if checkout_has_legacy && main_has_legacy {
        // Both linked worktree and main checkout hold separate local `.anvil/` directories -> ambiguous!
        let msg = format!(
            "linked worktree {} and main repository {} both contain local `.anvil/` directories; select the authoritative `.anvil` state directory explicitly",
            repo_path.display(),
            canonical_repo.display()
        );
        collector.push_ambiguous(repo_path, "ambiguous_multiple_sources", &msg);
        (Some(checkout_legacy), Some(msg))
    } else if checkout_has_legacy {
        (Some(checkout_legacy), None)
    } else if main_has_legacy {
        (Some(main_legacy), None)
    } else {
        (None, None)
    };

    if let Some(ref st) = source_state_dir {
        record_sensitive_entries_in_dir(collector, st);
        inspect_project_config_candidate(collector, st, Some(&canonical_repo));
    }

    if collector.config_only {
        return;
    }

    if source_state_dir.is_none() {
        // Check if this canonical repo was ALREADY discovered via a home source (e.g. linked worktree passed as extra `--source`).
        let group_key = format!("repo:{}", canonical_repo.display());
        if let Some(existing) = collector.projects.get_mut(&group_key) {
            if let Some(alias) = linked_worktree_alias {
                let alias_str = redact_text(&alias.display().to_string());
                if !existing.linked_worktree_sources.contains(&alias_str) {
                    existing.linked_worktree_sources.push(alias_str);
                    collector.deduplicated_worktrees += 1;
                }
            }
            let origin = "explicit_project_repo".to_owned();
            if !existing.source_origins.contains(&origin) {
                existing.source_origins.push(origin);
            }
            return;
        }

        collector.push_missing(
            repo_path,
            "no_legacy_state_found",
            format!(
                "repository {} has no local `.anvil` state directory (use `anvil-rs init` for fresh Rust state or also pass `--source <legacy-home>`)",
                repo_path.display()
            ),
        );
        return;
    }

    register_project_candidate(
        collector,
        ProjectCandidateInput {
            origin: "explicit_project_local".to_owned(),
            canonical_repo_root: Some(canonical_repo),
            mapped_from_repo_root: None,
            linked_worktree_source: linked_worktree_alias,
            repo_exists_on_disk,
            source_state_dir,
            project_id: None,
            label: None,
            force_ambiguous,
        },
    );
}

fn inspect_direct_state_source(
    collector: &mut PreviewCollector,
    state_dir: &Path,
    kind: SourceKind,
    origin: &str,
) {
    record_sensitive_entries_in_dir(collector, state_dir);

    // Determine canonical repo root via `--target-root`, `workspace-owner.json`, or parent repo when named `.anvil`.
    let owner_root = match read_workspace_owner_marker(state_dir) {
        OwnerMarkerOutcome::Valid(p) => Some(p),
        OwnerMarkerOutcome::Invalid(reason) => {
            collector.push_ambiguous(
                state_dir,
                "invalid_workspace_owner_marker",
                format!(
                    "source {} has invalid `{WORKSPACE_OWNER_MARKER_FILENAME}` ({reason})",
                    state_dir.display()
                ),
            );
            None
        }
        OwnerMarkerOutcome::Missing => None,
    };

    let inferred_repo = if let Some(ref explicit_target) = collector.target_root {
        Some(explicit_target.clone())
    } else if let Some(owner) = owner_root {
        Some(collector.apply_path_mapping(&owner).0)
    } else if state_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == LEGACY_ANVIL_STATE_DIRNAME)
    {
        state_dir.parent().map(Path::to_path_buf)
    } else {
        None
    };

    if let Some(repo_candidate) = inferred_repo {
        let (canonical_repo, linked_worktree_alias, repo_exists_on_disk) =
            match resolve_candidate_repo_identity(&repo_candidate) {
                CandidateRepoIdentity::Resolved {
                    canonical_repo,
                    linked_worktree_alias,
                    exists_on_disk,
                } => (canonical_repo, linked_worktree_alias, exists_on_disk),
                CandidateRepoIdentity::SymlinkRejected(msg) => {
                    collector.push_unsupported(&repo_candidate, "symlink_rejected", &msg);
                    return;
                }
            };
        inspect_project_config_candidate(collector, state_dir, Some(&canonical_repo));
        if collector.config_only {
            return;
        }
        register_project_candidate(
            collector,
            ProjectCandidateInput {
                origin: origin.to_owned(),
                canonical_repo_root: Some(canonical_repo),
                mapped_from_repo_root: None,
                linked_worktree_source: linked_worktree_alias,
                repo_exists_on_disk,
                source_state_dir: Some(state_dir.to_path_buf()),
                project_id: None,
                label: None,
                force_ambiguous: None,
            },
        );
        return;
    }

    // No target repo root and no direct `--state-dir` -> report ambiguous target mapping unless `--state-dir` is provided.
    if collector.direct_state_dir.is_some() {
        inspect_project_config_candidate(collector, state_dir, None);
        if collector.config_only {
            return;
        }
        register_project_candidate(
            collector,
            ProjectCandidateInput {
                origin: origin.to_owned(),
                canonical_repo_root: None,
                mapped_from_repo_root: None,
                linked_worktree_source: None,
                repo_exists_on_disk: false,
                source_state_dir: Some(state_dir.to_path_buf()),
                project_id: None,
                label: Some(
                    state_dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("direct-source")
                        .to_owned(),
                ),
                force_ambiguous: None,
            },
        );
        return;
    }

    let probe = if kind == SourceKind::SnapshotBackup {
        probe_snapshot_backup_dir(state_dir)
    } else {
        probe_state_dir(state_dir)
    };
    let msg = format!(
        "direct state source {} has no associated repository root; pass `--target-root <repo>` or `--state-dir <rust-state-dir>`",
        state_dir.display()
    );
    collector.push_ambiguous(state_dir, "unmapped_direct_state_source", &msg);

    let key = format!("unmapped:{}", state_dir.display());
    collector.projects.insert(
        key.clone(),
        ProjectMappingEntry {
            project_key: key,
            project_id: None,
            label: None,
            repo_root: None,
            mapped_from_repo_root: None,
            linked_worktree_sources: Vec::new(),
            source_origins: vec![origin.to_owned()],
            source_state_dir: Some(redact_text(&state_dir.display().to_string())),
            detected_format: probe.format,
            detected_sqlite_user_version: probe.sqlite_user_version,
            discovered_prds: probe.prds,
            target_workspace_key: None,
            target_state_dir: None,
            target_exists: false,
            conflict: None,
            active_claim_blockers: Vec::new(),
            status: MappingStatus::Ambiguous,
            diagnostics: vec![bound_redacted(&msg)],
        },
    );
}

struct ProjectCandidateInput {
    origin: String,
    canonical_repo_root: Option<PathBuf>,
    mapped_from_repo_root: Option<PathBuf>,
    linked_worktree_source: Option<PathBuf>,
    repo_exists_on_disk: bool,
    source_state_dir: Option<PathBuf>,
    project_id: Option<String>,
    label: Option<String>,
    force_ambiguous: Option<String>,
}

fn register_project_candidate(collector: &mut PreviewCollector, input: ProjectCandidateInput) {
    let group_key = match input.canonical_repo_root {
        Some(ref repo) => format!("repo:{}", repo.display()),
        None => format!(
            "direct:{}",
            input
                .source_state_dir
                .as_deref()
                .map_or_else(|| "unknown".to_owned(), |p| p.display().to_string())
        ),
    };

    // Deduplicate against an already-registered project sharing the exact same canonical repo root
    // (including linked Git worktrees!).
    if let Some(existing) = collector.projects.get_mut(&group_key) {
        let mut merged_worktree = false;
        if let Some(ref alias) = input.linked_worktree_source {
            let alias_str = redact_text(&alias.display().to_string());
            if !existing.linked_worktree_sources.contains(&alias_str) {
                existing.linked_worktree_sources.push(alias_str);
                merged_worktree = true;
            }
        } else if !existing.linked_worktree_sources.is_empty() {
            // Main checkout arrived after a linked worktree had already registered the project.
            merged_worktree = true;
        }
        if merged_worktree {
            collector.deduplicated_worktrees += 1;
        }
        if !existing.source_origins.contains(&input.origin) {
            existing.source_origins.push(input.origin.clone());
        }
        if existing.project_id.is_none() {
            existing.project_id = input.project_id;
        }
        if existing.label.is_none() {
            existing.label = input.label;
        }

        // Check if two DIFFERENT source state directories claim the same canonical repo!
        if let (Some(prev_src), Some(new_src)) = (
            existing.source_state_dir.as_deref(),
            &input.source_state_dir,
        ) {
            let prev_canon = fs::canonicalize(prev_src).unwrap_or_else(|_| PathBuf::from(prev_src));
            let new_canon = fs::canonicalize(new_src).unwrap_or_else(|_| new_src.clone());
            if prev_canon != new_canon {
                let msg = format!(
                    "multiple distinct legacy state directories map to the same canonical project ({} vs {}); select one source explicitly",
                    prev_canon.display(),
                    new_canon.display()
                );
                existing.status = MappingStatus::Ambiguous;
                existing.diagnostics.push(bound_redacted(&msg));
                if let Some(cand) = collector.staged_project_candidates.get_mut(&group_key) {
                    cand.status = MappingStatus::Ambiguous;
                }
                collector.push_ambiguous(new_src, "ambiguous_multiple_sources", &msg);
            }
        }
        return;
    }

    let Some(ref src_state_dir) = input.source_state_dir else {
        return;
    };

    let is_backup = fs::symlink_metadata(src_state_dir.join(SNAPSHOT_MANIFEST_FILENAME)).is_ok();
    let probe = if is_backup {
        probe_snapshot_backup_dir(src_state_dir)
    } else {
        probe_state_dir(src_state_dir)
    };

    let mut entry_diags: Vec<String> = Vec::new();
    let mut has_blocking_error = false;

    if let Some(ref amb_msg) = input.force_ambiguous {
        entry_diags.push(bound_redacted(amb_msg));
    }

    for (sev, code, msg) in &probe.diagnostics {
        if *sev == DiagnosticSeverity::Error {
            has_blocking_error = true;
        }
        entry_diags.push(bound_redacted(msg));
        if matches!(
            probe.format,
            PinnedFormat::Unsupported | PinnedFormat::Corrupt
        ) && *sev == DiagnosticSeverity::Error
        {
            collector.push_unsupported(src_state_dir, code, msg);
        } else if probe.format == PinnedFormat::Ambiguous && *sev == DiagnosticSeverity::Error {
            collector.push_ambiguous(src_state_dir, code, msg);
        } else {
            collector.push_diagnostic(*sev, *code, Some(src_state_dir), None, msg);
        }
    }

    if input.canonical_repo_root.is_some() && !input.repo_exists_on_disk {
        let msg = format!(
            "mapped repository root is not present on local disk ({}); linked-worktree resolution cannot be verified locally",
            input
                .canonical_repo_root
                .as_ref()
                .map_or_else(String::new, |p| p.display().to_string())
        );
        entry_diags.push(bound_redacted(&msg));
        collector.push_diagnostic(
            DiagnosticSeverity::Warning,
            "repository_root_not_mounted",
            Some(src_state_dir),
            None,
            &msg,
        );
    }

    // Resolve target Rust workspace key & state directory (never creating directories).
    let (target_workspace_key, target_state_dir) = resolve_target_for_project(
        collector,
        input.canonical_repo_root.as_deref(),
        input.repo_exists_on_disk,
        src_state_dir,
        &mut entry_diags,
        &mut has_blocking_error,
    );

    // Check source-vs-target overlap (must never overlap or nest).
    if let Some(ref tgt_dir) = target_state_dir
        && paths_overlap(src_state_dir, tgt_dir)
    {
        let msg = format!(
            "source state directory {} overlaps target Rust state directory {}",
            src_state_dir.display(),
            tgt_dir.display()
        );
        has_blocking_error = true;
        entry_diags.push(bound_redacted(&msg));
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "source_target_overlap",
            Some(src_state_dir),
            Some(tgt_dir),
            &msg,
        );
    }

    // Inspect target existence & conflicts read-only.
    let (target_exists, conflict, unsafe_target) = match target_state_dir {
        Some(ref tgt) => inspect_target_state_conflict(tgt, collector.replace_requested),
        None => (false, None, None),
    };
    if let Some(unsafe_msg) = unsafe_target {
        has_blocking_error = true;
        entry_diags.push(bound_redacted(&unsafe_msg));
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "unsafe_target_path",
            Some(src_state_dir),
            target_state_dir.as_deref(),
            &unsafe_msg,
        );
    }

    // Inspect active/unverifiable source claims read-only (zero disk writes, zero source locks)
    // so preview explicitly surfaces active claim blockers before `--stage`/`--apply`.
    let mut active_claim_blockers: Vec<ActiveClaimBlocker> = Vec::new();
    let mut claim_blocked = false;
    if !has_blocking_error
        && matches!(
            probe.format,
            PinnedFormat::PythonAnvilV28
                | PinnedFormat::RustV2State
                | PinnedFormat::RustSnapshotBackupV1
        )
    {
        match inspect_source_claims_readonly(
            src_state_dir,
            probe.format,
            collector.prd_filter.as_deref(),
        ) {
            SourceClaimPreviewStatus::Clear => {}
            SourceClaimPreviewStatus::Blocked { mut blockers } => {
                blockers.truncate(MAX_ACTIVE_CLAIM_BLOCKERS_REPORTED);
                let msg = format!(
                    "source has {} active claim/lock blocker(s); release or finish active source claims before import",
                    blockers.len()
                );
                claim_blocked = true;
                active_claim_blockers = blockers;
                entry_diags.push(bound_redacted(&msg));
                collector.push_diagnostic(
                    DiagnosticSeverity::Error,
                    "active_source_claims",
                    Some(src_state_dir),
                    target_state_dir.as_deref(),
                    &msg,
                );
            }
            SourceClaimPreviewStatus::Unverifiable { reason } => {
                let msg = format!("unable to verify source claim quiescence: {reason}");
                claim_blocked = true;
                entry_diags.push(bound_redacted(&msg));
                collector.push_diagnostic(
                    DiagnosticSeverity::Error,
                    "unverifiable_source_claims",
                    Some(src_state_dir),
                    target_state_dir.as_deref(),
                    &msg,
                );
            }
        }
    }

    let blocked_only_by_claims = claim_blocked
        && !has_blocking_error
        && input.force_ambiguous.is_none()
        && target_state_dir.is_some();
    if claim_blocked {
        has_blocking_error = true;
    }

    // Filter discovered PRDs if `--prd` was specified.
    let filtered_prds = if let Some(ref flt) = collector.prd_filter {
        let matched: Vec<String> = probe.prds.iter().filter(|p| *p == flt).cloned().collect();
        if matched.is_empty() && !probe.prds.is_empty() {
            let msg = format!(
                "selected `--prd {flt}` was not found among discovered PRDs ({})",
                probe.prds.join(", ")
            );
            entry_diags.push(bound_redacted(&msg));
            collector.push_missing(src_state_dir, "selected_prd_missing", &msg);
        }
        matched
    } else {
        probe.prds
    };

    let status = if input.force_ambiguous.is_some() {
        MappingStatus::Ambiguous
    } else {
        match probe.format {
            PinnedFormat::Ambiguous => MappingStatus::Ambiguous,
            PinnedFormat::Unsupported | PinnedFormat::Corrupt => MappingStatus::Unsupported,
            PinnedFormat::Missing => MappingStatus::Missing,
            _ if has_blocking_error || target_state_dir.is_none() => MappingStatus::Blocked,
            _ if conflict.is_some() => {
                if collector.replace_requested {
                    MappingStatus::ReplacePreview
                } else {
                    MappingStatus::Conflict
                }
            }
            _ => MappingStatus::Mapped,
        }
    };

    let mut linked_worktree_sources = Vec::new();
    if let Some(ref alias) = input.linked_worktree_source {
        linked_worktree_sources.push(redact_text(&alias.display().to_string()));
    }

    let resolved_project_key = target_workspace_key
        .clone()
        .unwrap_or_else(|| group_key.clone());

    collector.staged_project_candidates.insert(
        group_key.clone(),
        StagedProjectCandidate {
            project_key: resolved_project_key.clone(),
            source_state_dir: src_state_dir.clone(),
            target_workspace_key: target_workspace_key.clone(),
            target_state_dir: target_state_dir.clone(),
            detected_format: probe.format,
            target_exists,
            status,
            blocked_only_by_claims,
        },
    );

    collector.projects.insert(
        group_key.clone(),
        ProjectMappingEntry {
            project_key: resolved_project_key,
            project_id: input.project_id,
            label: input.label,
            repo_root: input
                .canonical_repo_root
                .as_ref()
                .map(|p| redact_text(&p.display().to_string())),
            mapped_from_repo_root: input
                .mapped_from_repo_root
                .as_ref()
                .map(|p| redact_text(&p.display().to_string())),
            linked_worktree_sources,
            source_origins: vec![input.origin],
            source_state_dir: Some(redact_text(&src_state_dir.display().to_string())),
            detected_format: probe.format,
            detected_sqlite_user_version: probe.sqlite_user_version,
            discovered_prds: filtered_prds,
            target_workspace_key,
            target_state_dir: target_state_dir.map(|p| redact_text(&p.display().to_string())),
            target_exists,
            conflict,
            active_claim_blockers,
            status,
            diagnostics: entry_diags,
        },
    );
}

fn resolve_target_for_project(
    collector: &mut PreviewCollector,
    canonical_repo_root: Option<&Path>,
    repo_exists_on_disk: bool,
    src_state_dir: &Path,
    entry_diags: &mut Vec<String>,
    has_blocking_error: &mut bool,
) -> (Option<String>, Option<PathBuf>) {
    if let Some(ref explicit_state) = collector.direct_state_dir {
        let key = canonical_repo_root.map(workspace_key_for_root);
        return (key, Some(explicit_state.clone()));
    }

    let Some(repo_root) = canonical_repo_root else {
        *has_blocking_error = true;
        return (None, None);
    };

    let key = workspace_key_for_root(repo_root);
    match collector.layout {
        StateLayout::Home => {
            let Some(ref rh) = collector.rust_home else {
                let msg = "cannot resolve Rust home layout without `ANVIL_RS_HOME` or `HOME`";
                *has_blocking_error = true;
                entry_diags.push(msg.to_owned());
                collector.push_diagnostic(
                    DiagnosticSeverity::Error,
                    "rust_home_unavailable",
                    Some(src_state_dir),
                    None,
                    msg,
                );
                return (Some(key), None);
            };
            if repo_exists_on_disk {
                match resolve_workspace_paths_in_rust_home(repo_root, rh, StateLayout::Home) {
                    Ok(paths) => (Some(paths.workspace_key), Some(paths.state_dir)),
                    Err(err) => {
                        let msg = bound_redacted(&err.to_string());
                        *has_blocking_error = true;
                        entry_diags.push(msg.clone());
                        collector.push_diagnostic(
                            DiagnosticSeverity::Error,
                            "target_resolution_failed",
                            Some(src_state_dir),
                            None,
                            &msg,
                        );
                        (Some(key), None)
                    }
                }
            } else {
                let st_dir = rh.join("workspaces").join(&key).join(ANVIL_STATE_DIRNAME);
                (Some(key), Some(st_dir))
            }
        }
        StateLayout::Local => {
            if !repo_exists_on_disk {
                let msg = format!(
                    "cannot target `--layout local` because repository root {} does not exist on disk",
                    repo_root.display()
                );
                *has_blocking_error = true;
                entry_diags.push(bound_redacted(&msg));
                collector.push_missing(src_state_dir, "local_target_repo_missing", &msg);
                return (Some(key), None);
            }
            match resolve_workspace_paths_in_rust_home(repo_root, Path::new(""), StateLayout::Local)
            {
                Ok(paths) => (Some(paths.workspace_key), Some(paths.state_dir)),
                Err(err) => {
                    let msg = bound_redacted(&err.to_string());
                    *has_blocking_error = true;
                    entry_diags.push(msg.clone());
                    collector.push_diagnostic(
                        DiagnosticSeverity::Error,
                        "target_resolution_failed",
                        Some(src_state_dir),
                        None,
                        &msg,
                    );
                    (Some(key), None)
                }
            }
        }
    }
}

fn resolve_target_state_dir_for_standalone_prd(
    collector: &PreviewCollector,
    working_dir: &Path,
) -> Result<PathBuf, String> {
    if let Some(ref explicit) = collector.direct_state_dir {
        return Ok(explicit.clone());
    }
    let repo_candidate = collector.target_root.as_deref().unwrap_or(working_dir);
    let canonical = canonicalize_repo_root(repo_candidate).map_err(|err| {
        format!(
            "cannot resolve target repository root {}: {err}",
            repo_candidate.display()
        )
    })?;
    match collector.layout {
        StateLayout::Home => {
            let rh = collector.rust_home.as_ref().ok_or_else(|| {
                "cannot resolve Rust home layout without `ANVIL_RS_HOME` or `HOME`".to_owned()
            })?;
            resolve_workspace_paths_in_rust_home(&canonical, rh, StateLayout::Home)
                .map(|p| p.state_dir)
                .map_err(|err| err.to_string())
        }
        StateLayout::Local => {
            resolve_workspace_paths_in_rust_home(&canonical, Path::new(""), StateLayout::Local)
                .map(|p| p.state_dir)
                .map_err(|err| err.to_string())
        }
    }
}

fn inspect_target_state_conflict(
    target_state_dir: &Path,
    replace_requested: bool,
) -> (bool, Option<TargetConflictInfo>, Option<String>) {
    if let Err(msg) = validate_no_symlink_ancestors(target_state_dir, "target state directory") {
        return (true, None, Some(msg));
    }
    match fs::symlink_metadata(target_state_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (false, None, None),
        Err(err) => (
            false,
            None,
            Some(format!(
                "unable to inspect target directory {}: {err}",
                target_state_dir.display()
            )),
        ),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return (
                    true,
                    None,
                    Some(format!(
                        "refusing symlink or non-directory target state path: {}",
                        target_state_dir.display()
                    )),
                );
            }

            let mut existing_entries = Vec::new();
            if let Ok(entries) = fs::read_dir(target_state_dir) {
                for entry in entries.flatten().take(MAX_INVENTORY_ENTRIES) {
                    existing_entries.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
            existing_entries.sort();

            let existing_prds = list_managed_prds_readonly(target_state_dir);

            let (existing_artifacts, removed_on_replace) =
                match collect_target_relative_artifacts(target_state_dir) {
                    Ok(pair) => pair,
                    Err(msg) => return (true, None, Some(msg)),
                };

            let has_state = existing_entries.iter().any(|name| {
                matches!(
                    name.as_str(),
                    EVENTS_LOG_FILENAME
                        | STATE_DB_FILENAME
                        | MANAGED_PRDS_DIRNAME
                        | IMPORT_RECEIPT_FILENAME
                        | "config.yaml"
                )
            }) || !existing_prds.is_empty()
                || !removed_on_replace.is_empty();

            if !has_state {
                return (false, None, None);
            }

            let current_revision = inspect_target_revision_readonly(target_state_dir);

            let remediation = if replace_requested {
                "replacement previewed; explicit `--replace --apply` will back up existing Rust destination as a unit and replace it after staging and target quiescence checks".to_owned()
            } else {
                "destination Rust workspace already exists and is protected by default; identical receipts return a no-op, otherwise pass `--replace --apply` to back up and replace as a unit".to_owned()
            };

            (
                true,
                Some(TargetConflictInfo {
                    kind: "target_already_exists",
                    replace_requested,
                    existing_entries,
                    existing_prds,
                    existing_artifacts,
                    removed_on_replace,
                    current_revision,
                    remediation,
                }),
                None,
            )
        }
    }
}

fn inspect_source_claims_readonly(
    src_state_dir: &Path,
    format: PinnedFormat,
    prd_filter: Option<&str>,
) -> SourceClaimPreviewStatus {
    match format {
        PinnedFormat::PythonAnvilV28 => {
            inspect_python_v28_claims_immutable(src_state_dir.join(STATE_DB_FILENAME), prd_filter)
        }
        PinnedFormat::RustV2State => {
            let db_path = src_state_dir.join(STATE_DB_FILENAME);
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = db_path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = PathBuf::from(sidecar);
                match fs::symlink_metadata(&sidecar_path) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return SourceClaimPreviewStatus::Unverifiable {
                            reason: format!(
                                "unable to inspect SQLite sidecar {}: {err}",
                                sidecar_path.display()
                            ),
                        };
                    }
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_file() {
                            return SourceClaimPreviewStatus::Unverifiable {
                                reason: format!(
                                    "refusing symlink or non-regular SQLite sidecar {}",
                                    sidecar_path.display()
                                ),
                            };
                        }
                        if suffix == "-wal" && meta.len() > 0 {
                            return SourceClaimPreviewStatus::Unverifiable {
                                reason: format!(
                                    "source SQLite WAL sidecar {} is non-empty ({} bytes); checkpoint or stop active writers first",
                                    sidecar_path.display(),
                                    meta.len()
                                ),
                            };
                        }
                    }
                }
            }
            inspect_rust_events_claims_in_memory(src_state_dir.join(EVENTS_LOG_FILENAME))
        }
        PinnedFormat::RustSnapshotBackupV1 => {
            inspect_rust_events_claims_in_memory(src_state_dir.join(EVENTS_LOG_FILENAME))
        }
        _ => SourceClaimPreviewStatus::Clear,
    }
}

fn collect_target_relative_artifacts(
    target_state_dir: &Path,
) -> Result<(Vec<String>, Vec<String>), String> {
    let mut all_files: Vec<String> = Vec::new();
    let mut non_core_artifacts: Vec<String> = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(target_state_dir.to_path_buf(), String::new())];

    while let Some((dir, prefix)) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|err| format!("unable to read target directory {}: {err}", dir.display()))?;
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| {
                format!(
                    "unable to enumerate target directory {}: {err}",
                    dir.display()
                )
            })?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(format!(
                    "refusing non-UTF-8 entry inside target state directory {}",
                    dir.display()
                ));
            };
            children.push((name, entry.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in children {
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                format!("unable to inspect target path {}: {err}", path.display())
            })?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink inside target state directory: {}",
                    path.display()
                ));
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if meta.is_dir() {
                stack.push((path, rel));
            } else if meta.is_file() {
                if all_files.len() >= MAX_INVENTORY_ENTRIES {
                    return Err(format!(
                        "target state directory {} exceeds maximum bounded file count of {MAX_INVENTORY_ENTRIES} files; refusing truncated inventory/backup",
                        target_state_dir.display()
                    ));
                }
                let is_core = matches!(
                    rel.as_str(),
                    EVENTS_LOG_FILENAME
                        | STATE_DB_FILENAME
                        | STATE_LOCK_FILENAME
                        | IMPORT_RECEIPT_FILENAME
                        | "state.db-wal"
                        | "state.db-shm"
                );
                if !is_core {
                    non_core_artifacts.push(rel.clone());
                }
                all_files.push(rel);
            } else {
                return Err(format!(
                    "refusing non-regular file inside target state directory: {}",
                    path.display()
                ));
            }
        }
    }

    all_files.sort();
    non_core_artifacts.sort();
    Ok((non_core_artifacts, all_files))
}

fn inspect_target_revision_readonly(target_state_dir: &Path) -> Option<TargetRevisionSnapshot> {
    let events_path = target_state_dir.join(EVENTS_LOG_FILENAME);
    let mut events_sha256: Option<String> = None;
    let mut last_event_seq: Option<u64> = None;
    let mut last_event_id: Option<String> = None;

    if let Ok(bytes) = read_regular_file_bounded(&events_path, MAX_STAGED_EVENTS_BYTES) {
        let sha = sha256_hex(&bytes);
        if let Some((seq, eid)) = parse_last_event_metadata(&bytes) {
            last_event_seq = Some(seq);
            last_event_id = eid;
        }
        events_sha256 = Some(sha);
    }

    let receipt = read_import_receipt_readonly(target_state_dir)
        .ok()
        .flatten();
    let (state_sha256, imported_receipt_id, imported_source_fingerprint) = match receipt {
        Some(r) => {
            let state_matches_live = events_sha256.as_deref()
                == Some(r.imported_events_sha256.as_str())
                && last_event_seq == Some(r.imported_last_event_seq);
            (
                state_matches_live.then_some(r.imported_state_sha256),
                Some(r.import_id),
                Some(r.source_fingerprint),
            )
        }
        None => (None, None, None),
    };

    let revision_id = match (last_event_seq, events_sha256.as_deref()) {
        (Some(seq), Some(sha)) => Some(format!("seq:{seq}:events:{sha}")),
        (None, Some(sha)) => Some(format!("events:{sha}")),
        _ => None,
    };

    if events_sha256.is_none() && last_event_seq.is_none() && imported_receipt_id.is_none() {
        return None;
    }

    Some(TargetRevisionSnapshot {
        state_sha256,
        events_sha256,
        last_event_seq,
        last_event_id,
        imported_receipt_id,
        imported_source_fingerprint,
        revision_id,
    })
}

fn parse_last_event_metadata(events_bytes: &[u8]) -> Option<(u64, Option<String>)> {
    let mut last_line: Option<&[u8]> = None;
    for raw_line in events_bytes.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_ws(raw_line);
        if !trimmed.is_empty() {
            last_line = Some(trimmed);
        }
    }
    let line = last_line?;
    let val: Value = serde_json::from_slice(line).ok()?;
    let seq = val.get("seq").and_then(Value::as_u64)?;
    let eid = val
        .get("event_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some((seq, eid))
}

fn read_import_receipt_readonly(state_dir: &Path) -> Result<Option<ImportReceipt>, String> {
    let receipt_path = state_dir.join(IMPORT_RECEIPT_FILENAME);
    match fs::symlink_metadata(&receipt_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "unable to inspect `{IMPORT_RECEIPT_FILENAME}` in {}: {err}",
                state_dir.display()
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(format!(
                "refusing symlink or non-regular `{IMPORT_RECEIPT_FILENAME}` in {}",
                state_dir.display()
            ));
        }
        Ok(_) => {}
    }
    let raw = read_regular_file_bounded(&receipt_path, MAX_MANIFEST_BYTES)?;
    let parsed: ImportReceipt = serde_json::from_slice(&raw)
        .map_err(|err| format!("malformed `{IMPORT_RECEIPT_FILENAME}`: {err}"))?;
    if parsed.receipt_version != IMPORT_RECEIPT_VERSION {
        return Err(format!(
            "unsupported `{IMPORT_RECEIPT_FILENAME}` version {}",
            parsed.receipt_version
        ));
    }
    Ok(Some(parsed))
}

fn probe_snapshot_backup_dir(dir: &Path) -> StateDirProbe {
    let mut diagnostics = Vec::new();
    let manifest_path = dir.join(SNAPSHOT_MANIFEST_FILENAME);
    let raw = match read_regular_file_bounded(&manifest_path, MAX_MANIFEST_BYTES) {
        Ok(b) => b,
        Err(msg) => {
            diagnostics.push((DiagnosticSeverity::Error, "corrupt_snapshot_backup", msg));
            return StateDirProbe {
                format: PinnedFormat::Corrupt,
                sqlite_user_version: None,
                prds: Vec::new(),
                diagnostics,
            };
        }
    };

    let manifest: BackupManifestProbe = match serde_json::from_slice(&raw) {
        Ok(m) => m,
        Err(_) => {
            diagnostics.push((
                DiagnosticSeverity::Error,
                "corrupt_snapshot_backup",
                format!(
                    "malformed `{SNAPSHOT_MANIFEST_FILENAME}` in {}",
                    dir.display()
                ),
            ));
            return StateDirProbe {
                format: PinnedFormat::Corrupt,
                sqlite_user_version: None,
                prds: Vec::new(),
                diagnostics,
            };
        }
    };

    if manifest.manifest_version != SNAPSHOT_MANIFEST_SCHEMA_VERSION
        || manifest.schema_version != SCHEMA_VERSION
    {
        diagnostics.push((
            DiagnosticSeverity::Error,
            "unsupported_snapshot_version",
            format!(
                "unsupported snapshot manifest (manifest_version={}, schema_version={}) in {} (expected manifest v{SNAPSHOT_MANIFEST_SCHEMA_VERSION}, schema v{SCHEMA_VERSION})",
                manifest.manifest_version,
                manifest.schema_version,
                dir.display()
            ),
        ));
        return StateDirProbe {
            format: PinnedFormat::Unsupported,
            sqlite_user_version: Some(manifest.schema_version),
            prds: Vec::new(),
            diagnostics,
        };
    }

    let db_path = dir.join(SNAPSHOT_DB_FILENAME);
    let events_path = dir.join(SNAPSHOT_EVENTS_FILENAME);
    if !is_regular_non_symlink_file(&db_path) || !is_regular_non_symlink_file(&events_path) {
        diagnostics.push((
            DiagnosticSeverity::Error,
            "corrupt_snapshot_backup",
            format!(
                "snapshot backup {} is missing regular `{SNAPSHOT_DB_FILENAME}` or `{SNAPSHOT_EVENTS_FILENAME}`",
                dir.display()
            ),
        ));
        return StateDirProbe {
            format: PinnedFormat::Corrupt,
            sqlite_user_version: None,
            prds: Vec::new(),
            diagnostics,
        };
    }

    let db_ver = match read_sqlite_user_version_readonly(&db_path) {
        Ok(Some(v)) if v == SCHEMA_VERSION => Some(v),
        Ok(Some(v)) => {
            diagnostics.push((
                DiagnosticSeverity::Error,
                "unsupported_source_format",
                format!(
                    "snapshot backup {} database has SQLite user_version={v}, expected Rust v{SCHEMA_VERSION}",
                    dir.display()
                ),
            ));
            return StateDirProbe {
                format: PinnedFormat::Unsupported,
                sqlite_user_version: Some(v),
                prds: Vec::new(),
                diagnostics,
            };
        }
        Ok(None) | Err(_) => {
            diagnostics.push((
                DiagnosticSeverity::Error,
                "corrupt_snapshot_backup",
                format!(
                    "snapshot backup {} contains corrupt or unreadable SQLite file",
                    dir.display()
                ),
            ));
            return StateDirProbe {
                format: PinnedFormat::Corrupt,
                sqlite_user_version: None,
                prds: Vec::new(),
                diagnostics,
            };
        }
    };

    let prds = list_managed_prds_readonly(dir);
    StateDirProbe {
        format: PinnedFormat::RustSnapshotBackupV1,
        sqlite_user_version: db_ver,
        prds,
        diagnostics,
    }
}

fn probe_state_dir(state_dir: &Path) -> StateDirProbe {
    let mut diagnostics = Vec::new();

    match fs::symlink_metadata(state_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) => {
            diagnostics.push((
                DiagnosticSeverity::Error,
                "symlink_rejected",
                format!(
                    "refusing symlinked or non-directory state source: {}",
                    state_dir.display()
                ),
            ));
            return StateDirProbe {
                format: PinnedFormat::Unsupported,
                sqlite_user_version: None,
                prds: Vec::new(),
                diagnostics,
            };
        }
        Err(err) => {
            diagnostics.push((
                DiagnosticSeverity::Error,
                "source_unreadable",
                format!("unable to inspect state dir {}: {err}", state_dir.display()),
            ));
            return StateDirProbe {
                format: PinnedFormat::Missing,
                sqlite_user_version: None,
                prds: Vec::new(),
                diagnostics,
            };
        }
    }

    let prds = list_managed_prds_readonly(state_dir);

    // Check legacy pre-state.db files (`anvil.db`, `tasks.db`).
    for legacy_db in ["anvil.db", "tasks.db"] {
        if fs::symlink_metadata(state_dir.join(legacy_db)).is_ok() {
            diagnostics.push((
                DiagnosticSeverity::Error,
                "unsupported_source_format",
                format!(
                    "unsupported legacy database `{legacy_db}` found in {}; only pinned Python schema v{PINNED_PYTHON_SCHEMA_VERSION} (`state.db`) and native Rust v{SCHEMA_VERSION} formats are supported",
                    state_dir.display()
                ),
            ));
            return StateDirProbe {
                format: PinnedFormat::Unsupported,
                sqlite_user_version: None,
                prds,
                diagnostics,
            };
        }
    }

    let db_path = state_dir.join(STATE_DB_FILENAME);
    let events_path = state_dir.join(EVENTS_LOG_FILENAME);

    let db_present = fs::symlink_metadata(&db_path).is_ok();
    let events_present = fs::symlink_metadata(&events_path).is_ok();

    if !db_present && !events_present {
        diagnostics.push((
            DiagnosticSeverity::Error,
            "unsupported_source_format",
            format!(
                "source state directory {} contains neither `{STATE_DB_FILENAME}` nor `{EVENTS_LOG_FILENAME}`",
                state_dir.display()
            ),
        ));
        return StateDirProbe {
            format: PinnedFormat::Unsupported,
            sqlite_user_version: None,
            prds,
            diagnostics,
        };
    }

    // 1. Inspect `state.db` header strictly read-only via `O_NOFOLLOW` (zero SQLite open, zero `-shm`/`-wal`).
    let mut sqlite_ver: Option<u32> = None;
    let mut db_engine: Option<PinnedFormat> = None;
    if db_present {
        match read_sqlite_user_version_readonly(&db_path) {
            Ok(Some(v)) => {
                sqlite_ver = Some(v);
                if v == PINNED_PYTHON_SCHEMA_VERSION {
                    db_engine = Some(PinnedFormat::PythonAnvilV28);
                } else if v == SCHEMA_VERSION {
                    db_engine = Some(PinnedFormat::RustV2State);
                } else {
                    diagnostics.push((
                        DiagnosticSeverity::Error,
                        "unsupported_source_format",
                        format!(
                            "unsupported SQLite schema user_version={v} in {} (pinned formats: Python v{PINNED_PYTHON_SCHEMA_VERSION} or Rust v{SCHEMA_VERSION})",
                            db_path.display()
                        ),
                    ));
                    return StateDirProbe {
                        format: PinnedFormat::Unsupported,
                        sqlite_user_version: Some(v),
                        prds,
                        diagnostics,
                    };
                }
            }
            Ok(None) => {
                diagnostics.push((
                    DiagnosticSeverity::Error,
                    "corrupt_source",
                    format!(
                        "corrupt or non-SQLite `{STATE_DB_FILENAME}` header in {}",
                        state_dir.display()
                    ),
                ));
                return StateDirProbe {
                    format: PinnedFormat::Corrupt,
                    sqlite_user_version: None,
                    prds,
                    diagnostics,
                };
            }
            Err(msg) => {
                diagnostics.push((DiagnosticSeverity::Error, "symlink_rejected", msg));
                return StateDirProbe {
                    format: PinnedFormat::Unsupported,
                    sqlite_user_version: None,
                    prds,
                    diagnostics,
                };
            }
        }
    }

    // 2. Inspect `events.jsonl` first non-empty line via bounded `O_NOFOLLOW` read.
    let mut events_engine: Option<PinnedFormat> = None;
    if events_present {
        match probe_events_log_format(&events_path) {
            EventsProbeOutcome::RustV2 => {
                events_engine = Some(PinnedFormat::RustV2State);
            }
            EventsProbeOutcome::PythonJsonl => {
                events_engine = Some(PinnedFormat::PythonAnvilV28);
            }
            EventsProbeOutcome::Corrupt(code, msg) => {
                diagnostics.push((DiagnosticSeverity::Error, code, msg));
                return StateDirProbe {
                    format: PinnedFormat::Corrupt,
                    sqlite_user_version: sqlite_ver,
                    prds,
                    diagnostics,
                };
            }
        }
    }

    // 3. Cross-check `state.db` and `events.jsonl` consistency (reject mixed/ambiguous engines!).
    match (db_engine, events_engine) {
        (Some(PinnedFormat::RustV2State), Some(PinnedFormat::PythonAnvilV28))
        | (Some(PinnedFormat::PythonAnvilV28), Some(PinnedFormat::RustV2State)) => {
            diagnostics.push((
                DiagnosticSeverity::Error,
                "ambiguous_mixed_engine_state",
                format!(
                    "ambiguous mixed-engine state in {}: `{STATE_DB_FILENAME}` and `{EVENTS_LOG_FILENAME}` belong to different Anvil engines",
                    state_dir.display()
                ),
            ));
            StateDirProbe {
                format: PinnedFormat::Ambiguous,
                sqlite_user_version: sqlite_ver,
                prds,
                diagnostics,
            }
        }
        (Some(fmt), _) => StateDirProbe {
            format: fmt,
            sqlite_user_version: sqlite_ver,
            prds,
            diagnostics,
        },
        (None, Some(PinnedFormat::RustV2State)) => StateDirProbe {
            format: PinnedFormat::RustV2State,
            sqlite_user_version: None,
            prds,
            diagnostics,
        },
        (None, Some(PinnedFormat::PythonAnvilV28)) => {
            diagnostics.push((
                DiagnosticSeverity::Error,
                "ambiguous_source_format",
                format!(
                    "source {} has Python-style `{EVENTS_LOG_FILENAME}` without a pinned v{PINNED_PYTHON_SCHEMA_VERSION} `{STATE_DB_FILENAME}`",
                    state_dir.display()
                ),
            ));
            StateDirProbe {
                format: PinnedFormat::Ambiguous,
                sqlite_user_version: None,
                prds,
                diagnostics,
            }
        }
        (None, _) => StateDirProbe {
            format: PinnedFormat::Unsupported,
            sqlite_user_version: None,
            prds,
            diagnostics,
        },
    }
}

enum EventsProbeOutcome {
    RustV2,
    PythonJsonl,
    Corrupt(&'static str, String),
}

fn probe_events_log_format(events_path: &Path) -> EventsProbeOutcome {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match opts.open(events_path) {
        Ok(f) => f,
        Err(err) => {
            return EventsProbeOutcome::Corrupt(
                "symlink_rejected",
                format!(
                    "refusing symlinked or unreadable event log {}: {err}",
                    events_path.display()
                ),
            );
        }
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return EventsProbeOutcome::Corrupt(
            "symlink_rejected",
            format!("refusing non-regular event log: {}", events_path.display()),
        );
    }

    let mut buf = Vec::new();
    let limit = (MAX_EVENT_LINE_PROBE_BYTES as u64).saturating_add(1);
    if let Err(err) = file.take(limit).read_to_end(&mut buf) {
        return EventsProbeOutcome::Corrupt(
            "corrupt_source",
            format!("failed reading event log {}: {err}", events_path.display()),
        );
    }
    if buf.len() > MAX_EVENT_LINE_PROBE_BYTES && !buf.contains(&b'\n') {
        return EventsProbeOutcome::Corrupt(
            "corrupt_source",
            format!(
                "oversized first line (>{MAX_EVENT_LINE_PROBE_BYTES} bytes) in event log {}",
                events_path.display()
            ),
        );
    }

    let first_line_bytes = buf
        .split(|&b| b == b'\n')
        .map(trim_ascii_ws)
        .find(|line| !line.is_empty());
    let Some(raw_line) = first_line_bytes else {
        return EventsProbeOutcome::Corrupt(
            "corrupt_source",
            format!("empty event log at {}", events_path.display()),
        );
    };
    let Ok(line_str) = std::str::from_utf8(raw_line) else {
        return EventsProbeOutcome::Corrupt(
            "corrupt_source",
            format!("non-UTF-8 event log at {}", events_path.display()),
        );
    };

    if serde_json::from_str::<Event>(line_str).is_ok() {
        return EventsProbeOutcome::RustV2;
    }

    // Check if it is a valid Python Anvil JSON object event line (`event_type` / `type` + `timestamp`/`id`).
    match serde_json::from_str::<Value>(line_str) {
        Ok(Value::Object(map))
            if map.contains_key("event_type")
                || map.contains_key("type")
                || map.contains_key("seq") =>
        {
            EventsProbeOutcome::PythonJsonl
        }
        _ => EventsProbeOutcome::Corrupt(
            "corrupt_source",
            format!(
                "unrecognized or malformed JSON event record in {}",
                events_path.display()
            ),
        ),
    }
}

fn inspect_home_config_candidates(collector: &mut PreviewCollector, home_dir: &Path) {
    let web_dir_safe = is_non_symlink_dir(&home_dir.join("web"));
    let mut candidates = vec![
        (home_dir.join("config.yaml"), "home"),
        (home_dir.join("web-settings.yaml"), "home"),
        (home_dir.join("serve-catalog.json"), "home"),
    ];
    if web_dir_safe {
        candidates.push((home_dir.join("web").join("config.json"), "home"));
    } else if fs::symlink_metadata(home_dir.join("web")).is_ok() {
        let web_dir = home_dir.join("web");
        collector.push_unsupported(
            &web_dir,
            "symlink_rejected",
            format!(
                "refusing symlink or non-directory home web path: {}",
                web_dir.display()
            ),
        );
    }
    for (path, scope) in candidates {
        if fs::symlink_metadata(&path).is_ok() {
            classify_config_file(collector, &path, scope, None);
        }
    }
}

fn inspect_project_config_candidate(
    collector: &mut PreviewCollector,
    source_state_dir: &Path,
    canonical_repo_root: Option<&Path>,
) {
    let cfg_path = source_state_dir.join("config.yaml");
    if fs::symlink_metadata(&cfg_path).is_ok() {
        classify_config_file(collector, &cfg_path, "project", canonical_repo_root);
    }
}

/// Classify a configuration file by pinned schema AND stage its verified Rust transformation.
///
/// SECURITY INVARIANT: Never displays, echoes, or embeds file contents, key values, or secrets
/// in any output field or diagnostic string.
fn classify_config_file(
    collector: &mut PreviewCollector,
    path: &Path,
    scope: &'static str,
    project_repo_root: Option<&Path>,
) {
    let src_str = redact_text(&path.display().to_string());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    let max_bytes = if file_name == SERVE_CATALOG_FILENAME {
        MAX_SERVE_CATALOG_BYTES
    } else if is_json {
        MAX_WEB_JSON_BYTES
    } else {
        MAX_CONFIG_BYTES
    };

    let raw_bytes = match read_regular_file_bounded(path, max_bytes) {
        Ok(b) => b,
        Err(msg) => {
            collector.configs.push(ConfigInventoryEntry {
                source_path: src_str,
                scope,
                classification: ConfigClassification::MalformedConfig,
                target_path: None,
                target_exists: false,
                contains_secret_indicator: false,
                contents_displayed: false,
                status: MappingStatus::Unsupported,
                note: Some(bound_redacted(&msg)),
            });
            collector.config_blocking_errors.push(bound_redacted(&msg));
            collector.push_unsupported(path, "config_unreadable", &msg);
            return;
        }
    };
    let source_sha256 = sha256_hex(&raw_bytes);

    let Ok(raw_text) = std::str::from_utf8(&raw_bytes) else {
        let msg = format!("configuration file is not valid UTF-8: {}", path.display());
        collector.configs.push(ConfigInventoryEntry {
            source_path: src_str,
            scope,
            classification: ConfigClassification::MalformedConfig,
            target_path: None,
            target_exists: false,
            contains_secret_indicator: false,
            contents_displayed: false,
            status: MappingStatus::Unsupported,
            note: Some("non-UTF-8 configuration file".to_owned()),
        });
        collector.config_blocking_errors.push(bound_redacted(&msg));
        collector.push_unsupported(path, "malformed_config", &msg);
        return;
    };

    let raw_secret_indicator = contains_secret_literal(raw_text);

    if is_json {
        let parsed_val: Value = match serde_json::from_str(raw_text) {
            Ok(v) => v,
            Err(_) => {
                let msg = format!("malformed JSON configuration file: {}", path.display());
                collector.configs.push(ConfigInventoryEntry {
                    source_path: src_str,
                    scope,
                    classification: ConfigClassification::MalformedConfig,
                    target_path: None,
                    target_exists: false,
                    contains_secret_indicator: raw_secret_indicator,
                    contents_displayed: false,
                    status: MappingStatus::Unsupported,
                    note: Some("malformed JSON (contents withheld)".to_owned()),
                });
                collector.config_blocking_errors.push(bound_redacted(&msg));
                collector.push_unsupported(path, "malformed_config", &msg);
                return;
            }
        };
        let has_secret_indicator = value_contains_secret_literal(&parsed_val);

        let (classification, target_path, staged_payload, note) =
            if parsed_val.get("schema_id").and_then(Value::as_str)
                == Some(PINNED_WEB_CONFIG_SCHEMA_ID)
            {
                let tgt = collector
                    .rust_home
                    .as_ref()
                    .map(|rh| rh.join(SERVE_CATALOG_FILENAME));
                let payload = if has_secret_indicator {
                    Err(
                        "configuration contains a disallowed secret literal (contents withheld)"
                            .to_owned(),
                    )
                } else {
                    transform_legacy_web_config_json(collector, path, raw_text).map(|cat| {
                        StagedConfigPayload::ServeCatalogJson {
                            catalog: Box::new(cat),
                        }
                    })
                };
                (
                    ConfigClassification::LegacyWebConfigJsonV1,
                    tgt,
                    Some(payload),
                    Some("pinned legacy web config v1 (contents withheld)".to_owned()),
                )
            } else if file_name == SERVE_CATALOG_FILENAME
                && matches!(
                    parsed_val.get("schema_version").and_then(Value::as_u64),
                    Some(1 | 2)
                )
            {
                let cls = if parsed_val.get("schema_version").and_then(Value::as_u64) == Some(1) {
                    ConfigClassification::RustServeCatalogV1
                } else {
                    ConfigClassification::RustServeCatalogV2
                };
                let tgt = collector
                    .rust_home
                    .as_ref()
                    .map(|rh| rh.join(SERVE_CATALOG_FILENAME));
                let payload = if has_secret_indicator {
                    Err(
                        "configuration contains a disallowed secret literal (contents withheld)"
                            .to_owned(),
                    )
                } else {
                    transform_serve_catalog_json(collector, path, raw_text).map(|cat| {
                        StagedConfigPayload::ServeCatalogJson {
                            catalog: Box::new(cat),
                        }
                    })
                };
                (
                    cls,
                    tgt,
                    Some(payload),
                    Some("pinned Rust serve catalog (contents withheld)".to_owned()),
                )
            } else {
                let msg = format!(
                    "unsupported JSON configuration schema in {} (contents withheld)",
                    path.display()
                );
                collector.config_blocking_errors.push(bound_redacted(&msg));
                collector.push_unsupported(path, "unsupported_config_format", &msg);
                (
                    ConfigClassification::UnsupportedConfigFormat,
                    None,
                    None,
                    Some("unsupported JSON config schema (contents withheld)".to_owned()),
                )
            };

        let (status, target_exists, final_note) = finalize_config_staging(
            collector,
            path,
            &src_str,
            &source_sha256,
            scope,
            classification,
            target_path.as_deref(),
            staged_payload,
            has_secret_indicator,
            note,
        );

        collector.configs.push(ConfigInventoryEntry {
            source_path: src_str,
            scope,
            classification,
            target_path: target_path.map(|p| redact_text(&p.display().to_string())),
            target_exists,
            contains_secret_indicator: has_secret_indicator,
            contents_displayed: false,
            status,
            note: final_note,
        });
        return;
    }

    // YAML configuration classification (uses bounded `serde-saphyr` parser; NEVER echoes contents!).
    let raw_map = match parse_bounded_yaml_default::<BTreeMap<String, Value>>(raw_text) {
        Ok(m) => m,
        Err(_) => {
            let msg = format!(
                "malformed or unsafe YAML configuration file: {} (contents withheld)",
                path.display()
            );
            collector.configs.push(ConfigInventoryEntry {
                source_path: src_str,
                scope,
                classification: ConfigClassification::MalformedConfig,
                target_path: None,
                target_exists: false,
                contains_secret_indicator: raw_secret_indicator,
                contents_displayed: false,
                status: MappingStatus::Unsupported,
                note: Some("malformed YAML (contents withheld)".to_owned()),
            });
            collector.config_blocking_errors.push(bound_redacted(&msg));
            collector.push_unsupported(path, "malformed_config", &msg);
            return;
        }
    };
    let has_secret_indicator = map_contains_secret_literal(&raw_map);

    let cli_parsed = parse_bounded_yaml_default::<ConfigLayer>(raw_text);
    let web_parsed = parse_bounded_yaml_default::<StoredGlobalSettings>(raw_text);
    let cli_ok = cli_parsed.is_ok();
    let web_ok = web_parsed.is_ok();
    let is_web_filename = file_name == WEB_SETTINGS_FILENAME;

    let classification = if raw_map.is_empty() {
        if is_web_filename {
            ConfigClassification::RustWebSettingsYaml
        } else {
            ConfigClassification::RustCliConfigYaml
        }
    } else if cli_ok && !web_ok {
        ConfigClassification::RustCliConfigYaml
    } else if web_ok && !cli_ok {
        ConfigClassification::RustWebSettingsYaml
    } else if cli_ok && web_ok {
        if is_web_filename {
            ConfigClassification::RustWebSettingsYaml
        } else {
            ConfigClassification::AmbiguousConfigYaml
        }
    } else {
        // Neither strict schema parsed; detect mixed CLI + Web keys vs unsupported unknown schema.
        let has_cli_only_key = raw_map.keys().any(|k| is_cli_only_config_key(k));
        let has_web_only_key = raw_map.keys().any(|k| is_web_only_config_key(k));
        if has_cli_only_key && has_web_only_key {
            ConfigClassification::AmbiguousMixedConfigYaml
        } else {
            ConfigClassification::UnsupportedConfigFormat
        }
    };

    let target_path = match classification {
        ConfigClassification::RustCliConfigYaml => {
            if scope == "project" {
                if let Some(ref direct) = collector.direct_state_dir {
                    Some(direct.join("config.yaml"))
                } else {
                    project_repo_root.and_then(|repo| {
                        let key = workspace_key_for_root(repo);
                        match collector.layout {
                            StateLayout::Home => collector.rust_home.as_ref().map(|rh| {
                                rh.join("workspaces")
                                    .join(key)
                                    .join(ANVIL_STATE_DIRNAME)
                                    .join("config.yaml")
                            }),
                            StateLayout::Local => {
                                Some(repo.join(ANVIL_STATE_DIRNAME).join("config.yaml"))
                            }
                        }
                    })
                }
            } else {
                collector
                    .rust_home
                    .as_ref()
                    .map(|rh| rh.join("config.yaml"))
            }
        }
        ConfigClassification::RustWebSettingsYaml => collector
            .rust_home
            .as_ref()
            .map(|rh| rh.join(WEB_SETTINGS_FILENAME)),
        _ => None,
    };

    let (status, target_exists, note) = match classification {
        ConfigClassification::RustCliConfigYaml => {
            let staged_payload = if has_secret_indicator {
                Err("secret literal forbidden in configuration (contents withheld)".to_owned())
            } else {
                match cli_parsed {
                    Ok(layer) => {
                        transform_cli_config_layer(collector, path, target_path.as_deref(), layer)
                    }
                    Err(_) => Err("failed to parse pinned CLI config schema".to_owned()),
                }
            };
            finalize_config_staging(
                collector,
                path,
                &src_str,
                &source_sha256,
                scope,
                classification,
                target_path.as_deref(),
                Some(staged_payload),
                has_secret_indicator,
                Some("pinned CLI YAML schema (contents withheld)".to_owned()),
            )
        }
        ConfigClassification::RustWebSettingsYaml => {
            let staged_payload = if has_secret_indicator {
                Err("secret literal forbidden in configuration (contents withheld)".to_owned())
            } else {
                match web_parsed {
                    Ok(settings) => transform_web_settings_yaml(
                        collector,
                        path,
                        target_path.as_deref(),
                        settings,
                    ),
                    Err(_) => Err("failed to parse pinned Web settings schema".to_owned()),
                }
            };
            finalize_config_staging(
                collector,
                path,
                &src_str,
                &source_sha256,
                scope,
                classification,
                target_path.as_deref(),
                Some(staged_payload),
                has_secret_indicator,
                Some("pinned Web settings YAML schema (contents withheld)".to_owned()),
            )
        }
        ConfigClassification::AmbiguousConfigYaml => {
            let msg = format!(
                "ambiguous YAML config schema in {} (matches both CLI and Web schemas; contents withheld)",
                path.display()
            );
            collector.config_blocking_errors.push(bound_redacted(&msg));
            collector.push_ambiguous(path, "ambiguous_config_schema", &msg);
            (
                MappingStatus::Ambiguous,
                false,
                Some("ambiguous CLI/Web YAML schema (contents withheld)".to_owned()),
            )
        }
        ConfigClassification::AmbiguousMixedConfigYaml => {
            let msg = format!(
                "ambiguous mixed CLI + Web settings keys in {} (contents withheld)",
                path.display()
            );
            collector.config_blocking_errors.push(bound_redacted(&msg));
            collector.push_ambiguous(path, "ambiguous_mixed_config", &msg);
            (
                MappingStatus::Ambiguous,
                false,
                Some("mixed CLI and Web keys (contents withheld)".to_owned()),
            )
        }
        _ => {
            let msg = format!(
                "unsupported YAML configuration schema in {} (contents withheld)",
                path.display()
            );
            collector.config_blocking_errors.push(bound_redacted(&msg));
            collector.push_unsupported(path, "unsupported_config_format", &msg);
            (
                MappingStatus::Unsupported,
                false,
                Some("unsupported YAML schema (contents withheld)".to_owned()),
            )
        }
    };

    collector.configs.push(ConfigInventoryEntry {
        source_path: src_str,
        scope,
        classification,
        target_path: target_path.map(|p| redact_text(&p.display().to_string())),
        target_exists,
        contains_secret_indicator: has_secret_indicator,
        contents_displayed: false,
        status,
        note,
    });
}

#[allow(clippy::too_many_arguments)]
fn finalize_config_staging(
    collector: &mut PreviewCollector,
    src_path: &Path,
    src_str: &str,
    source_sha256: &str,
    scope: &'static str,
    classification: ConfigClassification,
    target_path: Option<&Path>,
    staged_payload: Option<Result<StagedConfigPayload, String>>,
    has_secret_indicator: bool,
    default_note: Option<String>,
) -> (MappingStatus, bool, Option<String>) {
    if has_secret_indicator {
        let msg = format!(
            "configuration file {} contains a disallowed secret literal; secret values are withheld and refused for conversion",
            src_path.display()
        );
        collector.config_blocking_errors.push(bound_redacted(&msg));
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "config_secret_rejected",
            Some(src_path),
            target_path,
            &msg,
        );
        return (
            MappingStatus::Blocked,
            target_path.is_some_and(|p| fs::symlink_metadata(p).is_ok()),
            Some("secret literal forbidden in configuration (contents withheld)".to_owned()),
        );
    }

    let Some(payload_res) = staged_payload else {
        return (MappingStatus::Unsupported, false, default_note);
    };
    let payload = match payload_res {
        Ok(p) => p,
        Err(msg) => {
            collector.config_blocking_errors.push(bound_redacted(&msg));
            collector.push_diagnostic(
                DiagnosticSeverity::Error,
                "config_transform_failed",
                Some(src_path),
                target_path,
                &msg,
            );
            return (MappingStatus::Blocked, false, Some(bound_redacted(&msg)));
        }
    };

    let Some(dest_path) = target_path else {
        let msg = format!(
            "cannot resolve destination path for configuration {}",
            src_path.display()
        );
        collector.config_blocking_errors.push(bound_redacted(&msg));
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "target_resolution_failed",
            Some(src_path),
            None,
            &msg,
        );
        return (MappingStatus::Blocked, false, Some(bound_redacted(&msg)));
    };

    // Validate destination path safety (zero symlinks, zero legacy `.anvil` destination, zero overlap).
    if let Err(err) = ensure_no_symlink_target(dest_path) {
        let msg = format!(
            "refusing unsafe configuration target {}: {}",
            dest_path.display(),
            err.message
        );
        collector.config_blocking_errors.push(bound_redacted(&msg));
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "unsafe_target_path",
            Some(src_path),
            Some(dest_path),
            &msg,
        );
        return (MappingStatus::Blocked, true, Some(bound_redacted(&msg)));
    }
    if path_has_legacy_dot_anvil_component(dest_path) {
        let msg = format!(
            "refusing legacy `.anvil` destination for configuration: {}",
            dest_path.display()
        );
        collector.config_blocking_errors.push(bound_redacted(&msg));
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "unsafe_target_path",
            Some(src_path),
            Some(dest_path),
            &msg,
        );
        return (MappingStatus::Blocked, false, Some(bound_redacted(&msg)));
    }
    if paths_overlap(src_path, dest_path) {
        let msg = format!(
            "configuration source {} overlaps destination {}",
            src_path.display(),
            dest_path.display()
        );
        collector.config_blocking_errors.push(bound_redacted(&msg));
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "source_target_overlap",
            Some(src_path),
            Some(dest_path),
            &msg,
        );
        return (MappingStatus::Blocked, true, Some(bound_redacted(&msg)));
    }

    // Check if another source already staged a DIFFERENT payload for this exact destination.
    if let Some(existing_staged) = collector.staged_configs.get_mut(dest_path) {
        if !existing_staged.source_paths.iter().any(|s| s == src_str) {
            existing_staged.source_paths.push(src_str.to_owned());
            existing_staged
                .source_sha256s
                .push(source_sha256.to_owned());
        }
        let existing_target_exists = existing_staged.target_exists;
        let existing_no_op = existing_staged.no_op;
        if existing_staged.payload != payload {
            existing_staged.conflicting_sources = true;
            let msg = format!(
                "conflicting configuration sources map to the same destination {} with different values (contents withheld)",
                dest_path.display()
            );
            collector.config_blocking_errors.push(bound_redacted(&msg));
            collector.push_diagnostic(
                DiagnosticSeverity::Error,
                "conflicting_config_sources",
                Some(src_path),
                Some(dest_path),
                &msg,
            );
            return (
                MappingStatus::Conflict,
                existing_target_exists,
                Some(
                    "conflicting values across selected configuration sources (contents withheld)"
                        .to_owned(),
                ),
            );
        }
        let st = if existing_no_op {
            MappingStatus::Unchanged
        } else {
            config_mapping_status(existing_target_exists, collector.replace_requested)
        };
        return (st, existing_target_exists, default_note);
    }

    // Inspect existing destination file for idempotent no-op vs conflict.
    let (target_exists, no_op) = match fs::symlink_metadata(dest_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (false, false),
        Err(err) => {
            let msg = format!(
                "unable to inspect configuration target {}: {err}",
                dest_path.display()
            );
            collector.config_blocking_errors.push(bound_redacted(&msg));
            collector.push_diagnostic(
                DiagnosticSeverity::Error,
                "unsafe_target_path",
                Some(src_path),
                Some(dest_path),
                &msg,
            );
            return (MappingStatus::Blocked, false, Some(bound_redacted(&msg)));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                let msg = format!(
                    "refusing symlink or non-regular configuration destination: {}",
                    dest_path.display()
                );
                collector.config_blocking_errors.push(bound_redacted(&msg));
                collector.push_diagnostic(
                    DiagnosticSeverity::Error,
                    "unsafe_target_path",
                    Some(src_path),
                    Some(dest_path),
                    &msg,
                );
                return (MappingStatus::Blocked, true, Some(bound_redacted(&msg)));
            }
            let identical = payload_matches_existing(dest_path, &payload);
            (true, identical)
        }
    };

    let status = if no_op {
        MappingStatus::Unchanged
    } else {
        config_mapping_status(target_exists, collector.replace_requested)
    };

    collector.staged_configs.insert(
        dest_path.to_path_buf(),
        StagedConfigTarget {
            source_paths: vec![src_str.to_owned()],
            source_sha256s: vec![source_sha256.to_owned()],
            scope,
            classification,
            dest_path: dest_path.to_path_buf(),
            payload,
            target_exists,
            no_op,
            conflicting_sources: false,
        },
    );

    let note = if no_op {
        Some(
            "destination already matches converted configuration (no-op; contents withheld)"
                .to_owned(),
        )
    } else {
        default_note
    };
    (status, target_exists, note)
}

fn transform_cli_config_layer(
    collector: &mut PreviewCollector,
    src_path: &Path,
    dest_path: Option<&Path>,
    mut layer: ConfigLayer,
) -> Result<StagedConfigPayload, String> {
    let src_str = redact_text(&src_path.display().to_string());
    let dest_str = dest_path.map(|p| redact_text(&p.display().to_string()));

    // Validate `llm_base_url` carries no userinfo or secret literals.
    if let Some(ref base_url) = layer.llm_base_url {
        validate_url_no_userinfo_or_secret(base_url, "llm_base_url")?;
    }

    // Validate & record `api_key_env` (preserve env-var name; never read or display value!).
    if let Some(ref env_name) = layer.api_key_env {
        validate_env_var_name(env_name, "api_key_env")?;
        let resolved = std::env::var_os(env_name).is_some_and(|v| !v.is_empty());
        collector.secret_references.push(SecretReferenceEntry {
            source_path: src_str.clone(),
            destination_path: dest_str.clone(),
            field: "api_key_env".to_owned(),
            env_var: Some(env_name.clone()),
            resolved,
            action_required: if resolved {
                format!("environment variable `{env_name}` is configured in the current environment")
            } else {
                format!(
                    "set environment variable `{env_name}` (or supply via container secret/env injection) before enabling remote API access"
                )
            },
        });
    }

    // Remap or strip declared path references without ever copying keys/credentials/secrets!
    remap_or_strip_cli_secret_path(
        collector,
        &src_str,
        dest_str.as_deref(),
        "keys_dir",
        &mut layer.keys_dir,
        "provision Ed25519 signing keys explicitly via `anvil-rs keygen`; legacy signing keys are never copied",
    )?;
    remap_or_strip_cli_secret_path(
        collector,
        &src_str,
        dest_str.as_deref(),
        "trust_list_path",
        &mut layer.trust_list_path,
        "provision a Rust-scoped Ed25519 trust list explicitly before offline proof verification",
    )?;
    remap_or_strip_cli_secret_path(
        collector,
        &src_str,
        dest_str.as_deref(),
        "credentials_path",
        &mut layer.credentials_path,
        "provision operator credentials explicitly in protected storage; legacy credential files are never copied",
    )?;
    remap_or_strip_cli_secret_path(
        collector,
        &src_str,
        dest_str.as_deref(),
        "secrets_dir",
        &mut layer.secrets_dir,
        "provision secrets directory explicitly in protected storage; legacy secrets are never copied",
    )?;
    remap_or_strip_cli_secret_path(
        collector,
        &src_str,
        dest_str.as_deref(),
        "api_key_file",
        &mut layer.api_key_file,
        "provision API key file explicitly (`0600`) in protected storage; legacy key files are never copied",
    )?;

    let rendered_yaml = render_config_layer_yaml(&layer)?;
    if rendered_yaml.len() > MAX_CONFIG_BYTES {
        return Err("converted CLI config exceeds 128 KiB limit".to_owned());
    }
    // Round-trip verify through the bounded YAML parser AND full `AnvilConfig` invariants before staging!
    let verified: ConfigLayer = parse_bounded_yaml_default(&rendered_yaml)
        .map_err(|_| "converted CLI YAML failed round-trip verification".to_owned())?;
    if verified != layer {
        return Err("converted CLI YAML did not round-trip identically".to_owned());
    }
    load_config(&ConfigLoadOptions {
        global_path: None,
        project_path: None,
        cli_overrides: layer.clone(),
        limits: YamlLimits::default(),
        require_project_file: false,
    })
    .map_err(|e| format!("converted CLI config failed invariant validation: {e}"))?;

    Ok(StagedConfigPayload::CliYaml {
        layer: Box::new(layer),
        rendered_yaml,
    })
}

fn remap_or_strip_cli_secret_path(
    collector: &mut PreviewCollector,
    src_str: &str,
    dest_str: Option<&str>,
    field: &'static str,
    slot: &mut Option<PathBuf>,
    setup_action: &str,
) -> Result<(), String> {
    let Some(orig_path) = slot.clone() else {
        return Ok(());
    };
    validate_cli_path_syntax(&orig_path, field).map_err(|e| e.to_string())?;

    let (mapped_path, was_remapped) = collector.apply_path_mapping(&orig_path);
    if path_has_legacy_dot_anvil_component(&mapped_path) {
        // Never carry a legacy `.anvil` key/credential path into `.anvil-rs`!
        *slot = None;
        collector.remapped_references.push(RemappedReferenceEntry {
            source_path: src_str.to_owned(),
            field: field.to_owned(),
            status: "stripped_legacy_reference",
            target_path: None,
            note: format!(
                "omitted legacy `.anvil` `{field}` reference instead of copying or pointing at legacy state"
            ),
        });
        collector.secret_references.push(SecretReferenceEntry {
            source_path: src_str.to_owned(),
            destination_path: dest_str.map(ToOwned::to_owned),
            field: field.to_owned(),
            env_var: None,
            resolved: false,
            action_required: setup_action.to_owned(),
        });
        return Ok(());
    }

    if was_remapped {
        *slot = Some(mapped_path.clone());
        collector.remapped_references.push(RemappedReferenceEntry {
            source_path: src_str.to_owned(),
            field: field.to_owned(),
            status: "remapped_via_map_path",
            target_path: Some(redact_text(&mapped_path.display().to_string())),
            note: format!("remapped `{field}` via `--map-path` without copying secret files"),
        });
    } else {
        collector.remapped_references.push(RemappedReferenceEntry {
            source_path: src_str.to_owned(),
            field: field.to_owned(),
            status: "preserved_external_reference",
            target_path: Some(redact_text(&mapped_path.display().to_string())),
            note: format!("preserved external `{field}` reference without copying files"),
        });
    }

    let exists = fs::symlink_metadata(&mapped_path).is_ok();
    collector.secret_references.push(SecretReferenceEntry {
        source_path: src_str.to_owned(),
        destination_path: dest_str.map(ToOwned::to_owned),
        field: field.to_owned(),
        env_var: None,
        resolved: exists,
        action_required: if exists {
            format!("referenced `{field}` path exists locally; files are not copied")
        } else {
            setup_action.to_owned()
        },
    });
    Ok(())
}

fn transform_web_settings_yaml(
    collector: &mut PreviewCollector,
    src_path: &Path,
    dest_path: Option<&Path>,
    settings: StoredGlobalSettings,
) -> Result<StagedConfigPayload, String> {
    // Pre-validate every `StoredGlobalSettings` invariant enforced by `save_global_settings`
    // BEFORE committing any sibling file in an all-or-nothing batch!
    validate_staged_web_settings(&settings)?;

    let src_str = redact_text(&src_path.display().to_string());
    let dest_str = dest_path.map(|p| redact_text(&p.display().to_string()));

    if let Some(ref env_name) = settings.custom_api_key_env {
        let resolved = std::env::var_os(env_name).is_some_and(|v| !v.is_empty());
        collector.secret_references.push(SecretReferenceEntry {
            source_path: src_str.clone(),
            destination_path: dest_str.clone(),
            field: "custom_api_key_env".to_owned(),
            env_var: Some(env_name.clone()),
            resolved,
            action_required: if resolved {
                format!("environment variable `{env_name}` is configured in the current environment")
            } else {
                format!(
                    "set environment variable `{env_name}` before using custom API provider in Anvil Web"
                )
            },
        });
    }
    if settings.bedrock_profile.is_some() {
        collector.secret_references.push(SecretReferenceEntry {
            source_path: src_str,
            destination_path: dest_str,
            field: "bedrock_profile".to_owned(),
            env_var: None,
            resolved: false,
            action_required: "configure external AWS Bedrock credentials/profile in the runtime environment; account files are never copied".to_owned(),
        });
    }

    Ok(StagedConfigPayload::WebSettingsYaml {
        settings: Box::new(settings),
    })
}

fn validate_staged_web_settings(settings: &StoredGlobalSettings) -> Result<(), String> {
    const FORBIDDEN_MODEL_PREFIXES: &[&str] = &[
        "gemini-api:",
        "blade:",
        "evergreen:",
        "beyond-api:",
        "http:",
        "https:",
    ];

    if let Some(ref model) = settings.llm_model {
        reject_secret_or_control(model, "llm_model").map_err(|e| e.message)?;
        let trimmed = model.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err("llm_model must be between 1 and 256 characters".to_owned());
        }
        let lower = trimmed.to_ascii_lowercase();
        if FORBIDDEN_MODEL_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
        {
            return Err("llm_model uses a disallowed URI or provider prefix".to_owned());
        }
    }
    if !(1..=5).contains(&settings.auto_expand_threshold) {
        return Err("auto_expand_threshold must be between 1 and 5".to_owned());
    }
    if let Some(ceiling) = settings.score_ceiling
        && !(1..=5).contains(&ceiling)
    {
        return Err("score_ceiling must be between 1 and 5".to_owned());
    }
    if let Some(ref actor) = settings.default_actor {
        reject_secret_or_control(actor, "default_actor").map_err(|e| e.message)?;
        ActorId::new(actor.clone()).map_err(|e| e.to_string())?;
    }
    if let Some(ref region) = settings.bedrock_region {
        reject_secret_or_control(region, "bedrock_region").map_err(|e| e.message)?;
        let trimmed = region.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err("bedrock_region must be between 1 and 128 characters".to_owned());
        }
    }
    if let Some(ref profile) = settings.bedrock_profile {
        reject_secret_or_control(profile, "bedrock_profile").map_err(|e| e.message)?;
        let trimmed = profile.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err("bedrock_profile must be between 1 and 128 characters".to_owned());
        }
    }
    if let Some(ref url) = settings.custom_base_url {
        validate_custom_base_url_strict(url)?;
    }
    if let Some(ref env_name) = settings.custom_api_key_env {
        validate_env_var_name(env_name, "custom_api_key_env")?;
    }
    Ok(())
}

fn validate_custom_base_url_strict(raw: &str) -> Result<(), String> {
    reject_secret_or_control(raw, "custom_base_url").map_err(|e| e.message)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_whitespace) {
        return Err(
            "custom_base_url must be a compact URL (1..=512 chars) without whitespace".to_owned(),
        );
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("custom_base_url must use https:// or loopback http://127.0.0.1".to_owned());
    };
    if rest.contains('?') || rest.contains('#') {
        return Err("custom_base_url cannot include query parameters or fragments".to_owned());
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(
            "custom_base_url must include a valid host and cannot contain embedded credentials"
                .to_owned(),
        );
    }
    let host = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if h.is_empty() || h.contains(':') {
                return Err("custom_base_url contains a malformed host".to_owned());
            }
            let port = p
                .parse::<u16>()
                .map_err(|_| "custom_base_url contains an invalid port".to_owned())?;
            if port == 0 {
                return Err("custom_base_url port cannot be 0".to_owned());
            }
            h
        }
        None => authority,
    };
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !valid_host {
        return Err("custom_base_url contains an invalid hostname".to_owned());
    }
    if !is_https && host != "127.0.0.1" {
        return Err("non-HTTPS custom_base_url is permitted only for 127.0.0.1".to_owned());
    }
    Ok(())
}

fn transform_legacy_web_config_json(
    collector: &mut PreviewCollector,
    src_path: &Path,
    raw_text: &str,
) -> Result<ServeCatalogFile, String> {
    let doc: LegacyWebConfigDoc = serde_json::from_str(raw_text)
        .map_err(|_| "malformed legacy web config JSON".to_owned())?;
    if doc.schema_id != PINNED_WEB_CONFIG_SCHEMA_ID {
        return Err("unsupported legacy web config schema_id".to_owned());
    }
    if doc.allowed_https_origins.len() > MAX_ALLOWED_HTTPS_ORIGINS {
        return Err(format!(
            "legacy web config exceeds maximum of {MAX_ALLOWED_HTTPS_ORIGINS} allowed_https_origins"
        ));
    }
    if doc.remote_hosts.len() > MAX_REMOTE_HOSTS {
        return Err(format!(
            "legacy web config exceeds maximum of {MAX_REMOTE_HOSTS} remote_hosts"
        ));
    }

    let mut allowed_https_origins = Vec::with_capacity(doc.allowed_https_origins.len());
    for origin in doc.allowed_https_origins {
        validate_https_origin(&origin).map_err(|e| format!("invalid allowed_https_origin: {e}"))?;
        if !allowed_https_origins.contains(&origin) {
            allowed_https_origins.push(origin);
        }
    }

    let mut remote_hosts = Vec::with_capacity(doc.remote_hosts.len());
    for host in doc.remote_hosts {
        validate_remote_host_id(&host.id).map_err(|e| format!("invalid remote_host id: {e}"))?;
        let label = validate_workspace_label(&host.label)
            .map_err(|e| format!("invalid remote_host label: {e}"))?;
        let url = validate_remote_host_url(&host.base_url)
            .map_err(|e| format!("invalid remote_host URL: {e}"))?;
        remote_hosts.push(CatalogRemoteHostEntry {
            id: host.id,
            label,
            url,
        });
    }
    remote_hosts.sort_by(|a, b| a.id.cmp(&b.id));

    if doc.repositories.len() > MAX_MERGED_WORKSPACES {
        return Err(format!(
            "configuration exceeds maximum of {MAX_MERGED_WORKSPACES} repositories"
        ));
    }

    let src_str = redact_text(&src_path.display().to_string());
    let mut repos_by_id: BTreeMap<String, CatalogWorkspaceEntry> = BTreeMap::new();
    for repo in doc.repositories {
        let raw_root = PathBuf::from(&repo.root);
        validate_cli_path_syntax(&raw_root, "web config repository root")
            .map_err(|e| e.to_string())?;
        if !raw_root.is_absolute() {
            return Err("web config repository root must be absolute".to_owned());
        }
        let (mapped_root, was_remapped) = collector.apply_path_mapping(&raw_root);
        let canonical_repo = match resolve_candidate_repo_identity(&mapped_root) {
            CandidateRepoIdentity::Resolved { canonical_repo, .. } => canonical_repo,
            CandidateRepoIdentity::SymlinkRejected(msg) => return Err(msg),
        };
        let state_dir = resolve_rust_state_dir_for_catalog_entry(collector, &canonical_repo)?;
        let id = repository_id_for_root(&canonical_repo);
        let raw_label = repo.label.unwrap_or_else(|| {
            canonical_repo
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "repository".to_owned())
        });
        let label =
            validate_workspace_label(&raw_label).map_err(|e| format!("invalid repo label: {e}"))?;
        let project_id = repo
            .project_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| workspace_key_for_root(&canonical_repo));

        if was_remapped {
            collector.remapped_references.push(RemappedReferenceEntry {
                source_path: src_str.clone(),
                field: format!("repositories[{id}].repo_root"),
                status: "remapped_via_map_path",
                target_path: Some(redact_text(&canonical_repo.display().to_string())),
                note: "remapped legacy web repository root and derived isolated Rust state_dir"
                    .to_owned(),
            });
        }
        repos_by_id
            .entry(id.clone())
            .or_insert(CatalogWorkspaceEntry {
                id,
                label,
                project_id,
                repo_root: canonical_repo,
                state_dir,
                native_writer: true,
                source: CatalogWorkspaceSource::Config,
                opened_at: None,
            });
    }

    let catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        repositories: repos_by_id.into_values().collect(),
        port: doc.port,
        allowed_https_origins,
        remote_hosts,
    };
    validate_serve_catalog(&catalog)
        .map_err(|e| format!("converted serve catalog failed validation: {e}"))?;
    Ok(catalog)
}

fn transform_serve_catalog_json(
    collector: &mut PreviewCollector,
    src_path: &Path,
    raw_text: &str,
) -> Result<ServeCatalogFile, String> {
    let doc: LegacyServeCatalogDoc =
        serde_json::from_str(raw_text).map_err(|_| "malformed serve-catalog.json".to_owned())?;
    if !matches!(doc.schema_version, 1 | 2) {
        return Err("unsupported serve-catalog.json schema_version".to_owned());
    }
    if doc.allowed_https_origins.len() > MAX_ALLOWED_HTTPS_ORIGINS {
        return Err(format!(
            "serve-catalog exceeds maximum of {MAX_ALLOWED_HTTPS_ORIGINS} allowed_https_origins"
        ));
    }
    if doc.remote_hosts.len() > MAX_REMOTE_HOSTS {
        return Err(format!(
            "serve-catalog exceeds maximum of {MAX_REMOTE_HOSTS} remote_hosts"
        ));
    }

    let mut allowed_https_origins = Vec::with_capacity(doc.allowed_https_origins.len());
    for origin in doc.allowed_https_origins {
        validate_https_origin(&origin).map_err(|e| format!("invalid allowed_https_origin: {e}"))?;
        if !allowed_https_origins.contains(&origin) {
            allowed_https_origins.push(origin);
        }
    }

    let mut remote_hosts = Vec::with_capacity(doc.remote_hosts.len());
    for host in doc.remote_hosts {
        validate_remote_host_id(&host.id).map_err(|e| format!("invalid remote_host id: {e}"))?;
        let label = validate_workspace_label(&host.label)
            .map_err(|e| format!("invalid remote_host label: {e}"))?;
        let url = validate_remote_host_url(&host.url)
            .map_err(|e| format!("invalid remote_host URL: {e}"))?;
        remote_hosts.push(CatalogRemoteHostEntry {
            id: host.id,
            label,
            url,
        });
    }
    remote_hosts.sort_by(|a, b| a.id.cmp(&b.id));

    if doc.repositories.len() > MAX_MERGED_WORKSPACES {
        return Err(format!(
            "configuration exceeds maximum of {MAX_MERGED_WORKSPACES} repositories"
        ));
    }

    let src_str = redact_text(&src_path.display().to_string());
    let mut repos_by_id: BTreeMap<String, CatalogWorkspaceEntry> = BTreeMap::new();
    for repo in doc.repositories {
        let raw_root = PathBuf::from(&repo.repo_root);
        validate_cli_path_syntax(&raw_root, "catalog repo_root").map_err(|e| e.to_string())?;
        if !raw_root.is_absolute() {
            return Err("catalog repo_root must be absolute".to_owned());
        }
        let (mapped_root, was_remapped) = collector.apply_path_mapping(&raw_root);
        let canonical_repo = match resolve_candidate_repo_identity(&mapped_root) {
            CandidateRepoIdentity::Resolved { canonical_repo, .. } => canonical_repo,
            CandidateRepoIdentity::SymlinkRejected(msg) => return Err(msg),
        };
        let state_dir = resolve_rust_state_dir_for_catalog_entry(collector, &canonical_repo)?;
        let id = repository_id_for_root(&canonical_repo);
        let raw_label = repo.label.unwrap_or_else(|| {
            canonical_repo
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "repository".to_owned())
        });
        let label =
            validate_workspace_label(&raw_label).map_err(|e| format!("invalid repo label: {e}"))?;
        let project_id = repo
            .project_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| workspace_key_for_root(&canonical_repo));

        if was_remapped || repo.state_dir.as_deref() != Some(&state_dir.display().to_string()) {
            collector.remapped_references.push(RemappedReferenceEntry {
                source_path: src_str.clone(),
                field: format!("repositories[{id}].state_dir"),
                status: "remapped_to_rust_namespace",
                target_path: Some(redact_text(&state_dir.display().to_string())),
                note: "remapped catalog entry to isolated Rust `.anvil-rs` state directory"
                    .to_owned(),
            });
        }

        repos_by_id
            .entry(id.clone())
            .or_insert(CatalogWorkspaceEntry {
                id,
                label,
                project_id,
                repo_root: canonical_repo,
                state_dir,
                native_writer: true,
                source: repo.source,
                opened_at: repo.opened_at,
            });
    }

    let catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        repositories: repos_by_id.into_values().collect(),
        port: doc.port,
        allowed_https_origins,
        remote_hosts,
    };
    validate_serve_catalog(&catalog)
        .map_err(|e| format!("converted serve catalog failed validation: {e}"))?;
    Ok(catalog)
}

fn resolve_rust_state_dir_for_catalog_entry(
    collector: &PreviewCollector,
    canonical_repo: &Path,
) -> Result<PathBuf, String> {
    let key = workspace_key_for_root(canonical_repo);
    match collector.layout {
        StateLayout::Home => {
            let rh = collector.rust_home.as_ref().ok_or_else(|| {
                "cannot resolve Rust home layout without `ANVIL_RS_HOME` or `HOME`".to_owned()
            })?;
            Ok(rh.join("workspaces").join(key).join(ANVIL_STATE_DIRNAME))
        }
        StateLayout::Local => Ok(canonical_repo.join(ANVIL_STATE_DIRNAME)),
    }
}

fn payload_matches_existing(dest_path: &Path, payload: &StagedConfigPayload) -> bool {
    match payload {
        StagedConfigPayload::CliYaml { layer, .. } => {
            let Ok(raw_bytes) = read_regular_file_bounded(dest_path, MAX_CONFIG_BYTES) else {
                return false;
            };
            let Ok(text) = std::str::from_utf8(&raw_bytes) else {
                return false;
            };
            parse_bounded_yaml_default::<ConfigLayer>(text)
                .ok()
                .is_some_and(|existing| existing == **layer)
        }
        StagedConfigPayload::WebSettingsYaml { settings } => load_global_settings(dest_path)
            .ok()
            .is_some_and(|(existing, existed)| existed && existing == **settings),
        StagedConfigPayload::ServeCatalogJson { catalog } => load_serve_catalog(dest_path)
            .ok()
            .is_some_and(|existing| existing == **catalog),
    }
}

fn apply_staged_config_conversion(collector: PreviewCollector) -> Result<CommandOutput, CliError> {
    // 1. Refuse applying non-config sources (projects / standalone PRDs / empty non-config dirs)
    //    until staged state conversion (T018-T020) lands.
    let has_non_config_items =
        !collector.projects.is_empty() || !collector.standalone_prds.is_empty();
    let has_any_config_work = !collector.configs.is_empty()
        || !collector.staged_configs.is_empty()
        || !collector.config_blocking_errors.is_empty()
        || collector.direct_sensitive_selected;

    if !collector.config_only && has_non_config_items {
        return Err(CliError::InvalidInput(
            "project and standalone PRD `--apply` cutover is disabled until T020 lands; pass `--stage` to verify and stage native Rust state or standalone PRDs into an unactivated directory, `--config-only --apply` to apply configuration conversions only, or omit `--apply` for preview".to_owned(),
        ));
    }

    if !has_any_config_work {
        return Err(CliError::InvalidInput(
            "no pinned configuration files were selected for `--apply`; select a configuration file or legacy home with `--config-only --apply`, or omit `--apply` for preview".to_owned(),
        ));
    }

    // 2. Fail closed BEFORE writing any file if ANY selected item is sensitive, ambiguous,
    //    malformed, unsupported, secret-bearing, conflicting across sources, or collides with an
    //    existing different destination without `--replace`.
    let mut failure_reasons: Vec<String> = Vec::new();
    if collector.direct_sensitive_selected {
        failure_reasons.push(
            "refusing to copy or import sensitive credential, key, account, or `.env` file"
                .to_owned(),
        );
    }
    for err in &collector.config_blocking_errors {
        failure_reasons.push(err.clone());
    }
    for item in &collector.unsupported_items {
        if !failure_reasons.iter().any(|r| r == &item.message) {
            failure_reasons.push(item.message.clone());
        }
    }
    for item in &collector.missing_items {
        failure_reasons.push(item.message.clone());
    }
    for staged in collector.staged_configs.values() {
        if staged.conflicting_sources {
            failure_reasons.push(format!(
                "conflicting selected sources target {}",
                staged.dest_path.display()
            ));
        }
        if staged.target_exists && !staged.no_op && !collector.replace_requested {
            failure_reasons.push(format!(
                "destination {} already exists with different settings; pass `--replace --apply` to back up and replace",
                staged.dest_path.display()
            ));
        }
    }

    if !failure_reasons.is_empty() {
        let unresolved_secret_setup: Vec<&SecretReferenceEntry> = collector
            .secret_references
            .iter()
            .filter(|r| !r.resolved)
            .collect();
        let details = redact_json_value(&json!({
            "mode": "apply",
            "apply_scope": "config",
            "wrote_any_files": false,
            "reasons": failure_reasons,
            "configs": collector.configs,
            "excluded_sensitive": collector.excluded_sensitive,
            "unresolved_secret_setup": unresolved_secret_setup,
            "diagnostics": collector.diagnostics,
        }));
        return Err(CliError::GateRejected {
            message: format!(
                "configuration import refused with {} blocking error(s); zero destination files modified",
                failure_reasons.len()
            ),
            details,
        });
    }

    // 3. Commit every validated target (no-op unchanged destinations, back up replaced ones,
    //    atomically write `0600` files, and verify each written destination by reading it back).
    let mut outcomes = Vec::with_capacity(collector.staged_configs.len());
    let mut backups = Vec::new();
    let mut any_written = false;

    for staged in collector.staged_configs.values() {
        if staged.no_op {
            let existing_sha =
                read_regular_file_bounded(&staged.dest_path, MAX_SERVE_CATALOG_BYTES)
                    .ok()
                    .map(|b| sha256_hex(&b));
            outcomes.push(AppliedConfigOutcome {
                destination_path: redact_text(&staged.dest_path.display().to_string()),
                classification: staged.classification,
                source_paths: staged.source_paths.clone(),
                source_sha256s: staged.source_sha256s.clone(),
                outcome: "unchanged",
                wrote: false,
                no_op: true,
                destination_sha256: existing_sha,
                backup_path: None,
                backup_sha256: None,
            });
            continue;
        }

        // Re-verify destination path safety right before writing; for `ServeCatalogJson`,
        // acquire the exclusive catalog lock BEFORE re-checking existence, backing up, and writing.
        ensure_no_symlink_target(&staged.dest_path)
            .map_err(|e| CliError::InvalidStateRoot(bound_redacted(&e.message)))?;

        let _catalog_lock =
            if matches!(staged.payload, StagedConfigPayload::ServeCatalogJson { .. }) {
                Some(
                    acquire_serve_catalog_lock(&staged.dest_path)
                        .map_err(|e| CliError::InvalidInput(bound_redacted(&e.to_string())))?,
                )
            } else {
                None
            };

        // Re-check destination existence right before write to close concurrent-creation TOCTOU.
        let exists_now = match fs::symlink_metadata(&staged.dest_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(CliError::InvalidStateRoot(format!(
                        "refusing symlink or non-regular configuration target: {}",
                        staged.dest_path.display()
                    )));
                }
                if !staged.target_exists && !collector.replace_requested {
                    return Err(CliError::InvalidInput(format!(
                        "destination {} was created concurrently; re-run with `--replace --apply` to back up and replace",
                        staged.dest_path.display()
                    )));
                }
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(CliError::Io(err)),
        };

        let (backup_path, backup_sha256) = if exists_now {
            let (bp, bsha) =
                backup_existing_config_file(&staged.dest_path, collector.rust_home.as_deref())?;
            let bp_str = redact_text(&bp.display().to_string());
            backups.push(json!({
                "destination_path": redact_text(&staged.dest_path.display().to_string()),
                "backup_path": bp_str,
                "backup_sha256": bsha,
            }));
            (Some(bp_str), Some(bsha))
        } else {
            (None, None)
        };

        match &staged.payload {
            StagedConfigPayload::CliYaml {
                layer,
                rendered_yaml,
            } => {
                write_atomic_config_yaml(&staged.dest_path, rendered_yaml)?;
                // Verify committed file through `load_config` & `parse_bounded_yaml_default`!
                let verify_bytes = read_regular_file_bounded(&staged.dest_path, MAX_CONFIG_BYTES)
                    .map_err(CliError::InvalidInput)?;
                let verify_text = std::str::from_utf8(&verify_bytes).map_err(|_| {
                    CliError::InvalidInput("written config.yaml is not UTF-8".to_owned())
                })?;
                let parsed_back: ConfigLayer = parse_bounded_yaml_default(verify_text)
                    .map_err(|e| CliError::InvalidInput(bound_redacted(&e.to_string())))?;
                if parsed_back != **layer {
                    return Err(CliError::InvalidInput(
                        "post-write verification mismatch on config.yaml".to_owned(),
                    ));
                }
                load_config(&ConfigLoadOptions {
                    global_path: (staged.scope == "home").then_some(staged.dest_path.as_path()),
                    project_path: (staged.scope == "project").then_some(staged.dest_path.as_path()),
                    cli_overrides: ConfigLayer::default(),
                    limits: YamlLimits::default(),
                    require_project_file: false,
                })?;
            }
            StagedConfigPayload::WebSettingsYaml { settings } => {
                save_global_settings(&staged.dest_path, settings)
                    .map_err(|e| CliError::InvalidInput(bound_redacted(&e.message)))?;
                let (loaded, existed) = load_global_settings(&staged.dest_path)
                    .map_err(|e| CliError::InvalidInput(bound_redacted(&e.message)))?;
                if !existed || loaded != **settings {
                    return Err(CliError::InvalidInput(
                        "post-write verification mismatch on web-settings.yaml".to_owned(),
                    ));
                }
            }
            StagedConfigPayload::ServeCatalogJson { catalog } => {
                save_serve_catalog(&staged.dest_path, catalog)
                    .map_err(|e| CliError::InvalidInput(bound_redacted(&e.to_string())))?;
                let loaded = load_serve_catalog(&staged.dest_path)
                    .map_err(|e| CliError::InvalidInput(bound_redacted(&e.to_string())))?;
                if loaded != **catalog {
                    return Err(CliError::InvalidInput(
                        "post-write verification mismatch on serve-catalog.json".to_owned(),
                    ));
                }
            }
        }

        any_written = true;
        let dest_sha = read_regular_file_bounded(&staged.dest_path, MAX_SERVE_CATALOG_BYTES)
            .ok()
            .map(|b| sha256_hex(&b));
        outcomes.push(AppliedConfigOutcome {
            destination_path: redact_text(&staged.dest_path.display().to_string()),
            classification: staged.classification,
            source_paths: staged.source_paths.clone(),
            source_sha256s: staged.source_sha256s.clone(),
            outcome: if backup_path.is_some() {
                "replaced"
            } else {
                "written"
            },
            wrote: true,
            no_op: false,
            destination_sha256: dest_sha,
            backup_path,
            backup_sha256,
        });
    }

    let unresolved_secret_setup: Vec<&SecretReferenceEntry> = collector
        .secret_references
        .iter()
        .filter(|r| !r.resolved)
        .collect();
    let written_count = outcomes.iter().filter(|o| o.wrote).count();
    let unchanged_count = outcomes.iter().filter(|o| o.no_op).count();
    let all_noop = written_count == 0;

    let data = redact_json_value(&json!({
        "mode": "apply",
        "apply_scope": "config",
        "replace_requested": collector.replace_requested,
        "wrote_any_files": any_written,
        "all_noop": all_noop,
        "rust_home": collector.rust_home.as_ref().map(|p| p.display().to_string()),
        "config_conversions": outcomes,
        "backups": backups,
        "remapped_references": collector.remapped_references,
        "secret_references": collector.secret_references,
        "unresolved_secret_setup": unresolved_secret_setup,
        "excluded_sensitive": collector.excluded_sensitive,
        "diagnostics": collector.diagnostics,
        "summary": {
            "total_destinations": outcomes.len(),
            "written_count": written_count,
            "unchanged_count": unchanged_count,
            "replaced_count": backups.len(),
            "remapped_references_count": collector.remapped_references.len(),
            "unresolved_secret_setup_count": unresolved_secret_setup.len(),
            "excluded_sensitive_count": collector.excluded_sensitive.len(),
        },
    }));

    let text = format!(
        "Config import applied: {} destination(s) ({} written, {} unchanged no-op, {} backed up & replaced, {} unresolved secret setup item(s))",
        outcomes.len(),
        written_count,
        unchanged_count,
        backups.len(),
        unresolved_secret_setup.len(),
    );

    Ok(CommandOutput::ok(text, data))
}

struct StageCleanupGuard {
    stage_root: PathBuf,
    created_stage_root: bool,
    armed: bool,
}

impl StageCleanupGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StageCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.created_stage_root {
            let _ = fs::remove_dir_all(&self.stage_root);
        } else {
            let _ = fs::remove_dir_all(self.stage_root.join("items"));
            let _ = fs::remove_file(self.stage_root.join(STAGE_MANIFEST_FILENAME));
        }
    }
}

struct StageFailure {
    code: &'static str,
    message: String,
    active_claim_blockers: Vec<ActiveClaimBlocker>,
    conversion_report: Option<Box<ConversionReport>>,
}

impl StageFailure {
    fn new(code: &'static str, message: impl AsRef<str>) -> Self {
        Self {
            code,
            message: bound_redacted(message.as_ref()),
            active_claim_blockers: Vec::new(),
            conversion_report: None,
        }
    }

    fn with_blockers(
        code: &'static str,
        message: impl AsRef<str>,
        mut blockers: Vec<ActiveClaimBlocker>,
    ) -> Self {
        blockers.truncate(MAX_ACTIVE_CLAIM_BLOCKERS_REPORTED);
        Self {
            code,
            message: bound_redacted(message.as_ref()),
            active_claim_blockers: blockers,
            conversion_report: None,
        }
    }

    fn with_report(
        code: &'static str,
        message: impl AsRef<str>,
        mut blockers: Vec<ActiveClaimBlocker>,
        report: ConversionReport,
    ) -> Self {
        blockers.truncate(MAX_ACTIVE_CLAIM_BLOCKERS_REPORTED);
        Self {
            code,
            message: bound_redacted(message.as_ref()),
            active_claim_blockers: blockers,
            conversion_report: Some(Box::new(report)),
        }
    }
}

fn stage_native_rust_and_prds(
    collector: PreviewCollector,
    raw_sources: &[PathBuf],
    explicit_stage_dir: Option<PathBuf>,
    global: &GlobalOpts,
) -> Result<CommandOutput, CliError> {
    let project_candidates: Vec<StagedProjectCandidate> = collector
        .staged_project_candidates
        .values()
        .cloned()
        .collect();
    let prd_candidates: Vec<StagedPrdCandidate> = collector.staged_prd_candidates.clone();

    // 1. Pre-flight fail-closed checks (zero bytes written anywhere if any check fails).
    let mut failure_reasons: Vec<String> = Vec::new();
    let mut failure_codes: BTreeSet<String> = BTreeSet::new();

    if collector.direct_sensitive_selected {
        failure_codes.insert("sensitive_file_excluded".to_owned());
        failure_reasons.push(
            "refusing to stage sensitive credential, key, account, or `.env` file".to_owned(),
        );
    }

    for item in &collector.unsupported_items {
        failure_codes.insert(item.code.to_owned());
        if !failure_reasons.iter().any(|r| r == &item.message) {
            failure_reasons.push(item.message.clone());
        }
    }

    let has_python_candidate = project_candidates
        .iter()
        .any(|c| c.detected_format == PinnedFormat::PythonAnvilV28);

    for item in &collector.missing_items {
        // For Python v28 snapshots, PRD source bytes may reside in SQLite `prds.source_bytes`
        // rather than on-disk `prds/*.md`, so defer `selected_prd_missing` to the authoritative
        // SQLite reader in `stage_python_v28_state_item`.
        if has_python_candidate && item.code == "selected_prd_missing" {
            continue;
        }
        failure_codes.insert(item.code.to_owned());
        if !failure_reasons.iter().any(|r| r == &item.message) {
            failure_reasons.push(item.message.clone());
        }
    }

    for err in &collector.config_blocking_errors {
        failure_codes.insert("invalid_project_config".to_owned());
        if !failure_reasons.iter().any(|r| r == err) {
            failure_reasons.push(err.clone());
        }
    }

    for diag in &collector.diagnostics {
        if diag.severity == DiagnosticSeverity::Error {
            // Defer preview-time source claim diagnostics to the authoritative `stage_*_item`
            // pass so `--stage` emits complete `active_claim_blockers` and `conversion_report`.
            if diag.code == "active_source_claims" || diag.code == "unverifiable_source_claims" {
                continue;
            }
            failure_codes.insert(diag.code.clone());
            if !failure_reasons.iter().any(|r| r == &diag.message) {
                failure_reasons.push(diag.message.clone());
            }
        }
    }

    if project_candidates.is_empty() && prd_candidates.is_empty() {
        failure_codes.insert("no_stageable_sources".to_owned());
        failure_reasons.push(
            "no stageable Python v28 snapshot, native Rust state, snapshot backup, or standalone PRD was selected; pass `--source <PATH>` for a supported checkpoint/state dir or `.md` PRD"
                .to_owned(),
        );
    }

    let mut seen_project_targets: BTreeSet<PathBuf> = BTreeSet::new();
    for cand in &project_candidates {
        match cand.detected_format {
            PinnedFormat::RustSnapshotBackupV1
            | PinnedFormat::RustV2State
            | PinnedFormat::PythonAnvilV28 => {}
            _ => {
                failure_codes.insert("unsupported_source_format".to_owned());
                failure_reasons.push(bound_redacted(&format!(
                    "source {} has unsupported or invalid format for staging",
                    cand.source_state_dir.display()
                )));
            }
        }

        if matches!(
            cand.status,
            MappingStatus::Blocked
                | MappingStatus::Ambiguous
                | MappingStatus::Unsupported
                | MappingStatus::Missing
        ) && !cand.blocked_only_by_claims
        {
            failure_codes.insert("candidate_blocked".to_owned());
            let msg = bound_redacted(&format!(
                "source {} is blocked or ambiguous and cannot be staged",
                cand.source_state_dir.display()
            ));
            if !failure_reasons.iter().any(|r| r == &msg) {
                failure_reasons.push(msg);
            }
        }

        match cand.target_state_dir {
            Some(ref tgt) => {
                if path_has_legacy_dot_anvil_component(tgt) {
                    failure_codes.insert("unsafe_target_path".to_owned());
                    failure_reasons.push(bound_redacted(&format!(
                        "refusing legacy `.anvil` destination path: {}",
                        tgt.display()
                    )));
                }
                if let Err(msg) = validate_no_symlink_ancestors(tgt, "target state directory") {
                    failure_codes.insert("unsafe_target_path".to_owned());
                    failure_reasons.push(bound_redacted(&msg));
                }
                if paths_overlap(&cand.source_state_dir, tgt) {
                    failure_codes.insert("source_target_overlap".to_owned());
                    let msg = bound_redacted(&format!(
                        "source state directory {} overlaps target Rust state directory {}",
                        cand.source_state_dir.display(),
                        tgt.display()
                    ));
                    if !failure_reasons.iter().any(|r| r == &msg) {
                        failure_reasons.push(msg);
                    }
                }
                let norm_tgt = normalize_target_key(tgt);
                if !seen_project_targets.insert(norm_tgt) {
                    failure_codes.insert("duplicate_target_destination".to_owned());
                    failure_reasons.push(bound_redacted(&format!(
                        "multiple selected project sources target the same destination {}",
                        tgt.display()
                    )));
                }
            }
            None => {
                failure_codes.insert("target_resolution_failed".to_owned());
                let msg = bound_redacted(&format!(
                    "source {} has no resolved target Rust destination; pass `--target-root <DIR>` or `--state-dir <DIR>`",
                    cand.source_state_dir.display()
                ));
                if !failure_reasons.iter().any(|r| r == &msg) {
                    failure_reasons.push(msg);
                }
            }
        }
    }

    let mut seen_prd_targets: BTreeSet<(PathBuf, String)> = BTreeSet::new();
    for cand in &prd_candidates {
        if matches!(
            cand.status,
            MappingStatus::Blocked
                | MappingStatus::Ambiguous
                | MappingStatus::Unsupported
                | MappingStatus::Missing
        ) {
            failure_codes.insert("candidate_blocked".to_owned());
            let msg = bound_redacted(&format!(
                "standalone PRD {} is blocked and cannot be staged",
                cand.source_path.display()
            ));
            if !failure_reasons.iter().any(|r| r == &msg) {
                failure_reasons.push(msg);
            }
        }
        match cand.target_state_dir {
            Some(ref tgt) => {
                if path_has_legacy_dot_anvil_component(tgt) {
                    failure_codes.insert("unsafe_target_path".to_owned());
                    failure_reasons.push(bound_redacted(&format!(
                        "refusing legacy `.anvil` destination path: {}",
                        tgt.display()
                    )));
                }
                if let Err(msg) = validate_target_prds_dir_safe(tgt) {
                    failure_codes.insert("unsafe_target_path".to_owned());
                    failure_reasons.push(bound_redacted(&msg));
                }
                if paths_overlap(&cand.source_path, tgt) {
                    failure_codes.insert("source_target_overlap".to_owned());
                    let msg = bound_redacted(&format!(
                        "standalone PRD source {} overlaps target Rust state directory {}",
                        cand.source_path.display(),
                        tgt.display()
                    ));
                    if !failure_reasons.iter().any(|r| r == &msg) {
                        failure_reasons.push(msg);
                    }
                }
                let norm_tgt = normalize_target_key(tgt);
                if seen_project_targets.contains(&norm_tgt) {
                    failure_codes.insert("ambiguous_mixed_target".to_owned());
                    failure_reasons.push(bound_redacted(&format!(
                        "cannot stage both a project state and a standalone PRD for the same destination {} in one operation",
                        tgt.display()
                    )));
                }
                if !seen_prd_targets.insert((norm_tgt, cand.prd_id.clone())) {
                    failure_codes.insert("duplicate_prd_target".to_owned());
                    failure_reasons.push(bound_redacted(&format!(
                        "multiple standalone PRDs target the same PRD ID `{}` at {}",
                        cand.prd_id,
                        tgt.display()
                    )));
                }
            }
            None => {
                failure_codes.insert("target_resolution_failed".to_owned());
                let msg = bound_redacted(&format!(
                    "standalone PRD {} has no resolved target Rust destination; pass `--target-root <DIR>` or `--state-dir <DIR>`",
                    cand.source_path.display()
                ));
                if !failure_reasons.iter().any(|r| r == &msg) {
                    failure_reasons.push(msg);
                }
            }
        }
    }

    // Resolve and validate the isolated unactivated staging root BEFORE creating anything.
    let seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts_now = chrono::Utc::now().timestamp();
    let stage_id = format!("stage-{ts_now}-{}-{seq}", std::process::id());
    let resolved_stage_root = match explicit_stage_dir {
        Some(dir) => Some(dir),
        None => match resolve_default_stage_root(
            &collector,
            &project_candidates,
            &prd_candidates,
            &stage_id,
        ) {
            Ok(dir) => Some(dir),
            Err(msg) => {
                failure_codes.insert("stage_dir_unavailable".to_owned());
                failure_reasons.push(bound_redacted(&msg));
                None
            }
        },
    };

    let mut stage_root_preexisted = false;
    if let Some(ref stage_root) = resolved_stage_root {
        if path_has_legacy_dot_anvil_component(stage_root) {
            failure_codes.insert("unsafe_stage_dir".to_owned());
            failure_reasons.push(bound_redacted(&format!(
                "refusing legacy `.anvil` path for staging directory: {}",
                stage_root.display()
            )));
        }
        if let Err(msg) = validate_no_symlink_ancestors(stage_root, "staging directory") {
            failure_codes.insert("symlink_rejected".to_owned());
            failure_reasons.push(bound_redacted(&msg));
        }

        match fs::symlink_metadata(stage_root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    failure_codes.insert("symlink_rejected".to_owned());
                    failure_reasons.push(bound_redacted(&format!(
                        "refusing symlink or non-directory staging path: {}",
                        stage_root.display()
                    )));
                } else {
                    stage_root_preexisted = true;
                    match fs::read_dir(stage_root) {
                        Ok(mut entries) => {
                            if entries.next().is_some() {
                                failure_codes.insert("stage_dir_not_empty".to_owned());
                                failure_reasons.push(bound_redacted(&format!(
                                    "staging directory {} already exists and is not empty; choose a fresh `--stage-dir`",
                                    stage_root.display()
                                )));
                            }
                        }
                        Err(err) => {
                            failure_codes.insert("stage_dir_unreadable".to_owned());
                            failure_reasons.push(bound_redacted(&format!(
                                "unable to inspect staging directory {}: {err}",
                                stage_root.display()
                            )));
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                failure_codes.insert("stage_dir_unreadable".to_owned());
                failure_reasons.push(bound_redacted(&format!(
                    "unable to inspect staging directory {}: {err}",
                    stage_root.display()
                )));
            }
        }

        // Reject ANY overlap between `stage_root` and any source or final destination.
        for src in raw_sources {
            if paths_overlap(stage_root, src) {
                failure_codes.insert("source_target_overlap".to_owned());
                failure_reasons.push(bound_redacted(&format!(
                    "staging directory {} overlaps selected source {}",
                    stage_root.display(),
                    src.display()
                )));
            }
        }
        for cand in &project_candidates {
            if paths_overlap(stage_root, &cand.source_state_dir) {
                failure_codes.insert("source_target_overlap".to_owned());
                failure_reasons.push(bound_redacted(&format!(
                    "staging directory {} overlaps source state directory {}",
                    stage_root.display(),
                    cand.source_state_dir.display()
                )));
            }
            if let Some(ref tgt) = cand.target_state_dir
                && paths_overlap(stage_root, tgt)
            {
                failure_codes.insert("source_target_overlap".to_owned());
                failure_reasons.push(bound_redacted(&format!(
                    "staging directory {} overlaps final target destination {}",
                    stage_root.display(),
                    tgt.display()
                )));
            }
        }
        for cand in &prd_candidates {
            if paths_overlap(stage_root, &cand.source_path) {
                failure_codes.insert("source_target_overlap".to_owned());
                failure_reasons.push(bound_redacted(&format!(
                    "staging directory {} overlaps standalone PRD source {}",
                    stage_root.display(),
                    cand.source_path.display()
                )));
            }
            if let Some(ref tgt) = cand.target_state_dir
                && paths_overlap(stage_root, tgt)
            {
                failure_codes.insert("source_target_overlap".to_owned());
                failure_reasons.push(bound_redacted(&format!(
                    "staging directory {} overlaps final target destination {}",
                    stage_root.display(),
                    tgt.display()
                )));
            }
        }
    }

    if !failure_reasons.is_empty() {
        let codes_vec: Vec<String> = failure_codes.into_iter().collect();
        let details = redact_json_value(&json!({
            "mode": "stage",
            "activated": false,
            "wrote_any_files": false,
            "wrote_final_destination": false,
            "modified_source": false,
            "codes": codes_vec,
            "reasons": failure_reasons,
            "diagnostics": collector.diagnostics,
        }));
        return Err(CliError::GateRejected {
            message: format!(
                "import staging refused with {} blocking error(s); source and destination untouched",
                failure_reasons.len()
            ),
            details,
        });
    }

    let Some(stage_root) = resolved_stage_root else {
        return Err(stage_gate_error(
            StageFailure::new(
                "stage_dir_unavailable",
                "unable to resolve staging directory",
            ),
            &collector.diagnostics,
        ));
    };

    // 2. Create isolated unactivated staging root with automatic cleanup on any failure.
    if !stage_root_preexisted {
        ensure_private_dir_all(&stage_root)?;
    }
    if let Err(failure) = ensure_real_non_symlink_dir(&stage_root, "staging directory") {
        if !stage_root_preexisted {
            let _ = fs::remove_dir_all(&stage_root);
        }
        return Err(stage_gate_error(failure, &collector.diagnostics));
    }
    let mut cleanup = StageCleanupGuard {
        stage_root: stage_root.clone(),
        created_stage_root: !stage_root_preexisted,
        armed: true,
    };
    let items_root = stage_root.join("items");
    ensure_private_dir_all(&items_root)?;
    if let Err(failure) = ensure_real_non_symlink_dir(&items_root, "staging items directory") {
        return Err(stage_gate_error(failure, &collector.diagnostics));
    }

    let import_actor = resolve_actor(global.actor.as_deref(), "cli:import")?;
    let staged_at = Timestamp::now();
    let mut staged_items: Vec<StagedStateOutcome> =
        Vec::with_capacity(project_candidates.len() + prd_candidates.len());
    let mut item_counter: usize = 0;

    // 3. Stage each native Rust project / snapshot backup candidate.
    for cand in &project_candidates {
        item_counter += 1;
        let item_id = format!("item-{item_counter:03}");
        let item_dir = items_root.join(&item_id);
        ensure_private_dir_all(&item_dir)?;

        let Some(ref target_state_dir) = cand.target_state_dir else {
            return Err(stage_gate_error(
                StageFailure::new(
                    "target_resolution_failed",
                    "missing resolved target state dir",
                ),
                &collector.diagnostics,
            ));
        };

        let result = match cand.detected_format {
            PinnedFormat::RustSnapshotBackupV1 => stage_snapshot_backup_item(
                &item_id,
                &item_dir,
                cand,
                target_state_dir,
                collector.prd_filter.as_deref(),
            ),
            PinnedFormat::RustV2State => stage_rust_v2_state_item(
                &item_id,
                &item_dir,
                cand,
                target_state_dir,
                collector.prd_filter.as_deref(),
                &collector.staged_configs,
            ),
            PinnedFormat::PythonAnvilV28 => stage_python_v28_state_item(
                &item_id,
                &item_dir,
                cand,
                target_state_dir,
                collector.prd_filter.as_deref(),
                &collector.staged_configs,
                import_actor.clone(),
                staged_at,
            ),
            _ => Err(StageFailure::new(
                "unsupported_source_format",
                format!(
                    "unsupported staging format for {}",
                    cand.source_state_dir.display()
                ),
            )),
        };

        match result {
            Ok(outcome) => staged_items.push(outcome),
            Err(failure) => return Err(stage_gate_error(failure, &collector.diagnostics)),
        }
    }

    // 4. Stage each standalone PRD Markdown candidate into its own isolated unactivated Rust store.
    for cand in &prd_candidates {
        item_counter += 1;
        let item_id = format!("item-{item_counter:03}");
        let item_dir = items_root.join(&item_id);
        ensure_private_dir_all(&item_dir)?;

        let Some(ref target_state_dir) = cand.target_state_dir else {
            return Err(stage_gate_error(
                StageFailure::new(
                    "target_resolution_failed",
                    "missing resolved target state dir",
                ),
                &collector.diagnostics,
            ));
        };

        match stage_standalone_prd_item(
            &item_id,
            &item_dir,
            cand,
            target_state_dir,
            import_actor.clone(),
            staged_at,
        ) {
            Ok(outcome) => staged_items.push(outcome),
            Err(failure) => return Err(stage_gate_error(failure, &collector.diagnostics)),
        }
    }

    // 5. Write canonical `stage-manifest.json` (`0600` atomic `O_NOFOLLOW`), disarm cleanup guard.
    let total_active_claims: usize = staged_items.iter().map(|i| i.active_claim_count).sum();
    let total_conflict_locks: usize = staged_items.iter().map(|i| i.conflict_lock_count).sum();
    if total_active_claims != 0 || total_conflict_locks != 0 {
        return Err(stage_gate_error(
            StageFailure::new(
                "active_source_claims",
                "staged output unexpectedly reported non-zero active claims or conflict locks",
            ),
            &collector.diagnostics,
        ));
    }

    let manifest = StageManifestDocument {
        stage_version: STAGE_MANIFEST_VERSION,
        stage_id: stage_id.clone(),
        staged_at: staged_at.to_string(),
        activated: false,
        layout: collector.layout,
        active_claim_count: 0,
        conflict_lock_count: 0,
        items: staged_items.clone(),
    };
    let manifest_path = stage_root.join(STAGE_MANIFEST_FILENAME);
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| CliError::InvalidInput(bound_redacted(&err.to_string())))?;
    manifest_bytes.push(b'\n');
    write_atomic_private_bytes(&manifest_path, &manifest_bytes)?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    cleanup.disarm();

    let all_digests_matched = staged_items.iter().all(|item| {
        item.events_digest_matched
            && item.state_digest_matched
            && item.prds.iter().all(|p| p.digest_matched)
    });

    let data = redact_json_value(&json!({
        "mode": "stage",
        "stage_version": STAGE_MANIFEST_VERSION,
        "stage_id": stage_id,
        "stage_dir": stage_root.display().to_string(),
        "manifest_path": manifest_path.display().to_string(),
        "manifest_sha256": manifest_sha256,
        "activated": false,
        "wrote_final_destination": false,
        "modified_source": false,
        "active_claim_count": 0,
        "conflict_lock_count": 0,
        "layout": collector.layout,
        "staged_items": staged_items,
        "diagnostics": collector.diagnostics,
        "summary": {
            "staged_count": staged_items.len(),
            "project_count": project_candidates.len(),
            "standalone_prd_count": prd_candidates.len(),
            "active_claim_count": 0,
            "conflict_lock_count": 0,
            "all_digests_matched": all_digests_matched,
        },
    }));

    let text = format!(
        "Import staged (unactivated, 0 live claims, destination untouched): {} item(s) ({} project(s), {} standalone PRD(s)) at {}",
        staged_items.len(),
        project_candidates.len(),
        prd_candidates.len(),
        redact_text(&stage_root.display().to_string()),
    );

    Ok(CommandOutput::ok(text, data))
}

fn stage_gate_error(failure: StageFailure, diagnostics: &[ImportDiagnostic]) -> CliError {
    let details = redact_json_value(&json!({
        "mode": "stage",
        "activated": false,
        "wrote_any_files": false,
        "wrote_final_destination": false,
        "modified_source": false,
        "foreign_sqlite_installed_as_native": false,
        "foreign_events_installed_as_native": false,
        "codes": [failure.code],
        "reasons": [failure.message],
        "active_claim_blockers": failure.active_claim_blockers,
        "conversion_report": failure.conversion_report,
        "diagnostics": diagnostics,
    }));
    CliError::GateRejected {
        message: format!(
            "import staging failed ({}): {}",
            failure.code, failure.message
        ),
        details,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImportReceipt {
    receipt_version: u32,
    import_id: String,
    imported_at: String,
    source_kind: String,
    detected_format: PinnedFormat,
    source_path: String,
    source_fingerprint: String,
    project_id: String,
    imported_state_sha256: String,
    imported_events_sha256: String,
    imported_last_event_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_last_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_config_sha256: Option<String>,
    imported_files_digest: String,
    imported_prds: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prd_filter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupFileDigest {
    rel_path: String,
    sha256: String,
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImportBackupManifest {
    backup_version: u32,
    backup_id: String,
    created_at: String,
    target_state_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_state_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_events_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_last_event_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_last_event_id: Option<String>,
    files: Vec<BackupFileDigest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImportTxnJournal {
    txn_version: u32,
    txn_id: String,
    created_at: String,
    phase: String,
    target_state_dir: String,
    previous_target_existed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_manifest_sha256: Option<String>,
    expected_receipt_import_id: String,
    expected_staged_state_sha256: String,
    expected_staged_events_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
struct AppliedProjectOutcome {
    item_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    project_key: Option<String>,
    source_kind: SourceKind,
    detected_format: PinnedFormat,
    source_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_state_dir: Option<String>,
    outcome: &'static str,
    wrote: bool,
    no_op: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    events_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_event_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_import_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_action: Option<&'static str>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    removed_on_replace: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    active_claim_blockers: Vec<ActiveClaimBlocker>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conversion_report: Option<ConversionReport>,
}

struct LiveDestinationState {
    state_sha256: String,
    events_sha256: String,
    last_event_seq: u64,
    last_event_id: Option<String>,
    config_sha256: Option<String>,
    files_digest: String,
    removed_on_replace: Vec<String>,
    active_claim_blockers: Vec<ActiveClaimBlocker>,
    receipt: Option<ImportReceipt>,
}

impl LiveDestinationState {
    fn revision_id(&self) -> String {
        format!("seq:{}:events:{}", self.last_event_seq, self.events_sha256)
    }

    fn matches_expected_revision(&self, expected: &str) -> bool {
        if expected == self.revision_id()
            || expected == self.state_sha256
            || expected == self.events_sha256
            || expected == self.last_event_seq.to_string()
            || expected == format!("{}:{}", self.last_event_seq, self.state_sha256)
            || expected == format!("{}:{}", self.last_event_seq, self.events_sha256)
        {
            return true;
        }
        if self.last_event_id.as_deref() == Some(expected) {
            return true;
        }
        if let Some(ref receipt) = self.receipt
            && receipt.import_id == expected
            && self.state_sha256 == receipt.imported_state_sha256
            && self.events_sha256 == receipt.imported_events_sha256
            && self.last_event_seq == receipt.imported_last_event_seq
            && self.last_event_id == receipt.imported_last_event_id
            && self.config_sha256 == receipt.imported_config_sha256
            && self.files_digest == receipt.imported_files_digest
        {
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryOutcome {
    NonePending,
    RecognizedCompletedReceipt,
    RestoredPreviousFromBackup,
    CleanedIncompleteFreshImport,
}

impl RecoveryOutcome {
    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::NonePending => None,
            Self::RecognizedCompletedReceipt => Some("recognized_completed_receipt"),
            Self::RestoredPreviousFromBackup => Some("restored_previous_destination_from_backup"),
            Self::CleanedIncompleteFreshImport => Some("cleaned_incomplete_fresh_import"),
        }
    }
}

struct DirCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl DirCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

struct ApplyRunContext<'a> {
    rust_home: Option<&'a Path>,
    prd_filter: Option<&'a str>,
    replace_requested: bool,
    expected_revision: Option<&'a str>,
    staged_configs: &'a BTreeMap<PathBuf, StagedConfigTarget>,
    import_actor: ActorId,
    applied_at: Timestamp,
}

struct ApplyCommitSpec<'a> {
    item_id: &'a str,
    project_key: Option<&'a str>,
    source_path: &'a Path,
    source_kind: SourceKind,
    detected_format: PinnedFormat,
    target_state_dir: &'a Path,
    staged_state_dir: &'a Path,
    staged: StagedStateOutcome,
    source_fingerprint: String,
}

fn apply_staged_projects_and_prds(
    collector: PreviewCollector,
    raw_sources: &[PathBuf],
    expected_revision: Option<String>,
    global: &GlobalOpts,
) -> Result<CommandOutput, CliError> {
    if collector.direct_sensitive_selected {
        let details = redact_json_value(&json!({
            "mode": "apply",
            "apply_scope": "projects",
            "wrote_any_files": false,
            "modified_source": false,
            "codes": ["sensitive_file_excluded"],
            "reasons": ["refusing to import sensitive credential, key, account, or `.env` file"],
            "excluded_sensitive": collector.excluded_sensitive,
            "diagnostics": collector.diagnostics,
        }));
        return Err(CliError::GateRejected {
            message: "import apply refused: sensitive file selected; zero files written".to_owned(),
            details,
        });
    }

    let import_actor = resolve_actor(global.actor.as_deref(), "cli:import")?;
    let applied_at = Timestamp::now();
    let ctx = ApplyRunContext {
        rust_home: collector.rust_home.as_deref(),
        prd_filter: collector.prd_filter.as_deref(),
        replace_requested: collector.replace_requested,
        expected_revision: expected_revision.as_deref(),
        staged_configs: &collector.staged_configs,
        import_actor,
        applied_at,
    };

    // Detect duplicate normalized target destinations across selected projects & standalone PRDs.
    let mut target_counts: BTreeMap<PathBuf, usize> = BTreeMap::new();
    for cand in collector.staged_project_candidates.values() {
        if let Some(ref tgt) = cand.target_state_dir {
            *target_counts.entry(normalize_target_key(tgt)).or_insert(0) += 1;
        }
    }
    let mut prd_target_counts: BTreeMap<(PathBuf, String), usize> = BTreeMap::new();
    for cand in &collector.staged_prd_candidates {
        if let Some(ref tgt) = cand.target_state_dir {
            let norm = normalize_target_key(tgt);
            *target_counts.entry(norm.clone()).or_insert(0) += 1;
            *prd_target_counts
                .entry((norm, cand.prd_id.clone()))
                .or_insert(0) += 1;
        }
    }

    let mut outcomes: Vec<AppliedProjectOutcome> = Vec::new();
    let mut item_counter: usize = 0;

    // 1. Record explicit refused outcomes for any unmapped/ambiguous project entries that were
    //    never added to `staged_project_candidates` (e.g. orphan home workspace without owner).
    for (group_key, entry) in &collector.projects {
        if collector.staged_project_candidates.contains_key(group_key) {
            continue;
        }
        item_counter += 1;
        let item_id = format!("apply-{item_counter:03}");
        let reason = entry.diagnostics.first().cloned().unwrap_or_else(|| {
            "project mapping is ambiguous or unmapped and cannot be applied".to_owned()
        });
        outcomes.push(AppliedProjectOutcome {
            item_id,
            project_key: Some(entry.project_key.clone()),
            source_kind: SourceKind::StateDir,
            detected_format: entry.detected_format,
            source_path: entry
                .source_state_dir
                .clone()
                .unwrap_or_else(|| entry.project_key.clone()),
            target_state_dir: entry.target_state_dir.clone(),
            outcome: "refused",
            wrote: false,
            no_op: false,
            error_code: Some("unmapped_project".to_owned()),
            reason: Some(bound_redacted(&reason)),
            project_id: entry.project_id.clone(),
            state_sha256: None,
            events_sha256: None,
            last_event_seq: None,
            last_event_id: None,
            receipt_path: None,
            receipt_import_id: None,
            backup_dir: None,
            backup_manifest_sha256: None,
            recovery_action: None,
            removed_on_replace: Vec::new(),
            active_claim_blockers: entry.active_claim_blockers.clone(),
            conversion_report: None,
        });
    }

    // 2. Independently stage, verify, recover (if interrupted), and apply each project candidate.
    for (group_key, cand) in &collector.staged_project_candidates {
        item_counter += 1;
        let item_id = format!("apply-{item_counter:03}");
        let preview_entry = collector.projects.get(group_key);
        let outcome = apply_single_project_candidate(
            &item_id,
            cand,
            preview_entry,
            &target_counts,
            raw_sources,
            &ctx,
        );
        outcomes.push(outcome);
    }

    // 3. Independently stage, verify, recover (if interrupted), and apply each standalone PRD.
    for cand in &collector.staged_prd_candidates {
        item_counter += 1;
        let item_id = format!("apply-{item_counter:03}");
        let outcome = apply_single_standalone_prd_candidate(
            &item_id,
            cand,
            &target_counts,
            &prd_target_counts,
            &ctx,
        );
        outcomes.push(outcome);
    }

    // 4. Record explicit refused outcomes for any top-level unsupported/ambiguous source items
    //    (e.g., a symlinked or corrupt extra `--source`) not already represented in `outcomes`.
    let existing_outcome_sources: BTreeSet<String> =
        outcomes.iter().map(|o| o.source_path.clone()).collect();
    for item in &collector.unsupported_items {
        if existing_outcome_sources.contains(&item.source_path) {
            continue;
        }
        item_counter += 1;
        outcomes.push(AppliedProjectOutcome {
            item_id: format!("apply-{item_counter:03}"),
            project_key: None,
            source_kind: SourceKind::Unsupported,
            detected_format: PinnedFormat::Unsupported,
            source_path: item.source_path.clone(),
            target_state_dir: None,
            outcome: "refused",
            wrote: false,
            no_op: false,
            error_code: Some(item.code.to_owned()),
            reason: Some(item.message.clone()),
            project_id: None,
            state_sha256: None,
            events_sha256: None,
            last_event_seq: None,
            last_event_id: None,
            receipt_path: None,
            receipt_import_id: None,
            backup_dir: None,
            backup_manifest_sha256: None,
            recovery_action: None,
            removed_on_replace: Vec::new(),
            active_claim_blockers: Vec::new(),
            conversion_report: None,
        });
    }

    let applied_count = outcomes.iter().filter(|o| o.outcome == "applied").count();
    let replaced_count = outcomes.iter().filter(|o| o.outcome == "replaced").count();
    let unchanged_count = outcomes.iter().filter(|o| o.outcome == "unchanged").count();
    let refused_count = outcomes.iter().filter(|o| o.outcome == "refused").count();
    let failed_count = outcomes.iter().filter(|o| o.outcome == "failed").count();
    let succeeded_count = applied_count + replaced_count + unchanged_count;
    let wrote_any_files = outcomes.iter().any(|o| o.wrote);
    let all_noop = refused_count == 0 && failed_count == 0 && !wrote_any_files;
    let recovered_count = outcomes
        .iter()
        .filter(|o| o.recovery_action.is_some())
        .count();

    let mut error_codes: BTreeSet<String> = BTreeSet::new();
    let mut failure_reasons: Vec<String> = Vec::new();
    for o in &outcomes {
        if let Some(ref c) = o.error_code {
            error_codes.insert(c.clone());
        }
        if let Some(ref r) = o.reason {
            failure_reasons.push(r.clone());
        }
    }

    // Also include top-level source-level unsupported/missing items (e.g., symlinked extra source).
    for item in &collector.unsupported_items {
        if !error_codes.contains(item.code) && outcomes.is_empty() {
            error_codes.insert(item.code.to_owned());
            failure_reasons.push(item.message.clone());
        }
    }

    let summary = json!({
        "total_items": outcomes.len(),
        "succeeded_count": succeeded_count,
        "applied_count": applied_count,
        "replaced_count": replaced_count,
        "unchanged_count": unchanged_count,
        "refused_count": refused_count,
        "failed_count": failed_count,
        "recovered_count": recovered_count,
        "wrote_any_files": wrote_any_files,
        "all_noop": all_noop,
    });

    let data = redact_json_value(&json!({
        "mode": "apply",
        "apply_scope": "projects",
        "replace_requested": collector.replace_requested,
        "expected_revision": expected_revision,
        "wrote_any_files": wrote_any_files,
        "modified_source": false,
        "all_noop": all_noop,
        "layout": collector.layout,
        "rust_home": collector.rust_home.as_ref().map(|p| p.display().to_string()),
        "project_outcomes": outcomes,
        "codes": error_codes.into_iter().collect::<Vec<String>>(),
        "reasons": failure_reasons,
        "excluded_sensitive": collector.excluded_sensitive,
        "diagnostics": collector.diagnostics,
        "summary": summary,
    }));

    if refused_count > 0 || failed_count > 0 {
        return Err(CliError::GateRejected {
            message: format!(
                "import apply completed with {succeeded_count} succeeded ({applied_count} applied, {replaced_count} replaced, {unchanged_count} unchanged) and {} failed/refused ({refused_count} refused, {failed_count} failed)",
                refused_count + failed_count,
            ),
            details: data,
        });
    }

    let text = format!(
        "Import applied: {} item(s) ({applied_count} applied, {replaced_count} replaced, {unchanged_count} unchanged no-op, {recovered_count} recovered)",
        outcomes.len(),
    );
    Ok(CommandOutput::ok(text, data))
}

#[allow(clippy::too_many_arguments)]
fn refused_project_outcome(
    item_id: &str,
    project_key: Option<&str>,
    source_kind: SourceKind,
    detected_format: PinnedFormat,
    source_path: &Path,
    target_state_dir: Option<&Path>,
    error_code: impl Into<String>,
    reason: impl AsRef<str>,
    recovery_action: Option<&'static str>,
) -> AppliedProjectOutcome {
    AppliedProjectOutcome {
        item_id: item_id.to_owned(),
        project_key: project_key.map(str::to_owned),
        source_kind,
        detected_format,
        source_path: redact_text(&source_path.display().to_string()),
        target_state_dir: target_state_dir.map(|p| redact_text(&p.display().to_string())),
        outcome: "refused",
        wrote: false,
        no_op: false,
        error_code: Some(error_code.into()),
        reason: Some(bound_redacted(reason.as_ref())),
        project_id: None,
        state_sha256: None,
        events_sha256: None,
        last_event_seq: None,
        last_event_id: None,
        receipt_path: None,
        receipt_import_id: None,
        backup_dir: None,
        backup_manifest_sha256: None,
        recovery_action,
        removed_on_replace: Vec::new(),
        active_claim_blockers: Vec::new(),
        conversion_report: None,
    }
}

fn apply_single_project_candidate(
    item_id: &str,
    cand: &StagedProjectCandidate,
    preview_entry: Option<&ProjectMappingEntry>,
    target_counts: &BTreeMap<PathBuf, usize>,
    raw_sources: &[PathBuf],
    ctx: &ApplyRunContext<'_>,
) -> AppliedProjectOutcome {
    let source_kind = if cand.detected_format == PinnedFormat::RustSnapshotBackupV1 {
        SourceKind::SnapshotBackup
    } else {
        SourceKind::StateDir
    };

    // 1. Validate format, pre-staging path safety, overlap, and target resolution BEFORE writing.
    if !matches!(
        cand.detected_format,
        PinnedFormat::PythonAnvilV28
            | PinnedFormat::RustV2State
            | PinnedFormat::RustSnapshotBackupV1
    ) {
        let reason = preview_entry
            .and_then(|e| e.diagnostics.first().cloned())
            .unwrap_or_else(|| {
                format!(
                    "source {} has unsupported or invalid format for apply",
                    cand.source_state_dir.display()
                )
            });
        return refused_project_outcome(
            item_id,
            Some(&cand.project_key),
            source_kind,
            cand.detected_format,
            &cand.source_state_dir,
            cand.target_state_dir.as_deref(),
            "unsupported_source_format",
            reason,
            None,
        );
    }

    let Some(ref target_state_dir) = cand.target_state_dir else {
        return refused_project_outcome(
            item_id,
            Some(&cand.project_key),
            source_kind,
            cand.detected_format,
            &cand.source_state_dir,
            None,
            "target_resolution_failed",
            format!(
                "source {} has no resolved target Rust destination; pass `--target-root <DIR>` or `--state-dir <DIR>`",
                cand.source_state_dir.display()
            ),
            None,
        );
    };

    if path_has_legacy_dot_anvil_component(target_state_dir) {
        return refused_project_outcome(
            item_id,
            Some(&cand.project_key),
            source_kind,
            cand.detected_format,
            &cand.source_state_dir,
            Some(target_state_dir),
            "unsafe_target_path",
            format!(
                "refusing legacy `.anvil` destination path: {}",
                target_state_dir.display()
            ),
            None,
        );
    }
    if let Err(msg) = validate_no_symlink_ancestors(target_state_dir, "target state directory") {
        return refused_project_outcome(
            item_id,
            Some(&cand.project_key),
            source_kind,
            cand.detected_format,
            &cand.source_state_dir,
            Some(target_state_dir),
            "symlink_rejected",
            msg,
            None,
        );
    }
    if paths_overlap(&cand.source_state_dir, target_state_dir) {
        return refused_project_outcome(
            item_id,
            Some(&cand.project_key),
            source_kind,
            cand.detected_format,
            &cand.source_state_dir,
            Some(target_state_dir),
            "source_target_overlap",
            format!(
                "source state directory {} overlaps target Rust state directory {}",
                cand.source_state_dir.display(),
                target_state_dir.display()
            ),
            None,
        );
    }
    let norm_tgt = normalize_target_key(target_state_dir);
    if target_counts.get(&norm_tgt).copied().unwrap_or(0) > 1 {
        return refused_project_outcome(
            item_id,
            Some(&cand.project_key),
            source_kind,
            cand.detected_format,
            &cand.source_state_dir,
            Some(target_state_dir),
            "duplicate_target_destination",
            format!(
                "multiple selected sources target the same destination {}",
                target_state_dir.display()
            ),
            None,
        );
    }

    if matches!(
        cand.status,
        MappingStatus::Blocked
            | MappingStatus::Ambiguous
            | MappingStatus::Unsupported
            | MappingStatus::Missing
    ) && !cand.blocked_only_by_claims
    {
        let reason = preview_entry
            .and_then(|e| e.diagnostics.first().cloned())
            .unwrap_or_else(|| {
                format!(
                    "source {} is blocked or ambiguous and cannot be applied",
                    cand.source_state_dir.display()
                )
            });
        let code = if cand.status == MappingStatus::Ambiguous {
            "ambiguous_project_mapping"
        } else {
            "candidate_blocked"
        };
        return refused_project_outcome(
            item_id,
            Some(&cand.project_key),
            source_kind,
            cand.detected_format,
            &cand.source_state_dir,
            Some(target_state_dir),
            code,
            reason,
            None,
        );
    }

    // 2. If a previous interrupted transaction journal already exists alongside `target_state_dir`,
    //    acquire the target lock and run crash recovery FIRST so a half-converted destination is
    //    never left exposed even if the new source later fails validation!
    let pre_recovery = match maybe_recover_existing_txn_before_stage(target_state_dir) {
        Ok(rec) => rec,
        Err((code, msg)) => {
            return refused_project_outcome(
                item_id,
                Some(&cand.project_key),
                source_kind,
                cand.detected_format,
                &cand.source_state_dir,
                Some(target_state_dir),
                code,
                msg,
                None,
            );
        }
    };

    // 3. Stage & verify source in an isolated temporary scratch directory (auto-cleaned on drop!).
    let scratch_root = match create_apply_scratch_dir(
        ctx.rust_home,
        target_state_dir,
        raw_sources,
        &cand.source_state_dir,
    ) {
        Ok(dir) => dir,
        Err((code, msg)) => {
            return refused_project_outcome(
                item_id,
                Some(&cand.project_key),
                source_kind,
                cand.detected_format,
                &cand.source_state_dir,
                Some(target_state_dir),
                code,
                msg,
                pre_recovery.as_str(),
            );
        }
    };
    let _scratch_guard = DirCleanupGuard::new(scratch_root.clone());
    let item_dir = scratch_root.join(item_id);
    if let Err(err) = ensure_private_dir_all(&item_dir) {
        return refused_project_outcome(
            item_id,
            Some(&cand.project_key),
            source_kind,
            cand.detected_format,
            &cand.source_state_dir,
            Some(target_state_dir),
            "staging_dir_error",
            format!("unable to prepare isolated staging directory: {err}"),
            pre_recovery.as_str(),
        );
    }

    let staged_res = match cand.detected_format {
        PinnedFormat::RustSnapshotBackupV1 => {
            stage_snapshot_backup_item(item_id, &item_dir, cand, target_state_dir, ctx.prd_filter)
        }
        PinnedFormat::RustV2State => stage_rust_v2_state_item(
            item_id,
            &item_dir,
            cand,
            target_state_dir,
            ctx.prd_filter,
            ctx.staged_configs,
        ),
        PinnedFormat::PythonAnvilV28 => stage_python_v28_state_item(
            item_id,
            &item_dir,
            cand,
            target_state_dir,
            ctx.prd_filter,
            ctx.staged_configs,
            ctx.import_actor.clone(),
            ctx.applied_at,
        ),
        _ => Err(StageFailure::new(
            "unsupported_source_format",
            "unsupported project format for apply",
        )),
    };

    let staged = match staged_res {
        Ok(s) => s,
        Err(failure) => {
            let mut out = refused_project_outcome(
                item_id,
                Some(&cand.project_key),
                source_kind,
                cand.detected_format,
                &cand.source_state_dir,
                Some(target_state_dir),
                failure.code,
                failure.message,
                pre_recovery.as_str(),
            );
            out.active_claim_blockers = failure.active_claim_blockers;
            out.conversion_report = failure.conversion_report.map(|b| *b);
            return out;
        }
    };

    let staged_state_dir = item_dir.join("state");
    let source_config_sha256 =
        read_regular_file_bounded(&cand.source_state_dir.join("config.yaml"), MAX_CONFIG_BYTES)
            .ok()
            .map(|b| sha256_hex(&b));
    let source_fingerprint =
        compute_import_source_fingerprint(&staged, ctx.prd_filter, source_config_sha256.as_deref());

    commit_staged_state_to_destination(
        ApplyCommitSpec {
            item_id,
            project_key: Some(&cand.project_key),
            source_path: &cand.source_state_dir,
            source_kind,
            detected_format: cand.detected_format,
            target_state_dir,
            staged_state_dir: &staged_state_dir,
            staged,
            source_fingerprint,
        },
        pre_recovery,
        ctx,
    )
}

fn apply_single_standalone_prd_candidate(
    item_id: &str,
    cand: &StagedPrdCandidate,
    target_counts: &BTreeMap<PathBuf, usize>,
    prd_target_counts: &BTreeMap<(PathBuf, String), usize>,
    ctx: &ApplyRunContext<'_>,
) -> AppliedProjectOutcome {
    let Some(ref target_state_dir) = cand.target_state_dir else {
        return refused_project_outcome(
            item_id,
            cand.target_workspace_key.as_deref(),
            SourceKind::StandalonePrd,
            PinnedFormat::StandalonePrdMarkdownV1,
            &cand.source_path,
            None,
            "target_resolution_failed",
            format!(
                "standalone PRD {} has no resolved target Rust destination; pass `--target-root <DIR>` or `--state-dir <DIR>`",
                cand.source_path.display()
            ),
            None,
        );
    };

    if path_has_legacy_dot_anvil_component(target_state_dir) {
        return refused_project_outcome(
            item_id,
            cand.target_workspace_key.as_deref(),
            SourceKind::StandalonePrd,
            PinnedFormat::StandalonePrdMarkdownV1,
            &cand.source_path,
            Some(target_state_dir),
            "unsafe_target_path",
            format!(
                "refusing legacy `.anvil` destination path: {}",
                target_state_dir.display()
            ),
            None,
        );
    }
    if let Err(msg) = validate_target_prds_dir_safe(target_state_dir) {
        return refused_project_outcome(
            item_id,
            cand.target_workspace_key.as_deref(),
            SourceKind::StandalonePrd,
            PinnedFormat::StandalonePrdMarkdownV1,
            &cand.source_path,
            Some(target_state_dir),
            "symlink_rejected",
            msg,
            None,
        );
    }
    if paths_overlap(&cand.source_path, target_state_dir) {
        return refused_project_outcome(
            item_id,
            cand.target_workspace_key.as_deref(),
            SourceKind::StandalonePrd,
            PinnedFormat::StandalonePrdMarkdownV1,
            &cand.source_path,
            Some(target_state_dir),
            "source_target_overlap",
            format!(
                "standalone PRD source {} overlaps target Rust state directory {}",
                cand.source_path.display(),
                target_state_dir.display()
            ),
            None,
        );
    }
    let norm_tgt = normalize_target_key(target_state_dir);
    if target_counts.get(&norm_tgt).copied().unwrap_or(0) > 1
        || prd_target_counts
            .get(&(norm_tgt, cand.prd_id.clone()))
            .copied()
            .unwrap_or(0)
            > 1
    {
        return refused_project_outcome(
            item_id,
            cand.target_workspace_key.as_deref(),
            SourceKind::StandalonePrd,
            PinnedFormat::StandalonePrdMarkdownV1,
            &cand.source_path,
            Some(target_state_dir),
            "duplicate_target_destination",
            format!(
                "multiple selected sources target the same destination {}",
                target_state_dir.display()
            ),
            None,
        );
    }
    if matches!(
        cand.status,
        MappingStatus::Blocked
            | MappingStatus::Ambiguous
            | MappingStatus::Unsupported
            | MappingStatus::Missing
    ) {
        return refused_project_outcome(
            item_id,
            cand.target_workspace_key.as_deref(),
            SourceKind::StandalonePrd,
            PinnedFormat::StandalonePrdMarkdownV1,
            &cand.source_path,
            Some(target_state_dir),
            "candidate_blocked",
            format!(
                "standalone PRD {} is blocked and cannot be applied",
                cand.source_path.display()
            ),
            None,
        );
    }

    let pre_recovery = match maybe_recover_existing_txn_before_stage(target_state_dir) {
        Ok(rec) => rec,
        Err((code, msg)) => {
            return refused_project_outcome(
                item_id,
                cand.target_workspace_key.as_deref(),
                SourceKind::StandalonePrd,
                PinnedFormat::StandalonePrdMarkdownV1,
                &cand.source_path,
                Some(target_state_dir),
                code,
                msg,
                None,
            );
        }
    };

    let scratch_root =
        match create_apply_scratch_dir(ctx.rust_home, target_state_dir, &[], &cand.source_path) {
            Ok(dir) => dir,
            Err((code, msg)) => {
                return refused_project_outcome(
                    item_id,
                    cand.target_workspace_key.as_deref(),
                    SourceKind::StandalonePrd,
                    PinnedFormat::StandalonePrdMarkdownV1,
                    &cand.source_path,
                    Some(target_state_dir),
                    code,
                    msg,
                    pre_recovery.as_str(),
                );
            }
        };
    let _scratch_guard = DirCleanupGuard::new(scratch_root.clone());
    let item_dir = scratch_root.join(item_id);
    if let Err(err) = ensure_private_dir_all(&item_dir) {
        return refused_project_outcome(
            item_id,
            cand.target_workspace_key.as_deref(),
            SourceKind::StandalonePrd,
            PinnedFormat::StandalonePrdMarkdownV1,
            &cand.source_path,
            Some(target_state_dir),
            "staging_dir_error",
            format!("unable to prepare isolated staging directory: {err}"),
            pre_recovery.as_str(),
        );
    }

    let staged = match stage_standalone_prd_item(
        item_id,
        &item_dir,
        cand,
        target_state_dir,
        ctx.import_actor.clone(),
        ctx.applied_at,
    ) {
        Ok(s) => s,
        Err(failure) => {
            let mut out = refused_project_outcome(
                item_id,
                cand.target_workspace_key.as_deref(),
                SourceKind::StandalonePrd,
                PinnedFormat::StandalonePrdMarkdownV1,
                &cand.source_path,
                Some(target_state_dir),
                failure.code,
                failure.message,
                pre_recovery.as_str(),
            );
            out.active_claim_blockers = failure.active_claim_blockers;
            out.conversion_report = failure.conversion_report.map(|b| *b);
            return out;
        }
    };

    let staged_state_dir = item_dir.join("state");
    let source_fingerprint = compute_import_source_fingerprint(&staged, Some(&cand.prd_id), None);

    commit_staged_state_to_destination(
        ApplyCommitSpec {
            item_id,
            project_key: cand.target_workspace_key.as_deref(),
            source_path: &cand.source_path,
            source_kind: SourceKind::StandalonePrd,
            detected_format: PinnedFormat::StandalonePrdMarkdownV1,
            target_state_dir,
            staged_state_dir: &staged_state_dir,
            staged,
            source_fingerprint,
        },
        pre_recovery,
        ctx,
    )
}

fn create_apply_scratch_dir(
    rust_home: Option<&Path>,
    target_state_dir: &Path,
    raw_sources: &[PathBuf],
    source_path: &Path,
) -> Result<PathBuf, (&'static str, String)> {
    let seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts_now = chrono::Utc::now().timestamp();
    let scratch_id = format!("apply-{ts_now}-{}-{seq}", std::process::id());
    let scratch_root = if let Some(rh) = rust_home {
        rh.join(".import-staging").join(&scratch_id)
    } else if let Some(parent) = target_state_dir.parent() {
        parent.join(format!(".anvil-import-staging-{scratch_id}"))
    } else {
        return Err((
            "stage_dir_unavailable",
            "unable to resolve temporary staging directory for apply".to_owned(),
        ));
    };

    if path_has_legacy_dot_anvil_component(&scratch_root) {
        return Err((
            "unsafe_stage_dir",
            format!(
                "refusing legacy `.anvil` path for temporary staging dir: {}",
                scratch_root.display()
            ),
        ));
    }
    validate_no_symlink_ancestors(&scratch_root, "apply staging directory")
        .map_err(|msg| ("symlink_rejected", msg))?;
    if paths_overlap(&scratch_root, source_path)
        || paths_overlap(&scratch_root, target_state_dir)
        || raw_sources.iter().any(|s| paths_overlap(&scratch_root, s))
    {
        return Err((
            "source_target_overlap",
            format!(
                "temporary staging directory {} overlaps source or destination",
                scratch_root.display()
            ),
        ));
    }
    ensure_private_dir_all(&scratch_root).map_err(|err| {
        (
            "staging_dir_error",
            format!("unable to create temporary staging directory: {err}"),
        )
    })?;
    ensure_real_non_symlink_dir(&scratch_root, "apply staging directory")
        .map_err(|f| (f.code, f.message))?;
    Ok(scratch_root)
}

fn target_sibling_paths(
    target_state_dir: &Path,
) -> Result<(PathBuf, String, PathBuf, PathBuf), (&'static str, String)> {
    let parent = target_state_dir.parent().ok_or_else(|| {
        (
            "unsafe_target_path",
            format!(
                "target state directory {} has no parent directory",
                target_state_dir.display()
            ),
        )
    })?;
    let name = target_state_dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .ok_or_else(|| {
            (
                "unsafe_target_path",
                format!(
                    "target state directory {} has invalid directory name",
                    target_state_dir.display()
                ),
            )
        })?
        .to_owned();
    let lock_path = parent.join(format!(".{name}.import.lock"));
    let txn_path = parent.join(format!(".{name}.import-txn.json"));
    Ok((parent.to_path_buf(), name, lock_path, txn_path))
}

fn acquire_import_target_lock(lock_path: &Path) -> Result<File, (&'static str, String)> {
    validate_no_symlink_ancestors(lock_path, "import target lock")
        .map_err(|msg| ("symlink_rejected", msg))?;
    if let Ok(meta) = fs::symlink_metadata(lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err((
            "symlink_rejected",
            format!(
                "refusing symlink or non-regular import lock file: {}",
                lock_path.display()
            ),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(lock_path).map_err(|err| {
        (
            "target_lock_failed",
            format!("unable to open import lock {}: {err}", lock_path.display()),
        )
    })?;
    file.try_lock().map_err(|err| match err {
        TryLockError::WouldBlock => (
            "active_import_in_progress",
            format!(
                "another import or replacement holds {}; wait for it to finish and retry",
                lock_path.display()
            ),
        ),
        TryLockError::Error(io_err) => (
            "target_lock_failed",
            format!(
                "unable to acquire exclusive import lock {}: {io_err}",
                lock_path.display()
            ),
        ),
    })?;
    Ok(file)
}

fn maybe_recover_existing_txn_before_stage(
    target_state_dir: &Path,
) -> Result<RecoveryOutcome, (&'static str, String)> {
    let (_parent, _name, lock_path, txn_path) = target_sibling_paths(target_state_dir)?;
    match fs::symlink_metadata(&txn_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RecoveryOutcome::NonePending);
        }
        Err(err) => {
            return Err((
                "recovery_failed",
                format!(
                    "unable to inspect interrupted import journal {}: {err}",
                    txn_path.display()
                ),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err((
                "symlink_rejected",
                format!(
                    "refusing symlink or non-regular import journal: {}",
                    txn_path.display()
                ),
            ));
        }
        Ok(_) => {}
    }

    let _lock = acquire_import_target_lock(&lock_path)?;
    recover_interrupted_import_txn(target_state_dir, &txn_path)
}

fn recover_interrupted_import_txn(
    target_state_dir: &Path,
    txn_path: &Path,
) -> Result<RecoveryOutcome, (&'static str, String)> {
    match fs::symlink_metadata(txn_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RecoveryOutcome::NonePending);
        }
        Err(err) => {
            return Err((
                "recovery_failed",
                format!(
                    "unable to inspect import journal {}: {err}",
                    txn_path.display()
                ),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err((
                "symlink_rejected",
                format!(
                    "refusing symlink or non-regular import journal: {}",
                    txn_path.display()
                ),
            ));
        }
        Ok(_) => {}
    }

    let raw = read_regular_file_bounded(txn_path, MAX_MANIFEST_BYTES)
        .map_err(|msg| ("recovery_failed", msg))?;
    let txn: ImportTxnJournal = serde_json::from_slice(&raw).map_err(|err| {
        (
            "corrupt_import_journal",
            format!("interrupted import journal is malformed JSON: {err}"),
        )
    })?;
    if txn.txn_version != IMPORT_TXN_VERSION {
        return Err((
            "unsupported_import_journal",
            format!("unsupported import journal version {}", txn.txn_version),
        ));
    }

    let expected_target_norm = canonicalize_existing_prefix(target_state_dir);
    let journal_target_norm = canonicalize_existing_prefix(Path::new(&txn.target_state_dir));
    if expected_target_norm != journal_target_norm {
        return Err((
            "corrupt_import_journal",
            "interrupted import journal target path does not match selected destination".to_owned(),
        ));
    }

    // 1. Check whether the interrupted import ALREADY committed the completed receipt and
    //    passes full replay equivalence + non-core file digest verification!
    if is_non_symlink_dir(target_state_dir)
        && let Ok(Some(receipt)) = read_import_receipt_readonly(target_state_dir)
        && receipt.import_id == txn.expected_receipt_import_id
        && receipt.imported_state_sha256 == txn.expected_staged_state_sha256
        && receipt.imported_events_sha256 == txn.expected_staged_events_sha256
        && compute_dir_non_core_files_digest(target_state_dir)
            .ok()
            .is_some_and(|(digest, _)| digest == receipt.imported_files_digest)
        && verify_live_destination_matches_expected_state(
            target_state_dir,
            &txn.expected_staged_state_sha256,
            &txn.expected_staged_events_sha256,
        )
        .is_ok()
    {
        cleanup_stale_sibling_dirs(target_state_dir);
        let _ = fs::remove_file(txn_path);
        return Ok(RecoveryOutcome::RecognizedCompletedReceipt);
    }

    // 2. Otherwise, if a previous destination existed, recover it byte-for-byte from the
    //    verified unit backup before exposing or touching the destination!
    if txn.previous_target_existed {
        let Some(ref raw_backup_dir) = txn.backup_dir else {
            return Err((
                "corrupt_backup_recovery_failed",
                "interrupted replacement journal is missing `backup_dir`; cannot recover previous destination safely".to_owned(),
            ));
        };
        let Some(ref expected_manifest_sha) = txn.backup_manifest_sha256 else {
            return Err((
                "corrupt_backup_recovery_failed",
                "interrupted replacement journal is missing `backup_manifest_sha256`; cannot verify backup".to_owned(),
            ));
        };
        let backup_dir = PathBuf::from(raw_backup_dir);
        validate_no_symlink_ancestors(&backup_dir, "recovery backup directory")
            .map_err(|msg| ("symlink_rejected", msg))?;
        if path_has_legacy_dot_anvil_component(&backup_dir)
            || paths_overlap(&backup_dir, target_state_dir)
        {
            return Err((
                "corrupt_backup_recovery_failed",
                format!(
                    "refusing unsafe recovery backup directory: {}",
                    backup_dir.display()
                ),
            ));
        }

        let backup_manifest =
            verify_destination_backup_dir(&backup_dir, Some(expected_manifest_sha))
                .map_err(|msg| ("corrupt_backup_recovery_failed", msg))?;

        let (parent, name, _, _) = target_sibling_paths(target_state_dir)?;
        let seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let recover_staging = parent.join(format!(".{name}.recover.{}.{seq}", std::process::id()));
        let mut recover_guard = DirCleanupGuard::new(recover_staging.clone());
        let backup_state_src = backup_dir.join("state");
        copy_verified_dir_tree(&backup_state_src, &recover_staging)
            .map_err(|msg| ("corrupt_backup_recovery_failed", msg))?;

        // Re-verify copied recovery tree against manifest digests before installing!
        verify_copied_tree_against_backup_manifest(&recover_staging, &backup_manifest)
            .map_err(|msg| ("corrupt_backup_recovery_failed", msg))?;

        let mut moved_broken: Option<PathBuf> = None;
        if let Ok(meta) = fs::symlink_metadata(target_state_dir) {
            if meta.file_type().is_symlink() {
                return Err((
                    "symlink_rejected",
                    format!(
                        "refusing to recover over symlinked target state path: {}",
                        target_state_dir.display()
                    ),
                ));
            }
            let broken_path = parent.join(format!(".{name}.broken.{}.{seq}", std::process::id()));
            fs::rename(target_state_dir, &broken_path).map_err(|err| {
                (
                    "recovery_failed",
                    format!("unable to move partial destination aside during recovery: {err}"),
                )
            })?;
            moved_broken = Some(broken_path);
        }

        if let Err(err) = fs::rename(&recover_staging, target_state_dir) {
            if let Some(ref broken) = moved_broken {
                let _ = fs::rename(broken, target_state_dir);
            }
            return Err((
                "recovery_failed",
                format!("unable to atomically install recovered backup: {err}"),
            ));
        }
        recover_guard.disarm();
        sync_parent_dir(&parent);
        if let Some(broken) = moved_broken {
            let _ = fs::remove_dir_all(&broken);
        }
        cleanup_stale_sibling_dirs(target_state_dir);
        let _ = fs::remove_file(txn_path);
        return Ok(RecoveryOutcome::RestoredPreviousFromBackup);
    }

    // 3. Interrupted fresh import (no previous destination existed): remove partial destination
    //    so a half-converted project is never exposed, then remove the journal.
    if let Ok(meta) = fs::symlink_metadata(target_state_dir) {
        if meta.file_type().is_symlink() {
            return Err((
                "symlink_rejected",
                format!(
                    "refusing to clean symlinked target state path: {}",
                    target_state_dir.display()
                ),
            ));
        }
        if meta.is_dir() {
            fs::remove_dir_all(target_state_dir).map_err(|err| {
                (
                    "recovery_failed",
                    format!("unable to clean partial fresh destination: {err}"),
                )
            })?;
        } else {
            fs::remove_file(target_state_dir).map_err(|err| {
                (
                    "recovery_failed",
                    format!("unable to clean partial fresh destination file: {err}"),
                )
            })?;
        }
    }
    cleanup_stale_sibling_dirs(target_state_dir);
    let _ = fs::remove_file(txn_path);
    Ok(RecoveryOutcome::CleanedIncompleteFreshImport)
}

fn cleanup_stale_sibling_dirs(target_state_dir: &Path) {
    let Ok((parent, name, _, _)) = target_sibling_paths(target_state_dir) else {
        return;
    };
    let old_prefix = format!(".{name}.old.");
    let stg_prefix = format!(".{name}.staging.");
    let Ok(entries) = fs::read_dir(&parent) else {
        return;
    };
    for entry in entries.flatten().take(MAX_INVENTORY_ENTRIES) {
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with(&old_prefix) || fname.starts_with(&stg_prefix) {
            let p = entry.path();
            if is_non_symlink_dir(&p) {
                let _ = fs::remove_dir_all(&p);
            }
        }
    }
}

fn verify_live_destination_matches_expected_state(
    target_state_dir: &Path,
    expected_state_sha256: &str,
    expected_events_sha256: &str,
) -> Result<(), String> {
    let events_bytes = read_regular_file_bounded(
        &target_state_dir.join(EVENTS_LOG_FILENAME),
        MAX_STAGED_EVENTS_BYTES,
    )?;
    if sha256_hex(&events_bytes) != expected_events_sha256 {
        return Err("destination events.jsonl digest does not match expected receipt".to_owned());
    }
    let db_path = target_state_dir.join(STATE_DB_FILENAME);
    if !is_regular_non_symlink_file(&db_path) {
        return Err("destination state.db missing or unsafe".to_owned());
    }
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        if let Ok(meta) = fs::symlink_metadata(&sidecar_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("destination SQLite sidecar is symlinked or non-regular".to_owned());
            }
            if suffix == "-wal" && meta.len() > 0 {
                return Err("destination SQLite WAL sidecar is non-empty".to_owned());
            }
        }
    }
    let mut ro = ReadOnlyStore::open(target_state_dir)
        .map_err(|err| format!("unable to open destination read-only: {err}"))?;
    let report = ro
        .verify_replay_equivalence_readonly()
        .map_err(|err| format!("destination replay verification failed: {err}"))?;
    if !report.matches || report.replayed_state_sha256 != expected_state_sha256 {
        return Err("destination replayed state_sha256 does not match expected receipt".to_owned());
    }
    Ok(())
}

fn check_destination_state_lock_and_wal(
    target_state_dir: &Path,
) -> Result<Option<File>, (&'static str, String)> {
    // 1. Check destination `state.lock` non-blocking to detect any live Rust writer holding it.
    let state_lock_path = target_state_dir.join(STATE_LOCK_FILENAME);
    let held_lock = match fs::symlink_metadata(&state_lock_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err((
                "active_destination_writer",
                format!(
                    "unable to inspect destination lock {}: {err}",
                    state_lock_path.display()
                ),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err((
                "symlink_rejected",
                format!(
                    "refusing symlink or non-regular destination lock file: {}",
                    state_lock_path.display()
                ),
            ));
        }
        Ok(_) => {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true);
            #[cfg(unix)]
            opts.custom_flags(libc::O_NOFOLLOW);
            let file = opts.open(&state_lock_path).map_err(|err| {
                (
                    "active_destination_writer",
                    format!(
                        "unable to open destination lock {}: {err}",
                        state_lock_path.display()
                    ),
                )
            })?;
            match file.try_lock() {
                Ok(()) => Some(file),
                Err(TryLockError::WouldBlock) => {
                    return Err((
                        "active_destination_writer",
                        format!(
                            "destination {} has an active Rust writer holding `{STATE_LOCK_FILENAME}`; stop active writers before importing or replacing",
                            target_state_dir.display()
                        ),
                    ));
                }
                Err(TryLockError::Error(err)) => {
                    return Err((
                        "active_destination_writer",
                        format!(
                            "unable to check destination lock {}: {err}",
                            state_lock_path.display()
                        ),
                    ));
                }
            }
        }
    };

    // 2. Reject symlinked SQLite sidecars or non-empty `-wal` on the destination.
    let db_path = target_state_dir.join(STATE_DB_FILENAME);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        match fs::symlink_metadata(&sidecar_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err((
                    "active_destination_writer",
                    format!(
                        "unable to inspect destination SQLite sidecar {}: {err}",
                        sidecar_path.display()
                    ),
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err((
                    "symlink_rejected",
                    format!(
                        "refusing symlink or non-regular destination SQLite sidecar: {}",
                        sidecar_path.display()
                    ),
                ));
            }
            Ok(meta) if suffix == "-wal" && meta.len() > 0 => {
                return Err((
                    "active_destination_writer",
                    format!(
                        "destination SQLite WAL sidecar {} is non-empty ({} bytes); checkpoint or stop active Rust writers before importing or replacing",
                        sidecar_path.display(),
                        meta.len()
                    ),
                ));
            }
            Ok(_) => {}
        }
    }

    Ok(held_lock)
}

fn compute_dir_non_core_files_digest(dir: &Path) -> Result<(String, Vec<String>), String> {
    let (non_core, all_files) = collect_target_relative_artifacts(dir)?;
    let mut material = String::new();
    for rel in &non_core {
        let full = dir.join(rel);
        let bytes = read_regular_file_bounded(&full, MAX_STAGED_DB_BYTES)?;
        let sha = sha256_hex(&bytes);
        material.push_str(rel);
        material.push('\0');
        material.push_str(&sha);
        material.push('\n');
    }
    Ok((sha256_hex(material.as_bytes()), all_files))
}

fn inspect_live_destination_readonly(
    target_state_dir: &Path,
    scratch_parent: &Path,
) -> Result<LiveDestinationState, (&'static str, String)> {
    let (files_digest, removed_on_replace) = compute_dir_non_core_files_digest(target_state_dir)
        .map_err(|msg| {
            let code = if msg.contains("symlink") {
                "symlink_rejected"
            } else {
                "unverifiable_destination_state"
            };
            (code, msg)
        })?;

    let events_bytes = read_regular_file_bounded(
        &target_state_dir.join(EVENTS_LOG_FILENAME),
        MAX_STAGED_EVENTS_BYTES,
    )
    .map_err(|msg| ("unverifiable_destination_state", msg))?;
    let events_sha256 = sha256_hex(&events_bytes);

    let db_bytes = read_regular_file_bounded(
        &target_state_dir.join(STATE_DB_FILENAME),
        MAX_STAGED_DB_BYTES,
    )
    .map_err(|msg| ("unverifiable_destination_state", msg))?;

    let seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let verify_dir = scratch_parent.join(format!("verify-dest-{}-{seq}", std::process::id()));
    let _verify_guard = DirCleanupGuard::new(verify_dir.clone());
    ensure_private_dir_all(&verify_dir).map_err(|err| {
        (
            "unverifiable_destination_state",
            format!("unable to create destination verification scratch dir: {err}"),
        )
    })?;
    write_atomic_private_bytes(&verify_dir.join(EVENTS_LOG_FILENAME), &events_bytes).map_err(
        |err| {
            (
                "unverifiable_destination_state",
                format!("unable to copy destination events for verification: {err}"),
            )
        },
    )?;
    write_atomic_private_bytes(&verify_dir.join(STATE_DB_FILENAME), &db_bytes).map_err(|err| {
        (
            "unverifiable_destination_state",
            format!("unable to copy destination db for verification: {err}"),
        )
    })?;

    let mut ro = ReadOnlyStore::open(&verify_dir).map_err(|err| {
        (
            "unverifiable_destination_claims",
            format!("unable to open destination state read-only: {err}"),
        )
    })?;
    let replay = ro.verify_replay_equivalence_readonly().map_err(|err| {
        (
            "unverifiable_destination_claims",
            format!("destination replay equivalence check failed: {err}"),
        )
    })?;
    if !replay.matches {
        return Err((
            "unverifiable_destination_claims",
            "destination `state.db` and `events.jsonl` disagree; cannot safely verify target claims or revision".to_owned(),
        ));
    }
    let snapshot = ro.canonical_snapshot().map_err(|err| {
        (
            "unverifiable_destination_claims",
            format!("unable to snapshot destination state: {err}"),
        )
    })?;
    let active_claim_blockers = match snapshot.verify_quiescent_for_import(None) {
        Ok(()) => Vec::new(),
        Err(mut blockers) => {
            blockers.truncate(MAX_ACTIVE_CLAIM_BLOCKERS_REPORTED);
            blockers
        }
    };

    let config_sha256 =
        read_regular_file_bounded(&target_state_dir.join("config.yaml"), MAX_CONFIG_BYTES)
            .ok()
            .map(|b| sha256_hex(&b));

    let receipt = read_import_receipt_readonly(target_state_dir)
        .ok()
        .flatten();

    Ok(LiveDestinationState {
        state_sha256: snapshot.state_sha256,
        events_sha256,
        last_event_seq: snapshot.document.status.last_event_seq,
        last_event_id: snapshot
            .document
            .status
            .last_event_id
            .as_ref()
            .map(|id| id.as_str().to_owned()),
        config_sha256,
        files_digest,
        removed_on_replace,
        active_claim_blockers,
        receipt,
    })
}

fn compute_import_source_fingerprint(
    staged: &StagedStateOutcome,
    prd_filter: Option<&str>,
    source_config_sha256: Option<&str>,
) -> String {
    let mut prds: Vec<(&str, &str, Option<&str>)> = staged
        .prds
        .iter()
        .map(|p| {
            (
                p.prd_id.as_str(),
                p.source_sha256.as_str(),
                p.material_sha256.as_deref(),
            )
        })
        .collect();
    prds.sort();

    let mut artifacts: Vec<(&str, &str)> = staged
        .conversion_report
        .as_ref()
        .map(|r| {
            r.artifacts
                .iter()
                .map(|a| (a.source_rel_path.as_str(), a.source_sha256.as_str()))
                .collect()
        })
        .unwrap_or_default();
    artifacts.sort();

    let cfg_sha = staged
        .conversion_report
        .as_ref()
        .and_then(|r| r.config_source_sha256.as_deref())
        .or(source_config_sha256);

    let payload = json!({
        "v": IMPORT_RECEIPT_VERSION,
        "format": staged.detected_format,
        "prd_filter": prd_filter,
        "source_db_sha256": staged.source_db_sha256,
        "source_events_sha256": staged.source_events_sha256,
        "source_state_sha256": staged.source_state_sha256,
        "config_source_sha256": cfg_sha,
        "prds": prds,
        "artifacts": artifacts,
    });
    let canonical = serde_json::to_vec(&payload).unwrap_or_default();
    sha256_hex(&canonical)
}

fn validate_backup_rel_path(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.chars().any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(format!(
            "invalid relative backup path `{}`",
            redact_text(rel)
        ));
    }
    let path = PathBuf::from(rel);
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(format!(
                    "disallowed path component in backup manifest path `{}`",
                    redact_text(rel)
                ));
            }
        }
    }
    Ok(path)
}

fn copy_verified_dir_tree(src_dir: &Path, dst_dir: &Path) -> Result<Vec<BackupFileDigest>, String> {
    validate_no_symlink_ancestors(src_dir, "copy source directory")?;
    validate_no_symlink_ancestors(dst_dir, "copy destination directory")?;
    if !is_non_symlink_dir(src_dir) {
        return Err(format!(
            "refusing symlink or non-directory copy source: {}",
            src_dir.display()
        ));
    }
    ensure_private_dir_all(dst_dir).map_err(|err| {
        format!(
            "unable to create destination directory {}: {err}",
            dst_dir.display()
        )
    })?;
    if !is_non_symlink_dir(dst_dir) {
        return Err(format!(
            "refusing symlink or non-directory copy destination: {}",
            dst_dir.display()
        ));
    }

    let (_, rel_files) = collect_target_relative_artifacts(src_dir)?;
    let mut digests = Vec::with_capacity(rel_files.len());

    for rel in rel_files {
        if matches!(
            rel.as_str(),
            STATE_LOCK_FILENAME | "state.db-wal" | "state.db-shm"
        ) {
            continue;
        }
        let rel_path = validate_backup_rel_path(&rel)?;
        let src_file = src_dir.join(&rel_path);
        let dst_file = dst_dir.join(&rel_path);
        let bytes = read_regular_file_bounded(&src_file, MAX_STAGED_DB_BYTES)?;
        let src_sha = sha256_hex(&bytes);
        write_atomic_private_bytes(&dst_file, &bytes)
            .map_err(|err| format!("unable to copy {} safely: {err}", rel))?;
        let verify_bytes = read_regular_file_bounded(&dst_file, MAX_STAGED_DB_BYTES)?;
        if sha256_hex(&verify_bytes) != src_sha {
            return Err(format!("post-copy SHA-256 verification failed for `{rel}`"));
        }
        let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        digests.push(BackupFileDigest {
            rel_path: rel,
            sha256: src_sha,
            bytes: len_u64,
        });
    }

    digests.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(digests)
}

fn backup_destination_as_unit(
    target_state_dir: &Path,
    rust_home: Option<&Path>,
    live: &LiveDestinationState,
    created_at: Timestamp,
) -> Result<(PathBuf, String), (&'static str, String)> {
    let backup_root = rust_home
        .map(|rh| rh.join(".import-backups"))
        .or_else(|| target_state_dir.parent().map(|p| p.join(".import-backups")))
        .ok_or_else(|| {
            (
                "backup_failed",
                "unable to resolve backup root directory".to_owned(),
            )
        })?;
    if path_has_legacy_dot_anvil_component(&backup_root) {
        return Err((
            "backup_failed",
            format!(
                "refusing legacy `.anvil` path for backup root: {}",
                backup_root.display()
            ),
        ));
    }
    validate_no_symlink_ancestors(&backup_root, "import backup root")
        .map_err(|msg| ("symlink_rejected", msg))?;
    ensure_private_dir_all(&backup_root).map_err(|err| {
        (
            "backup_failed",
            format!("unable to create backup root: {err}"),
        )
    })?;
    ensure_real_non_symlink_dir(&backup_root, "import backup root")
        .map_err(|f| (f.code, f.message))?;

    let seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = chrono::Utc::now().timestamp();
    let backup_id = format!("replace-{ts}-{}-{seq}", std::process::id());
    let backup_dir = backup_root.join(&backup_id);
    if paths_overlap(&backup_dir, target_state_dir) {
        return Err((
            "source_target_overlap",
            format!(
                "backup directory {} overlaps target state directory {}",
                backup_dir.display(),
                target_state_dir.display()
            ),
        ));
    }
    let mut backup_guard = DirCleanupGuard::new(backup_dir.clone());
    ensure_private_dir_all(&backup_dir).map_err(|err| {
        (
            "backup_failed",
            format!("unable to create backup dir: {err}"),
        )
    })?;

    let state_backup_dir = backup_dir.join("state");
    let files = copy_verified_dir_tree(target_state_dir, &state_backup_dir)
        .map_err(|msg| ("backup_failed", msg))?;

    let manifest = ImportBackupManifest {
        backup_version: 1,
        backup_id,
        created_at: created_at.to_string(),
        target_state_dir: redact_text(&target_state_dir.display().to_string()),
        previous_state_sha256: Some(live.state_sha256.clone()),
        previous_events_sha256: Some(live.events_sha256.clone()),
        previous_last_event_seq: Some(live.last_event_seq),
        previous_last_event_id: live.last_event_id.clone(),
        files,
    };
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|err| {
        (
            "backup_failed",
            format!("failed to serialize backup manifest: {err}"),
        )
    })?;
    manifest_bytes.push(b'\n');
    let manifest_sha = sha256_hex(&manifest_bytes);
    write_atomic_private_bytes(&backup_dir.join(BACKUP_MANIFEST_FILENAME), &manifest_bytes)
        .map_err(|err| {
            (
                "backup_failed",
                format!("unable to write backup manifest: {err}"),
            )
        })?;

    // Independently re-verify the entire backup directory from disk BEFORE disarming cleanup.
    verify_destination_backup_dir(&backup_dir, Some(&manifest_sha))
        .map_err(|msg| ("backup_verification_failed", msg))?;

    backup_guard.disarm();
    Ok((backup_dir, manifest_sha))
}

fn verify_destination_backup_dir(
    backup_dir: &Path,
    expected_manifest_sha256: Option<&str>,
) -> Result<ImportBackupManifest, String> {
    validate_no_symlink_ancestors(backup_dir, "backup directory")?;
    if !is_non_symlink_dir(backup_dir) {
        return Err(format!(
            "backup directory is missing or symlinked: {}",
            backup_dir.display()
        ));
    }
    let manifest_path = backup_dir.join(BACKUP_MANIFEST_FILENAME);
    let raw = read_regular_file_bounded(&manifest_path, MAX_MANIFEST_BYTES)?;
    let actual_manifest_sha = sha256_hex(&raw);
    if let Some(expected) = expected_manifest_sha256
        && actual_manifest_sha != expected
    {
        return Err(format!(
            "backup manifest SHA-256 mismatch (expected {expected}, got {actual_manifest_sha})"
        ));
    }
    let manifest: ImportBackupManifest = serde_json::from_slice(&raw)
        .map_err(|err| format!("malformed `{BACKUP_MANIFEST_FILENAME}`: {err}"))?;
    if manifest.backup_version != 1 {
        return Err(format!(
            "unsupported backup manifest version {}",
            manifest.backup_version
        ));
    }
    let state_dir = backup_dir.join("state");
    verify_copied_tree_against_backup_manifest(&state_dir, &manifest)?;
    Ok(manifest)
}

fn verify_copied_tree_against_backup_manifest(
    state_dir: &Path,
    manifest: &ImportBackupManifest,
) -> Result<(), String> {
    if !is_non_symlink_dir(state_dir) {
        return Err(format!(
            "backup state directory is missing or symlinked: {}",
            state_dir.display()
        ));
    }
    let (_, actual_files) = collect_target_relative_artifacts(state_dir)?;
    let actual_set: BTreeSet<&str> = actual_files.iter().map(String::as_str).collect();
    let mut expected_set: BTreeSet<&str> = BTreeSet::new();

    for entry in &manifest.files {
        let rel_path = validate_backup_rel_path(&entry.rel_path)?;
        if !expected_set.insert(entry.rel_path.as_str()) {
            return Err(format!(
                "duplicate file entry `{}` in backup manifest",
                redact_text(&entry.rel_path)
            ));
        }
        let full = state_dir.join(&rel_path);
        let bytes = read_regular_file_bounded(&full, MAX_STAGED_DB_BYTES)?;
        let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len_u64 != entry.bytes {
            return Err(format!(
                "backup file `{}` byte length mismatch (expected {}, got {len_u64})",
                redact_text(&entry.rel_path),
                entry.bytes
            ));
        }
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != entry.sha256 {
            return Err(format!(
                "backup file `{}` SHA-256 mismatch (expected {}, got {actual_sha})",
                redact_text(&entry.rel_path),
                entry.sha256
            ));
        }
    }

    if actual_set != expected_set {
        return Err(format!(
            "backup state directory file set differs from manifest ({} actual vs {} expected)",
            actual_set.len(),
            expected_set.len()
        ));
    }
    Ok(())
}

fn sync_parent_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(f) = fs::File::open(dir) {
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

fn commit_staged_state_to_destination(
    spec: ApplyCommitSpec<'_>,
    mut recovery: RecoveryOutcome,
    ctx: &ApplyRunContext<'_>,
) -> AppliedProjectOutcome {
    let target_state_dir = spec.target_state_dir;
    let staged_state_dir = spec.staged_state_dir;
    let staged = spec.staged;
    let source_fingerprint = spec.source_fingerprint;

    let (target_parent, target_name, lock_path, txn_path) =
        match target_sibling_paths(target_state_dir) {
            Ok(parts) => parts,
            Err((code, msg)) => {
                return refused_project_outcome(
                    spec.item_id,
                    spec.project_key,
                    spec.source_kind,
                    spec.detected_format,
                    spec.source_path,
                    Some(target_state_dir),
                    code,
                    msg,
                    recovery.as_str(),
                );
            }
        };

    // Ensure parent directory exists (mode 0700, symlink-safe) BEFORE opening sibling `.import.lock`.
    if let Err(msg) = validate_no_symlink_ancestors(target_state_dir, "target state directory") {
        return refused_project_outcome(
            spec.item_id,
            spec.project_key,
            spec.source_kind,
            spec.detected_format,
            spec.source_path,
            Some(target_state_dir),
            "symlink_rejected",
            msg,
            recovery.as_str(),
        );
    }
    if let Err(err) = ensure_private_dir_all(&target_parent) {
        return refused_project_outcome(
            spec.item_id,
            spec.project_key,
            spec.source_kind,
            spec.detected_format,
            spec.source_path,
            Some(target_state_dir),
            "target_parent_error",
            format!("unable to create destination parent directory: {err}"),
            recovery.as_str(),
        );
    }
    if !is_non_symlink_dir(&target_parent) {
        return refused_project_outcome(
            spec.item_id,
            spec.project_key,
            spec.source_kind,
            spec.detected_format,
            spec.source_path,
            Some(target_state_dir),
            "symlink_rejected",
            format!(
                "refusing symlink or non-directory destination parent: {}",
                target_parent.display()
            ),
            recovery.as_str(),
        );
    }

    // Acquire exclusive per-target import lock.
    let _import_lock = match acquire_import_target_lock(&lock_path) {
        Ok(f) => f,
        Err((code, msg)) => {
            return refused_project_outcome(
                spec.item_id,
                spec.project_key,
                spec.source_kind,
                spec.detected_format,
                spec.source_path,
                Some(target_state_dir),
                code,
                msg,
                recovery.as_str(),
            );
        }
    };

    // Re-check for any interrupted journal that appeared before we acquired the exclusive lock.
    if recovery == RecoveryOutcome::NonePending {
        match recover_interrupted_import_txn(target_state_dir, &txn_path) {
            Ok(rec) => recovery = rec,
            Err((code, msg)) => {
                return refused_project_outcome(
                    spec.item_id,
                    spec.project_key,
                    spec.source_kind,
                    spec.detected_format,
                    spec.source_path,
                    Some(target_state_dir),
                    code,
                    msg,
                    None,
                );
            }
        }
    }

    // Inspect destination existence under the exclusive lock.
    let target_exists_now = match fs::symlink_metadata(target_state_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return refused_project_outcome(
                spec.item_id,
                spec.project_key,
                spec.source_kind,
                spec.detected_format,
                spec.source_path,
                Some(target_state_dir),
                "target_unreadable",
                format!(
                    "unable to inspect destination {}: {err}",
                    target_state_dir.display()
                ),
                recovery.as_str(),
            );
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return refused_project_outcome(
                    spec.item_id,
                    spec.project_key,
                    spec.source_kind,
                    spec.detected_format,
                    spec.source_path,
                    Some(target_state_dir),
                    "symlink_rejected",
                    format!(
                        "refusing symlink or non-directory destination path: {}",
                        target_state_dir.display()
                    ),
                    recovery.as_str(),
                );
            }
            true
        }
    };

    let mut held_dest_state_lock: Option<File> = None;
    let mut live_dest: Option<LiveDestinationState> = None;

    if target_exists_now {
        // Empty directory with zero entries can be replaced cleanly if `--expected-revision` wasn't set.
        // Fail closed on `PermissionDenied` or any directory enumeration error (never treat unreadable as empty!).
        let is_empty_dir = match fs::read_dir(target_state_dir) {
            Ok(mut it) => match it.next() {
                None => true,
                Some(Ok(_)) => false,
                Some(Err(err)) => {
                    return refused_project_outcome(
                        spec.item_id,
                        spec.project_key,
                        spec.source_kind,
                        spec.detected_format,
                        spec.source_path,
                        Some(target_state_dir),
                        "target_unreadable",
                        format!(
                            "unable to enumerate destination {}: {err}",
                            target_state_dir.display()
                        ),
                        recovery.as_str(),
                    );
                }
            },
            Err(err) => {
                return refused_project_outcome(
                    spec.item_id,
                    spec.project_key,
                    spec.source_kind,
                    spec.detected_format,
                    spec.source_path,
                    Some(target_state_dir),
                    "target_unreadable",
                    format!(
                        "unable to read destination {}: {err}",
                        target_state_dir.display()
                    ),
                    recovery.as_str(),
                );
            }
        };

        if !is_empty_dir {
            // 1. Exclude active destination writers (`state.lock` non-blocking + non-empty `-wal`).
            match check_destination_state_lock_and_wal(target_state_dir) {
                Ok(lock_opt) => held_dest_state_lock = lock_opt,
                Err((code, msg)) => {
                    return refused_project_outcome(
                        spec.item_id,
                        spec.project_key,
                        spec.source_kind,
                        spec.detected_format,
                        spec.source_path,
                        Some(target_state_dir),
                        code,
                        msg,
                        recovery.as_str(),
                    );
                }
            }

            // 2. Inspect live destination read-only (copy into staged scratch parent so target is untouched).
            let verify_parent = staged_state_dir.parent().unwrap_or(&target_parent);
            let live = match inspect_live_destination_readonly(target_state_dir, verify_parent) {
                Ok(l) => l,
                Err((code, msg)) => {
                    return refused_project_outcome(
                        spec.item_id,
                        spec.project_key,
                        spec.source_kind,
                        spec.detected_format,
                        spec.source_path,
                        Some(target_state_dir),
                        code,
                        msg,
                        recovery.as_str(),
                    );
                }
            };

            // 3. Enforce `--expected-revision` CAS before no-op or replacement!
            if let Some(expected) = ctx.expected_revision
                && !live.matches_expected_revision(expected)
            {
                return refused_project_outcome(
                    spec.item_id,
                    spec.project_key,
                    spec.source_kind,
                    spec.detected_format,
                    spec.source_path,
                    Some(target_state_dir),
                    "unexpected_destination_revision",
                    format!(
                        "destination revision mismatch: expected `{}` but live destination is `{}` (state_sha256={})",
                        redact_text(expected),
                        live.revision_id(),
                        live.state_sha256
                    ),
                    recovery.as_str(),
                );
            }

            // 4. Idempotent no-op check: return `unchanged` ONLY when the destination still
            //    matches its recorded imported revision AND the selected source fingerprint matches!
            let is_identical_noop = live.active_claim_blockers.is_empty()
                && live.receipt.as_ref().is_some_and(|r| {
                    r.source_fingerprint == source_fingerprint
                        && live.state_sha256 == r.imported_state_sha256
                        && live.events_sha256 == r.imported_events_sha256
                        && live.last_event_seq == r.imported_last_event_seq
                        && live.last_event_id == r.imported_last_event_id
                        && live.config_sha256 == r.imported_config_sha256
                        && live.files_digest == r.imported_files_digest
                });

            if is_identical_noop {
                let receipt_id = live.receipt.as_ref().map(|r| r.import_id.clone());
                return AppliedProjectOutcome {
                    item_id: spec.item_id.to_owned(),
                    project_key: spec.project_key.map(str::to_owned),
                    source_kind: spec.source_kind,
                    detected_format: spec.detected_format,
                    source_path: redact_text(&spec.source_path.display().to_string()),
                    target_state_dir: Some(redact_text(&target_state_dir.display().to_string())),
                    outcome: "unchanged",
                    wrote: false,
                    no_op: true,
                    error_code: None,
                    reason: None,
                    project_id: Some(staged.project_id),
                    state_sha256: Some(live.state_sha256),
                    events_sha256: Some(live.events_sha256),
                    last_event_seq: Some(live.last_event_seq),
                    last_event_id: live.last_event_id,
                    receipt_path: Some(redact_text(
                        &target_state_dir
                            .join(IMPORT_RECEIPT_FILENAME)
                            .display()
                            .to_string(),
                    )),
                    receipt_import_id: receipt_id,
                    backup_dir: None,
                    backup_manifest_sha256: None,
                    recovery_action: recovery.as_str(),
                    removed_on_replace: Vec::new(),
                    active_claim_blockers: Vec::new(),
                    conversion_report: staged.conversion_report,
                };
            }

            // 5. Refuse overwrite by default unless `--replace` was explicitly passed!
            if !ctx.replace_requested {
                let detail = match live.receipt {
                    Some(ref r) if r.source_fingerprint == source_fingerprint => {
                        "destination has been modified since its recorded import receipt; refusing overwrite without `--replace --apply`".to_owned()
                    }
                    Some(_) => {
                        "source state differs from the destination's recorded import receipt; refusing overwrite without `--replace --apply`".to_owned()
                    }
                    None => {
                        "destination Rust workspace already exists without a matching import receipt; refusing overwrite without `--replace --apply`".to_owned()
                    }
                };
                return refused_project_outcome(
                    spec.item_id,
                    spec.project_key,
                    spec.source_kind,
                    spec.detected_format,
                    spec.source_path,
                    Some(target_state_dir),
                    "target_conflict",
                    detail,
                    recovery.as_str(),
                );
            }

            // 6. Explicit `--replace --apply`: exclude active target claims before backup/replacement!
            if !live.active_claim_blockers.is_empty() {
                let mut out = refused_project_outcome(
                    spec.item_id,
                    spec.project_key,
                    spec.source_kind,
                    spec.detected_format,
                    spec.source_path,
                    Some(target_state_dir),
                    "active_destination_claims",
                    format!(
                        "refusing to replace destination {} with {} active target claim/lock blocker(s); release or expire target claims first",
                        target_state_dir.display(),
                        live.active_claim_blockers.len()
                    ),
                    recovery.as_str(),
                );
                out.active_claim_blockers = live.active_claim_blockers;
                return out;
            }

            live_dest = Some(live);
        }
    }

    // If `--expected-revision` was specified but no existing destination state existed, fail closed!
    if let Some(expected) = ctx.expected_revision
        && live_dest.is_none()
    {
        return refused_project_outcome(
            spec.item_id,
            spec.project_key,
            spec.source_kind,
            spec.detected_format,
            spec.source_path,
            Some(target_state_dir),
            "unexpected_destination_revision",
            format!(
                "`--expected-revision {}` was specified, but destination {} does not contain an existing Rust state",
                redact_text(expected),
                target_state_dir.display()
            ),
            recovery.as_str(),
        );
    }

    // 7. Compute receipt metadata for the validated staged state and write `import-receipt.json`
    //    into `staged_state_dir` BEFORE atomic swap so every activated destination is self-describing.
    let (staged_files_digest, _) = match compute_dir_non_core_files_digest(staged_state_dir) {
        Ok(pair) => pair,
        Err(msg) => {
            return refused_project_outcome(
                spec.item_id,
                spec.project_key,
                spec.source_kind,
                spec.detected_format,
                spec.source_path,
                Some(target_state_dir),
                "staging_verification_failed",
                msg,
                recovery.as_str(),
            );
        }
    };
    let staged_config_sha256 =
        read_regular_file_bounded(&staged_state_dir.join("config.yaml"), MAX_CONFIG_BYTES)
            .ok()
            .map(|b| sha256_hex(&b));

    let receipt_seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let import_id = format!(
        "imp-{}-{}-{receipt_seq}",
        chrono::Utc::now().timestamp(),
        std::process::id()
    );
    let receipt = ImportReceipt {
        receipt_version: IMPORT_RECEIPT_VERSION,
        import_id: import_id.clone(),
        imported_at: ctx.applied_at.to_string(),
        source_kind: format!("{:?}", spec.source_kind).to_ascii_lowercase(),
        detected_format: spec.detected_format,
        source_path: redact_text(&spec.source_path.display().to_string()),
        source_fingerprint,
        project_id: staged.project_id.clone(),
        imported_state_sha256: staged.state_sha256.clone(),
        imported_events_sha256: staged.events_sha256.clone(),
        imported_last_event_seq: staged.last_event_seq,
        imported_last_event_id: staged.last_event_id.clone(),
        imported_config_sha256: staged_config_sha256,
        imported_files_digest: staged_files_digest,
        imported_prds: staged.prds.iter().map(|p| p.prd_id.clone()).collect(),
        prd_filter: ctx.prd_filter.map(str::to_owned),
    };
    let mut receipt_bytes = match serde_json::to_vec_pretty(&receipt) {
        Ok(b) => b,
        Err(err) => {
            return refused_project_outcome(
                spec.item_id,
                spec.project_key,
                spec.source_kind,
                spec.detected_format,
                spec.source_path,
                Some(target_state_dir),
                "receipt_serialize_failed",
                format!("unable to serialize import receipt: {err}"),
                recovery.as_str(),
            );
        }
    };
    receipt_bytes.push(b'\n');
    if let Err(err) = write_atomic_private_bytes(
        &staged_state_dir.join(IMPORT_RECEIPT_FILENAME),
        &receipt_bytes,
    ) {
        return refused_project_outcome(
            spec.item_id,
            spec.project_key,
            spec.source_kind,
            spec.detected_format,
            spec.source_path,
            Some(target_state_dir),
            "receipt_write_failed",
            format!("unable to write staged import receipt: {err}"),
            recovery.as_str(),
        );
    }

    // 8. If replacing an existing destination, back up the ENTIRE destination as a unit and
    //    verify every file's SHA-256 on disk BEFORE writing the txn journal or swapping!
    let (backup_dir, backup_manifest_sha, removed_on_replace) = if let Some(ref live) = live_dest {
        let (bdir, bsha) =
            match backup_destination_as_unit(target_state_dir, ctx.rust_home, live, ctx.applied_at)
            {
                Ok(pair) => pair,
                Err((code, msg)) => {
                    return refused_project_outcome(
                        spec.item_id,
                        spec.project_key,
                        spec.source_kind,
                        spec.detected_format,
                        spec.source_path,
                        Some(target_state_dir),
                        code,
                        msg,
                        recovery.as_str(),
                    );
                }
            };
        (Some(bdir), Some(bsha), live.removed_on_replace.clone())
    } else {
        (None, None, Vec::new())
    };

    // 9. Copy & SHA-256-verify staged state into a sibling directory on the SAME filesystem as
    //    `target_state_dir` so final activation is a single atomic directory rename!
    let swap_seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let sibling_staged = target_parent.join(format!(
        ".{target_name}.staging.{}.{swap_seq}",
        std::process::id()
    ));
    let mut sibling_guard = DirCleanupGuard::new(sibling_staged.clone());
    if let Err(msg) = copy_verified_dir_tree(staged_state_dir, &sibling_staged) {
        return refused_project_outcome(
            spec.item_id,
            spec.project_key,
            spec.source_kind,
            spec.detected_format,
            spec.source_path,
            Some(target_state_dir),
            "staging_copy_failed",
            msg,
            recovery.as_str(),
        );
    }

    // 10. Persist the crash-recovery transaction journal atomically BEFORE mutating `target_state_dir`.
    let txn = ImportTxnJournal {
        txn_version: IMPORT_TXN_VERSION,
        txn_id: format!("txn-{import_id}"),
        created_at: ctx.applied_at.to_string(),
        phase: "swapping".to_owned(),
        target_state_dir: target_state_dir.display().to_string(),
        previous_target_existed: live_dest.is_some(),
        backup_dir: backup_dir.as_ref().map(|p| p.display().to_string()),
        backup_manifest_sha256: backup_manifest_sha.clone(),
        expected_receipt_import_id: import_id.clone(),
        expected_staged_state_sha256: staged.state_sha256.clone(),
        expected_staged_events_sha256: staged.events_sha256.clone(),
    };
    let mut txn_bytes = match serde_json::to_vec_pretty(&txn) {
        Ok(b) => b,
        Err(err) => {
            return refused_project_outcome(
                spec.item_id,
                spec.project_key,
                spec.source_kind,
                spec.detected_format,
                spec.source_path,
                Some(target_state_dir),
                "txn_journal_failed",
                format!("unable to serialize import transaction journal: {err}"),
                recovery.as_str(),
            );
        }
    };
    txn_bytes.push(b'\n');
    if let Err(err) = write_atomic_private_bytes(&txn_path, &txn_bytes) {
        return refused_project_outcome(
            spec.item_id,
            spec.project_key,
            spec.source_kind,
            spec.detected_format,
            spec.source_path,
            Some(target_state_dir),
            "txn_journal_failed",
            format!("unable to write import transaction journal: {err}"),
            recovery.as_str(),
        );
    }

    // 11. Perform the atomic unit swap (never merging event histories!).
    // Keep `held_dest_state_lock` held across renames on Unix so no concurrent Rust writer can
    // acquire the old destination lock and commit unbacked-up writes during the swap window.
    #[cfg(windows)]
    drop(held_dest_state_lock);
    let old_dir = target_parent.join(format!(
        ".{target_name}.old.{}.{swap_seq}",
        std::process::id()
    ));
    let mut moved_old = false;
    if target_exists_now {
        if let Err(err) = fs::rename(target_state_dir, &old_dir) {
            let _ = fs::remove_file(&txn_path);
            return refused_project_outcome(
                spec.item_id,
                spec.project_key,
                spec.source_kind,
                spec.detected_format,
                spec.source_path,
                Some(target_state_dir),
                "atomic_swap_failed",
                format!("unable to move existing destination aside for replacement: {err}"),
                recovery.as_str(),
            );
        }
        moved_old = true;
    }

    if let Err(err) = fs::rename(&sibling_staged, target_state_dir) {
        if moved_old {
            if fs::rename(&old_dir, target_state_dir).is_ok() {
                let _ = fs::remove_file(&txn_path);
                sync_parent_dir(&target_parent);
            } else {
                // Rollback failed: preserve `txn_path` on disk so retry recovers from verified backup!
                sync_parent_dir(&target_parent);
                return AppliedProjectOutcome {
                    item_id: spec.item_id.to_owned(),
                    project_key: spec.project_key.map(str::to_owned),
                    source_kind: spec.source_kind,
                    detected_format: spec.detected_format,
                    source_path: redact_text(&spec.source_path.display().to_string()),
                    target_state_dir: Some(redact_text(&target_state_dir.display().to_string())),
                    outcome: "failed",
                    wrote: false,
                    no_op: false,
                    error_code: Some("atomic_swap_rollback_failed".to_owned()),
                    reason: Some(bound_redacted(&format!(
                        "atomic swap failed ({err}) and rollback could not restore prior destination; transaction journal preserved for backup recovery"
                    ))),
                    project_id: Some(staged.project_id),
                    state_sha256: None,
                    events_sha256: None,
                    last_event_seq: None,
                    last_event_id: None,
                    receipt_path: None,
                    receipt_import_id: None,
                    backup_dir: backup_dir
                        .as_ref()
                        .map(|p| redact_text(&p.display().to_string())),
                    backup_manifest_sha256: backup_manifest_sha,
                    recovery_action: recovery.as_str(),
                    removed_on_replace: Vec::new(),
                    active_claim_blockers: Vec::new(),
                    conversion_report: staged.conversion_report,
                };
            }
        } else {
            // Fresh import failed before mutating `target_state_dir`; safe to remove journal.
            let _ = fs::remove_file(&txn_path);
            sync_parent_dir(&target_parent);
        }
        return refused_project_outcome(
            spec.item_id,
            spec.project_key,
            spec.source_kind,
            spec.detected_format,
            spec.source_path,
            Some(target_state_dir),
            "atomic_swap_failed",
            format!("unable to atomically activate staged destination: {err}"),
            recovery.as_str(),
        );
    }
    sibling_guard.disarm();
    sync_parent_dir(&target_parent);

    // 12. Verify the activated destination read-only via `ReadOnlyStore` before removing old dir & txn!
    if let Err(msg) = verify_live_destination_matches_expected_state(
        target_state_dir,
        &staged.state_sha256,
        &staged.events_sha256,
    ) {
        let broken_path = target_parent.join(format!(
            ".{target_name}.broken.{}.{swap_seq}",
            std::process::id()
        ));
        let moved_broken = fs::rename(target_state_dir, &broken_path).is_ok();
        let rollback_ok = if moved_old {
            moved_broken && fs::rename(&old_dir, target_state_dir).is_ok()
        } else {
            moved_broken
        };
        if moved_broken {
            let _ = fs::remove_dir_all(&broken_path);
        }
        if rollback_ok {
            let _ = fs::remove_file(&txn_path);
        }
        sync_parent_dir(&target_parent);
        return AppliedProjectOutcome {
            item_id: spec.item_id.to_owned(),
            project_key: spec.project_key.map(str::to_owned),
            source_kind: spec.source_kind,
            detected_format: spec.detected_format,
            source_path: redact_text(&spec.source_path.display().to_string()),
            target_state_dir: Some(redact_text(&target_state_dir.display().to_string())),
            outcome: "failed",
            wrote: false,
            no_op: false,
            error_code: Some("post_apply_verification_failed".to_owned()),
            reason: Some(bound_redacted(&if rollback_ok {
                format!("post-activation verification failed (rolled back): {msg}")
            } else {
                format!(
                    "post-activation verification failed and rollback was incomplete (transaction journal preserved for backup recovery): {msg}"
                )
            })),
            project_id: Some(staged.project_id),
            state_sha256: None,
            events_sha256: None,
            last_event_seq: None,
            last_event_id: None,
            receipt_path: None,
            receipt_import_id: None,
            backup_dir: backup_dir
                .as_ref()
                .map(|p| redact_text(&p.display().to_string())),
            backup_manifest_sha256: backup_manifest_sha,
            recovery_action: recovery.as_str(),
            removed_on_replace: Vec::new(),
            active_claim_blockers: Vec::new(),
            conversion_report: staged.conversion_report,
        };
    }

    #[cfg(not(windows))]
    drop(held_dest_state_lock);
    if moved_old {
        let _ = fs::remove_dir_all(&old_dir);
    }
    let _ = fs::remove_file(&txn_path);
    sync_parent_dir(&target_parent);

    let outcome_label = if live_dest.is_some() {
        "replaced"
    } else {
        "applied"
    };

    AppliedProjectOutcome {
        item_id: spec.item_id.to_owned(),
        project_key: spec.project_key.map(str::to_owned),
        source_kind: spec.source_kind,
        detected_format: spec.detected_format,
        source_path: redact_text(&spec.source_path.display().to_string()),
        target_state_dir: Some(redact_text(&target_state_dir.display().to_string())),
        outcome: outcome_label,
        wrote: true,
        no_op: false,
        error_code: None,
        reason: None,
        project_id: Some(staged.project_id),
        state_sha256: Some(staged.state_sha256),
        events_sha256: Some(staged.events_sha256),
        last_event_seq: Some(staged.last_event_seq),
        last_event_id: staged.last_event_id,
        receipt_path: Some(redact_text(
            &target_state_dir
                .join(IMPORT_RECEIPT_FILENAME)
                .display()
                .to_string(),
        )),
        receipt_import_id: Some(import_id),
        backup_dir: backup_dir
            .as_ref()
            .map(|p| redact_text(&p.display().to_string())),
        backup_manifest_sha256: backup_manifest_sha,
        recovery_action: recovery.as_str(),
        removed_on_replace,
        active_claim_blockers: Vec::new(),
        conversion_report: staged.conversion_report,
    }
}

fn resolve_default_stage_root(
    collector: &PreviewCollector,
    project_candidates: &[StagedProjectCandidate],
    prd_candidates: &[StagedPrdCandidate],
    stage_id: &str,
) -> Result<PathBuf, String> {
    if let Some(ref rh) = collector.rust_home {
        return Ok(rh.join(".import-staging").join(stage_id));
    }
    let first_target = project_candidates
        .iter()
        .find_map(|c| c.target_state_dir.as_deref())
        .or_else(|| {
            prd_candidates
                .iter()
                .find_map(|c| c.target_state_dir.as_deref())
        });
    let Some(parent) = first_target.and_then(Path::parent) else {
        return Err(
            "unable to resolve default staging directory; set `ANVIL_RS_HOME` or pass `--stage-dir <DIR>`"
                .to_owned(),
        );
    };
    Ok(parent.join(".import-staging").join(stage_id))
}

fn normalize_target_key(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| strip_trailing_separators(path))
}

fn stage_snapshot_backup_item(
    item_id: &str,
    item_dir: &Path,
    cand: &StagedProjectCandidate,
    target_state_dir: &Path,
    prd_filter: Option<&str>,
) -> Result<StagedStateOutcome, StageFailure> {
    let source_dir = &cand.source_state_dir;
    ensure_real_non_symlink_dir(source_dir, "snapshot backup source")?;

    let manifest = verify_snapshot_backup(source_dir).map_err(|err| {
        map_store_error_to_stage_failure(err, "snapshot backup verification failed")
    })?;

    let staged_state_dir = item_dir.join("state");
    let (store, restore_report) = restore_from_snapshot_backup(source_dir, &staged_state_dir)
        .map_err(|err| {
            map_store_error_to_stage_failure(err, "snapshot backup restore into staging failed")
        })?;

    if !restore_report.matched_backup_db_snapshot
        || restore_report.state_sha256 != manifest.state_sha256
    {
        return Err(StageFailure::new(
            "unverifiable_source_claims",
            "staged snapshot restore canonical state_sha256 disagreed with backup manifest",
        ));
    }

    let staged_events_bytes = read_regular_file_bounded(
        &staged_state_dir.join(EVENTS_LOG_FILENAME),
        MAX_STAGED_EVENTS_BYTES,
    )
    .map_err(|msg| StageFailure::new("unverifiable_source_claims", msg))?;
    let staged_events_sha = sha256_hex(&staged_events_bytes);
    if staged_events_sha != manifest.events_sha256 {
        return Err(StageFailure::new(
            "source_digest_mismatch",
            "staged snapshot events.jsonl digest did not match backup manifest",
        ));
    }

    let snapshot = store
        .canonical_snapshot()
        .map_err(|err| map_store_error_to_stage_failure(err, "staged snapshot read failed"))?;
    if snapshot.state_sha256 != manifest.state_sha256
        || snapshot.document.status.last_event_seq != manifest.last_event_seq
        || snapshot.document.status.last_event_id != manifest.last_event_id
    {
        return Err(StageFailure::new(
            "unverifiable_source_claims",
            "staged snapshot head metadata disagreed with verified backup manifest",
        ));
    }

    if let Err(blockers) = snapshot.verify_quiescent_for_import(None) {
        return Err(StageFailure::with_blockers(
            "active_source_claims",
            format!(
                "refusing to stage snapshot backup with {} active claim/lock blocker(s); release or expire live claims first",
                blockers.len()
            ),
            blockers,
        ));
    }

    if let Some(flt) = prd_filter
        && !snapshot
            .document
            .prds
            .iter()
            .any(|p| p.prd_id.as_str() == flt)
    {
        return Err(StageFailure::new(
            "selected_prd_missing",
            format!("selected `--prd {flt}` was not present in verified snapshot backup"),
        ));
    }

    // If the snapshot backup directory includes `prds/`, verify and copy matching PRD files;
    // standard `Store::create_online_snapshot_backup` outputs do not bundle `prds/`.
    let prd_records = stage_matching_prd_files(
        source_dir,
        &staged_state_dir,
        &snapshot.document.prds,
        false,
    )?;

    drop(store);

    Ok(StagedStateOutcome {
        item_id: item_id.to_owned(),
        source_kind: SourceKind::SnapshotBackup,
        detected_format: PinnedFormat::RustSnapshotBackupV1,
        source_path: redact_text(&source_dir.display().to_string()),
        target_workspace_key: cand.target_workspace_key.clone(),
        target_state_dir: redact_text(&target_state_dir.display().to_string()),
        target_exists: cand.target_exists,
        requires_replace_on_apply: cand.target_exists,
        staged_state_dir: redact_text(&staged_state_dir.display().to_string()),
        project_id: snapshot.document.status.project_id.as_str().to_owned(),
        events_count: manifest.events_count,
        last_event_seq: snapshot.document.status.last_event_seq,
        last_event_id: snapshot
            .document
            .status
            .last_event_id
            .as_ref()
            .map(|id| id.as_str().to_owned()),
        events_sha256: staged_events_sha,
        source_events_sha256: Some(manifest.events_sha256),
        events_digest_matched: true,
        state_sha256: snapshot.state_sha256,
        source_state_sha256: Some(manifest.state_sha256),
        state_digest_matched: true,
        source_db_sha256: Some(manifest.db_sha256),
        foreign_sqlite_installed_as_native: false,
        foreign_events_installed_as_native: false,
        active_claim_count: snapshot.document.status.active_claim_count,
        conflict_lock_count: snapshot.document.status.conflict_lock_count,
        prds: prd_records,
        provenance_path: None,
        id_mappings: Vec::new(),
        conversion_report: None,
    })
}

fn stage_rust_v2_state_item(
    item_id: &str,
    item_dir: &Path,
    cand: &StagedProjectCandidate,
    target_state_dir: &Path,
    prd_filter: Option<&str>,
    staged_configs: &BTreeMap<PathBuf, StagedConfigTarget>,
) -> Result<StagedStateOutcome, StageFailure> {
    let source_dir = &cand.source_state_dir;
    ensure_real_non_symlink_dir(source_dir, "native Rust state source")?;

    let source_events_path = source_dir.join(EVENTS_LOG_FILENAME);
    match fs::symlink_metadata(&source_events_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StageFailure::new(
                "missing_source_file",
                format!(
                    "native Rust state source {} is missing required `{EVENTS_LOG_FILENAME}`",
                    source_dir.display()
                ),
            ));
        }
        Err(err) => {
            return Err(StageFailure::new(
                "source_unreadable",
                format!(
                    "unable to inspect `{EVENTS_LOG_FILENAME}` in {}: {err}",
                    source_dir.display()
                ),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(StageFailure::new(
                "symlink_rejected",
                format!(
                    "refusing symlink or non-regular `{EVENTS_LOG_FILENAME}` in {}",
                    source_dir.display()
                ),
            ));
        }
        Ok(_) => {}
    }

    let source_events_bytes =
        read_regular_file_bounded(&source_events_path, MAX_STAGED_EVENTS_BYTES)
            .map_err(|msg| StageFailure::new("source_unreadable", msg))?;
    let source_events_sha = sha256_hex(&source_events_bytes);

    // Reject symlinked sidecars and non-empty `-wal` (indicates active writer or uncheckpointed
    // source DB whose live claims cannot be verified safely without touching the source dir).
    let source_db_path = source_dir.join(STATE_DB_FILENAME);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar_os = source_db_path.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        let sidecar_path = PathBuf::from(sidecar_os);
        match fs::symlink_metadata(&sidecar_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(StageFailure::new(
                    "unverifiable_source_claims",
                    format!(
                        "unable to inspect SQLite sidecar {}: {err}",
                        sidecar_path.display()
                    ),
                ));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(StageFailure::new(
                        "symlink_rejected",
                        format!(
                            "refusing symlink or non-regular SQLite sidecar {}",
                            sidecar_path.display()
                        ),
                    ));
                }
                if suffix == "-wal" && meta.len() > 0 {
                    return Err(StageFailure::new(
                        "unverifiable_source_claims",
                        format!(
                            "source `{STATE_DB_FILENAME}` has an uncheckpointed `-wal` sidecar ({} bytes); stop active writers or create a verified snapshot backup before staging",
                            meta.len()
                        ),
                    ));
                }
            }
        }
    }

    // If `state.db` exists on source, copy it into an isolated scratch directory (ZERO SQLite
    // open or `-shm` creation on `source_dir`!) and verify exact replay equivalence against
    // `events.jsonl` before accepting the source state as verifiable.
    let mut verified_source_state_sha: Option<String> = None;
    match fs::symlink_metadata(&source_db_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(StageFailure::new(
                "unverifiable_source_claims",
                format!("unable to inspect `{STATE_DB_FILENAME}`: {err}"),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(StageFailure::new(
                    "symlink_rejected",
                    format!(
                        "refusing symlink or non-regular `{STATE_DB_FILENAME}` in {}",
                        source_dir.display()
                    ),
                ));
            }
            let db_bytes = read_regular_file_bounded(&source_db_path, MAX_STAGED_DB_BYTES)
                .map_err(|msg| StageFailure::new("unverifiable_source_claims", msg))?;
            let scratch_verify_dir = item_dir.join("scratch-verify");
            ensure_private_dir_all(&scratch_verify_dir)
                .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
            write_atomic_private_bytes(
                &scratch_verify_dir.join(EVENTS_LOG_FILENAME),
                &source_events_bytes,
            )
            .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
            write_atomic_private_bytes(&scratch_verify_dir.join(STATE_DB_FILENAME), &db_bytes)
                .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;

            let equiv_res = (|| -> Result<anvil_store::ReplayEquivalenceReport, StoreError> {
                let mut ro = ReadOnlyStore::open(&scratch_verify_dir)?;
                ro.verify_replay_equivalence_readonly()
            })();
            let _ = fs::remove_dir_all(&scratch_verify_dir);

            let equiv = equiv_res.map_err(|err| {
                map_store_error_to_stage_failure(
                    err,
                    "source state.db failed read-only replay equivalence verification",
                )
            })?;
            if !equiv.matches {
                return Err(StageFailure::new(
                    "unverifiable_source_claims",
                    "source `state.db` diverges from `events.jsonl` replay; source claims and state cannot be verified",
                ));
            }
            verified_source_state_sha = Some(equiv.live_state_sha256);
        }
    }

    // Stage `events.jsonl` into the fresh unactivated staging directory and replay from empty.
    let staged_state_dir = item_dir.join("state");
    ensure_private_dir_all(&staged_state_dir)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
    let staged_events_path = staged_state_dir.join(EVENTS_LOG_FILENAME);
    write_atomic_private_bytes(&staged_events_path, &source_events_bytes)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;

    let (store, replay_report) = Store::replay_from_empty(&staged_state_dir).map_err(|err| {
        map_store_error_to_stage_failure(
            err,
            "native Rust events.jsonl failed hash-chain verification or replay",
        )
    })?;

    let snapshot = store
        .canonical_snapshot()
        .map_err(|err| map_store_error_to_stage_failure(err, "staged snapshot read failed"))?;

    if let Some(ref expected_state_sha) = verified_source_state_sha
        && snapshot.state_sha256 != *expected_state_sha
    {
        return Err(StageFailure::new(
            "unverifiable_source_claims",
            "replayed staged state_sha256 disagreed with verified source state.db snapshot",
        ));
    }

    let staged_events_verify =
        read_regular_file_bounded(&staged_events_path, MAX_STAGED_EVENTS_BYTES)
            .map_err(|msg| StageFailure::new("staging_io_error", msg))?;
    let staged_events_sha = sha256_hex(&staged_events_verify);
    if staged_events_sha != source_events_sha {
        return Err(StageFailure::new(
            "source_digest_mismatch",
            "staged events.jsonl digest did not match source events.jsonl",
        ));
    }

    if let Err(blockers) = snapshot.verify_quiescent_for_import(None) {
        return Err(StageFailure::with_blockers(
            "active_source_claims",
            format!(
                "refusing to stage native Rust state with {} active claim/lock blocker(s); release or expire live claims first",
                blockers.len()
            ),
            blockers,
        ));
    }

    if let Some(flt) = prd_filter
        && !snapshot
            .document
            .prds
            .iter()
            .any(|p| p.prd_id.as_str() == flt)
    {
        return Err(StageFailure::new(
            "selected_prd_missing",
            format!("selected `--prd {flt}` was not present in native Rust state"),
        ));
    }

    // For prior native Rust `.anvil` state dirs, require matching managed PRD source files
    // for every PRD recorded in the verified snapshot (catching missing or tampered PRD files).
    let prd_records =
        stage_matching_prd_files(source_dir, &staged_state_dir, &snapshot.document.prds, true)?;

    // Stage optional validated project `config.yaml` and associated non-secret artifacts if present.
    let (config_staged, config_source_sha256, config_staged_sha256) =
        stage_optional_project_config_yaml(target_state_dir, &staged_state_dir, staged_configs)?;
    let (staged_artifacts, artifact_issues) =
        collect_and_stage_associated_artifacts(source_dir, &staged_state_dir, true)?;
    if let Some(first_err) = artifact_issues.first() {
        return Err(StageFailure::new(first_err.code, &first_err.detail));
    }

    drop(store);

    let conversion_report = if config_staged || !staged_artifacts.is_empty() {
        Some(ConversionReport {
            source_format: "rust_v2_state",
            foreign_sqlite_installed_as_native: false,
            foreign_events_installed_as_native: false,
            activation_blocked: false,
            mapped: Vec::new(),
            historical: Vec::new(),
            archived: Vec::new(),
            unsupported: Vec::new(),
            missing: Vec::new(),
            artifacts: staged_artifacts.clone(),
            config_staged,
            config_source_sha256,
            config_staged_sha256,
            summary: ConversionReportSummary {
                mapped_count: prd_records.len() + usize::from(config_staged),
                historical_count: 0,
                archived_count: 0,
                unsupported_count: 0,
                missing_count: 0,
                artifacts_count: staged_artifacts.len(),
                changed_id_count: 0,
            },
        })
    } else {
        None
    };

    Ok(StagedStateOutcome {
        item_id: item_id.to_owned(),
        source_kind: SourceKind::StateDir,
        detected_format: PinnedFormat::RustV2State,
        source_path: redact_text(&source_dir.display().to_string()),
        target_workspace_key: cand.target_workspace_key.clone(),
        target_state_dir: redact_text(&target_state_dir.display().to_string()),
        target_exists: cand.target_exists,
        requires_replace_on_apply: cand.target_exists,
        staged_state_dir: redact_text(&staged_state_dir.display().to_string()),
        project_id: snapshot.document.status.project_id.as_str().to_owned(),
        events_count: replay_report.events_replayed,
        last_event_seq: snapshot.document.status.last_event_seq,
        last_event_id: snapshot
            .document
            .status
            .last_event_id
            .as_ref()
            .map(|id| id.as_str().to_owned()),
        events_sha256: staged_events_sha,
        source_events_sha256: Some(source_events_sha),
        events_digest_matched: true,
        state_sha256: snapshot.state_sha256,
        source_state_sha256: verified_source_state_sha,
        state_digest_matched: true,
        source_db_sha256: None,
        foreign_sqlite_installed_as_native: false,
        foreign_events_installed_as_native: false,
        active_claim_count: snapshot.document.status.active_claim_count,
        conflict_lock_count: snapshot.document.status.conflict_lock_count,
        prds: prd_records,
        provenance_path: None,
        id_mappings: Vec::new(),
        conversion_report,
    })
}

fn stage_standalone_prd_item(
    item_id: &str,
    item_dir: &Path,
    cand: &StagedPrdCandidate,
    target_state_dir: &Path,
    actor: ActorId,
    now: Timestamp,
) -> Result<StagedStateOutcome, StageFailure> {
    let raw_bytes = read_regular_file_bounded(&cand.source_path, MAX_PRD_BYTES).map_err(|msg| {
        if fs::symlink_metadata(&cand.source_path)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            StageFailure::new("missing_source_file", msg)
        } else {
            StageFailure::new("source_unreadable", msg)
        }
    })?;
    let actual_sha = sha256_hex(&raw_bytes);
    if actual_sha != cand.source_sha256 {
        return Err(StageFailure::new(
            "source_digest_mismatch",
            "standalone PRD file changed during staging (digest mismatch)",
        ));
    }

    let text = std::str::from_utf8(&raw_bytes).map_err(|_| {
        StageFailure::new(
            "invalid_standalone_prd",
            "standalone PRD file is not valid UTF-8",
        )
    })?;
    let parsed = parse_prd(text).map_err(|err| {
        StageFailure::new(
            "invalid_standalone_prd",
            format!(
                "standalone PRD failed pinned Markdown parse ({} error(s))",
                err.diagnostics.len()
            ),
        )
    })?;

    let prd_id = PrdId::new(cand.prd_id.clone())
        .map_err(|err| StageFailure::new("invalid_prd_id", err.to_string()))?;
    let metadata = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);

    let (project_id, project_name) =
        derive_staged_project_identity(cand.target_workspace_key.as_deref(), target_state_dir)?;
    let staged_state_dir = item_dir.join("state");
    ensure_private_dir_all(&staged_state_dir)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;

    let store = Store::init(
        &staged_state_dir,
        project_id,
        project_name,
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .map_err(|err| map_store_error_to_stage_failure(err, "failed to initialize staged store"))?;

    store
        .sync_prd_bytes(prd_id.clone(), &raw_bytes, metadata, actor, now)
        .map_err(|err| map_store_error_to_stage_failure(err, "failed to sync standalone PRD"))?;

    let snapshot = store
        .canonical_snapshot()
        .map_err(|err| map_store_error_to_stage_failure(err, "staged snapshot read failed"))?;
    if let Err(blockers) = snapshot.verify_quiescent_for_import(None) {
        return Err(StageFailure::with_blockers(
            "active_source_claims",
            "unexpected active claim in newly staged standalone PRD store",
            blockers,
        ));
    }

    let staged_prd_path = staged_state_dir
        .join(MANAGED_PRDS_DIRNAME)
        .join(format!("{}.md", prd_id.as_str()));
    let staged_prd_bytes = read_regular_file_bounded(&staged_prd_path, MAX_PRD_BYTES)
        .map_err(|msg| StageFailure::new("staging_io_error", msg))?;
    let staged_prd_sha = sha256_hex(&staged_prd_bytes);
    if staged_prd_sha != actual_sha {
        return Err(StageFailure::new(
            "source_digest_mismatch",
            "staged standalone PRD digest did not match source file",
        ));
    }

    let staged_events_bytes = read_regular_file_bounded(
        &staged_state_dir.join(EVENTS_LOG_FILENAME),
        MAX_STAGED_EVENTS_BYTES,
    )
    .map_err(|msg| StageFailure::new("staging_io_error", msg))?;
    let staged_events_sha = sha256_hex(&staged_events_bytes);

    drop(store);

    let equiv = {
        let mut ro = ReadOnlyStore::open(&staged_state_dir).map_err(|err| {
            map_store_error_to_stage_failure(err, "staged store read-only verification failed")
        })?;
        ro.verify_replay_equivalence_readonly().map_err(|err| {
            map_store_error_to_stage_failure(err, "staged store replay verification failed")
        })?
    };
    if !equiv.matches || equiv.replayed_state_sha256 != snapshot.state_sha256 {
        return Err(StageFailure::new(
            "unverifiable_source_claims",
            "staged standalone PRD store failed replay equivalence verification",
        ));
    }

    let prd_record = StagedPrdDigestRecord {
        prd_id: prd_id.as_str().to_owned(),
        title: redact_text(&parsed.title),
        revision: 1,
        source_sha256: actual_sha,
        staged_sha256: Some(staged_prd_sha),
        material_sha256: Some(parsed.material_sha256),
        source_file_staged: true,
        digest_matched: true,
    };

    Ok(StagedStateOutcome {
        item_id: item_id.to_owned(),
        source_kind: SourceKind::StandalonePrd,
        detected_format: PinnedFormat::StandalonePrdMarkdownV1,
        source_path: redact_text(&cand.source_path.display().to_string()),
        target_workspace_key: cand.target_workspace_key.clone(),
        target_state_dir: redact_text(&target_state_dir.display().to_string()),
        target_exists: cand.target_exists,
        requires_replace_on_apply: cand.target_exists,
        staged_state_dir: redact_text(&staged_state_dir.display().to_string()),
        project_id: snapshot.document.status.project_id.as_str().to_owned(),
        events_count: equiv.events_replayed,
        last_event_seq: snapshot.document.status.last_event_seq,
        last_event_id: snapshot
            .document
            .status
            .last_event_id
            .as_ref()
            .map(|id| id.as_str().to_owned()),
        events_sha256: staged_events_sha,
        source_events_sha256: None,
        events_digest_matched: true,
        state_sha256: snapshot.state_sha256,
        source_state_sha256: None,
        state_digest_matched: true,
        source_db_sha256: None,
        foreign_sqlite_installed_as_native: false,
        foreign_events_installed_as_native: false,
        active_claim_count: 0,
        conflict_lock_count: 0,
        prds: vec![prd_record],
        provenance_path: None,
        id_mappings: Vec::new(),
        conversion_report: None,
    })
}

struct PreparedPythonPrd {
    raw_id: String,
    target_id: PrdId,
    source_status: String,
    raw_bytes: Vec<u8>,
    source_sha256: String,
    parsed_title: String,
    parsed_material_sha256: String,
    metadata: ParsedPrdSyncMetadata,
}

struct PreparedPythonTask {
    raw_id: String,
    target_id: TaskId,
    target_prd_id: PrdId,
    source_status: String,
    title: String,
    description: String,
    priority: TaskPriority,
    acceptance_criteria: Vec<String>,
    conflict_files: Vec<String>,
    conflict_groups: Vec<String>,
    depends_on: Vec<TaskId>,
    verification_contract: VerificationContract,
    closure: Option<(ClosureResolution, String)>,
}

#[allow(clippy::too_many_arguments)]
fn stage_python_v28_state_item(
    item_id: &str,
    item_dir: &Path,
    cand: &StagedProjectCandidate,
    target_state_dir: &Path,
    prd_filter: Option<&str>,
    staged_configs: &BTreeMap<PathBuf, StagedConfigTarget>,
    actor: ActorId,
    now: Timestamp,
) -> Result<StagedStateOutcome, StageFailure> {
    let source_dir = &cand.source_state_dir;
    ensure_real_non_symlink_dir(source_dir, "Python v28 state source")?;

    // 1. Validate source `state.db` and sidecars strictly read-only without opening SQLite in `source_dir`.
    let source_db_path = source_dir.join(STATE_DB_FILENAME);
    match fs::symlink_metadata(&source_db_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StageFailure::new(
                "missing_source_file",
                format!(
                    "Python v{PINNED_PYTHON_SCHEMA_VERSION} source {} is missing required `{STATE_DB_FILENAME}`",
                    source_dir.display()
                ),
            ));
        }
        Err(err) => {
            return Err(StageFailure::new(
                "source_unreadable",
                format!("unable to inspect `{STATE_DB_FILENAME}`: {err}"),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(StageFailure::new(
                "symlink_rejected",
                format!(
                    "refusing symlink or non-regular `{STATE_DB_FILENAME}` in {}",
                    source_dir.display()
                ),
            ));
        }
        Ok(_) => {}
    }

    for suffix in ["-wal", "-shm"] {
        let mut sidecar_os = source_db_path.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        let sidecar_path = PathBuf::from(sidecar_os);
        match fs::symlink_metadata(&sidecar_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(StageFailure::new(
                    "unverifiable_source_claims",
                    format!(
                        "unable to inspect SQLite sidecar {}: {err}",
                        sidecar_path.display()
                    ),
                ));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(StageFailure::new(
                        "symlink_rejected",
                        format!(
                            "refusing symlink or non-regular SQLite sidecar {}",
                            sidecar_path.display()
                        ),
                    ));
                }
                if suffix == "-wal" && meta.len() > 0 {
                    return Err(StageFailure::new(
                        "unverifiable_source_claims",
                        format!(
                            "Python source `{STATE_DB_FILENAME}` has an uncheckpointed `-wal` sidecar ({} bytes); stop active writers or checkpoint before staging",
                            meta.len()
                        ),
                    ));
                }
            }
        }
    }

    let source_db_bytes = read_regular_file_bounded(&source_db_path, MAX_STAGED_DB_BYTES)
        .map_err(|msg| StageFailure::new("source_unreadable", msg))?;
    let source_db_sha256 = sha256_hex(&source_db_bytes);

    // Hash optional foreign `events.jsonl` read-only for provenance ONLY (NEVER installed as native state!).
    let source_events_path = source_dir.join(EVENTS_LOG_FILENAME);
    let source_events_sha256 = match fs::symlink_metadata(&source_events_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(StageFailure::new(
                "source_unreadable",
                format!("unable to inspect foreign `{EVENTS_LOG_FILENAME}`: {err}"),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(StageFailure::new(
                    "symlink_rejected",
                    format!(
                        "refusing symlink or non-regular `{EVENTS_LOG_FILENAME}` in {}",
                        source_dir.display()
                    ),
                ));
            }
            let raw = read_regular_file_bounded(&source_events_path, MAX_STAGED_EVENTS_BYTES)
                .map_err(|msg| StageFailure::new("source_unreadable", msg))?;
            Some(sha256_hex(&raw))
        }
    };

    // Extract Python v28 snapshot from an isolated scratch copy (zero `-shm`/`-wal` on source!).
    let scratch_py_dir = item_dir.join("scratch-py");
    ensure_private_dir_all(&scratch_py_dir)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
    let scratch_db_path = scratch_py_dir.join(STATE_DB_FILENAME);
    write_atomic_private_bytes(&scratch_db_path, &source_db_bytes)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
    let py_snap_res = read_python_v28_snapshot_readonly(&scratch_db_path);
    let _ = fs::remove_dir_all(&scratch_py_dir);
    let py_snap = py_snap_res.map_err(|err| {
        map_store_error_to_stage_failure(
            err,
            "Python v28 state.db failed read-only schema/integrity verification",
        )
    })?;

    // 2. Build conversion report accumulators, ID mappings, and attributed foreign history.
    let mut id_mappings: Vec<ImportIdMappingRecord> = Vec::new();
    let mut mapped_outcomes: Vec<ConversionOutcomeEntry> = Vec::new();
    let mut historical_outcomes: Vec<ConversionOutcomeEntry> = Vec::new();
    let mut archived_outcomes: Vec<ConversionOutcomeEntry> = Vec::new();
    let mut unsupported_outcomes: Vec<ConversionOutcomeEntry> = Vec::new();
    let mut missing_outcomes: Vec<ConversionOutcomeEntry> = Vec::new();
    let mut claim_blockers: Vec<ActiveClaimBlocker> = Vec::new();
    let mut historical_entries: Vec<Value> = Vec::new();
    let mut archived_unknown_entries: Vec<Value> = Vec::new();

    // 3. Map project identity (preserve representable ID, record changed ID).
    let (target_project_id, project_name) = map_python_project_identity(
        py_snap.project.as_ref(),
        cand.target_workspace_key.as_deref(),
        target_state_dir,
        &mut id_mappings,
        &mut mapped_outcomes,
    )?;

    // 4. Map all Python PRD IDs deterministically and apply optional `--prd` selection.
    let mut raw_to_target_prd: BTreeMap<String, PrdId> = BTreeMap::new();
    let mut used_target_prds: BTreeSet<String> = BTreeSet::new();
    for prd in &py_snap.prds {
        match map_python_prd_id(&prd.id, &mut used_target_prds) {
            Ok((target_id, changed, reason)) => {
                id_mappings.push(ImportIdMappingRecord {
                    kind: "prd",
                    source_id: redact_text(&prd.id),
                    target_id: target_id.as_str().to_owned(),
                    changed,
                    reason,
                });
                raw_to_target_prd.insert(prd.id.clone(), target_id);
            }
            Err(msg) => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "prd",
                    source_id: redact_text(&prd.id),
                    target_id: None,
                    code: "unsupported_mandatory_field",
                    detail: bound_redacted(&msg),
                });
            }
        }
    }

    let selected_prds: Vec<&anvil_store::prd_store::PythonPrdRecord> = if let Some(flt) = prd_filter
    {
        let matched: Vec<_> = py_snap
            .prds
            .iter()
            .filter(|prd| {
                let mapped_match = raw_to_target_prd
                    .get(&prd.id)
                    .is_some_and(|t| t.as_str() == flt);
                let raw_match = prd.id == flt;
                let norm_match = normalize_prd_input(&prd.id)
                    .ok()
                    .is_some_and(|n| n.as_str() == flt);
                mapped_match || raw_match || norm_match
            })
            .collect();
        if matched.is_empty() {
            missing_outcomes.push(ConversionOutcomeEntry {
                category: "missing",
                entity_kind: "prd",
                source_id: redact_text(flt),
                target_id: None,
                code: "selected_prd_missing",
                detail: format!(
                    "selected `--prd {}` was not found in Python v{PINNED_PYTHON_SCHEMA_VERSION} state.db",
                    redact_text(flt)
                ),
            });
        }
        matched
    } else {
        if py_snap.prds.is_empty() {
            missing_outcomes.push(ConversionOutcomeEntry {
                category: "missing",
                entity_kind: "prd",
                source_id: "prds".to_owned(),
                target_id: None,
                code: "missing_required_artifact",
                detail: "Python v28 state.db contains zero PRD rows".to_owned(),
            });
        }
        py_snap.prds.iter().collect()
    };

    let selected_raw_prd_ids: BTreeSet<&str> =
        selected_prds.iter().map(|p| p.id.as_str()).collect();

    // 5. Active & unverifiable source claim checks across selected PRDs (PRD rev 9 Decision).
    let all_task_prd_map: BTreeMap<&str, &str> = py_snap
        .tasks
        .iter()
        .map(|t| (t.id.as_str(), t.prd_id.as_str()))
        .collect();
    let mut active_claimed_task_ids: BTreeSet<&str> = BTreeSet::new();

    for claim in &py_snap.claims {
        let task_prd = all_task_prd_map.get(claim.task_id.as_str()).copied();
        let touches_selected = task_prd.is_none_or(|pid| selected_raw_prd_ids.contains(pid));
        if !touches_selected {
            continue;
        }
        let norm_claim_status = claim.status.trim().to_ascii_lowercase();
        if norm_claim_status == "active" {
            active_claimed_task_ids.insert(claim.task_id.as_str());
            let prd_opt = task_prd.and_then(|pid| raw_to_target_prd.get(pid).cloned());
            claim_blockers.push(ActiveClaimBlocker {
                kind: ActiveClaimBlockerKind::TaskClaim,
                claim_id: redact_text(&claim.id),
                prd_id: prd_opt,
                task_id: TaskId::new(&claim.task_id).ok(),
                bundle_id: None,
                holder: ActorId::new(&claim.claimed_by).ok(),
                file_path: None,
            });
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "claim",
                source_id: redact_text(&claim.id),
                target_id: None,
                code: "active_source_claims",
                detail: bound_redacted(&format!(
                    "active Python task claim `{}` on task `{}` blocks staging; release or complete it first",
                    claim.id, claim.task_id
                )),
            });
        } else if matches!(
            norm_claim_status.as_str(),
            "released" | "force_released" | "expired" | "completed"
        ) {
            // Historical released/terminal claim -> attributed history ONLY (never a live Rust lease!).
            historical_outcomes.push(ConversionOutcomeEntry {
                category: "historical",
                entity_kind: "claim",
                source_id: redact_text(&claim.id),
                target_id: None,
                code: "foreign_claim_history",
                detail: bound_redacted(&format!(
                    "retained foreign {} claim `{}` for task `{}` as attributed history (zero live lease transferred)",
                    claim.status, claim.id, claim.task_id
                )),
            });
            historical_entries.push(redact_json_value(&json!({
                "kind": "foreign_claim",
                "source_format": "python_anvil_v28",
                "claim_id": claim.id,
                "task_id": claim.task_id,
                "claimed_by": claim.claimed_by,
                "status": claim.status,
                "generation": claim.generation,
                "created_at": claim.created_at,
                "released_at": claim.released_at,
                "release_reason": claim.release_reason,
            })));
        } else {
            // Stale or unrecognized claim status MUST fail closed as unverifiable!
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "claim",
                source_id: redact_text(&claim.id),
                target_id: None,
                code: "unverifiable_source_claims",
                detail: bound_redacted(&format!(
                    "Python task claim `{}` on task `{}` has non-terminal or unrecognized status `{}`; release or resolve it before staging",
                    claim.id, claim.task_id, claim.status
                )),
            });
        }
    }

    for bc in &py_snap.bundle_claims {
        let touches_selected = bc
            .prd_id
            .as_deref()
            .is_none_or(|pid| selected_raw_prd_ids.contains(pid));
        if !touches_selected {
            continue;
        }
        let norm_bc_status = bc.status.trim().to_ascii_lowercase();
        if norm_bc_status == "active" {
            let prd_opt = bc
                .prd_id
                .as_deref()
                .and_then(|pid| raw_to_target_prd.get(pid).cloned());
            claim_blockers.push(ActiveClaimBlocker {
                kind: ActiveClaimBlockerKind::BundleClaim,
                claim_id: redact_text(&bc.id),
                prd_id: prd_opt,
                task_id: None,
                bundle_id: Some(redact_text(&bc.bundle_id)),
                holder: ActorId::new(&bc.claimed_by).ok(),
                file_path: None,
            });
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "claim",
                source_id: redact_text(&bc.id),
                target_id: None,
                code: "active_source_claims",
                detail: bound_redacted(&format!(
                    "active Python bundle claim `{}` on bundle `{}` blocks staging; release or complete it first",
                    bc.id, bc.bundle_id
                )),
            });
        } else if matches!(
            norm_bc_status.as_str(),
            "released" | "force_released" | "expired" | "completed"
        ) {
            historical_outcomes.push(ConversionOutcomeEntry {
                category: "historical",
                entity_kind: "claim",
                source_id: redact_text(&bc.id),
                target_id: None,
                code: "foreign_bundle_claim_history",
                detail: bound_redacted(&format!(
                    "retained foreign {} bundle claim `{}` as attributed history",
                    bc.status, bc.id
                )),
            });
            historical_entries.push(redact_json_value(&json!({
                "kind": "foreign_bundle_claim",
                "source_format": "python_anvil_v28",
                "bundle_claim_id": bc.id,
                "bundle_id": bc.bundle_id,
                "claimed_by": bc.claimed_by,
                "status": bc.status,
                "created_at": bc.created_at,
                "released_at": bc.released_at,
                "release_reason": bc.release_reason,
            })));
        } else {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "claim",
                source_id: redact_text(&bc.id),
                target_id: None,
                code: "unverifiable_source_claims",
                detail: bound_redacted(&format!(
                    "Python bundle claim `{}` on bundle `{}` has non-terminal or unrecognized status `{}`; release or resolve it before staging",
                    bc.id, bc.bundle_id, bc.status
                )),
            });
        }
    }

    // 6. Validate and prepare selected PRDs (exact source bytes + lean/rich Markdown parseability).
    let mut prepared_prds: Vec<PreparedPythonPrd> = Vec::with_capacity(selected_prds.len());
    for prd in &selected_prds {
        let Some(target_prd_id) = raw_to_target_prd.get(&prd.id).cloned() else {
            continue;
        };

        let norm_status = prd.status.trim().to_ascii_lowercase();
        if !matches!(
            norm_status.as_str(),
            "draft" | "reviewed" | "approved" | "superseded" | "archived"
        ) {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "prd",
                source_id: redact_text(&prd.id),
                target_id: Some(target_prd_id.as_str().to_owned()),
                code: "unsupported_mandatory_field",
                detail: bound_redacted(&format!(
                    "unsupported Python PRD status `{}` for `{}`",
                    prd.status, prd.id
                )),
            });
            continue;
        }

        if let Some(ref enc) = prd.source_encoding
            && !enc.eq_ignore_ascii_case("utf-8")
        {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "prd",
                source_id: redact_text(&prd.id),
                target_id: Some(target_prd_id.as_str().to_owned()),
                code: "unsupported_mandatory_field",
                detail: bound_redacted(&format!(
                    "unsupported PRD source_encoding `{enc}` for `{}` (only utf-8 is supported)",
                    prd.id
                )),
            });
            continue;
        }

        let raw_bytes = match resolve_python_prd_source_bytes(source_dir, prd, &target_prd_id) {
            Ok(bytes) => bytes,
            Err((code, msg)) => {
                if code == "missing_required_artifact" {
                    missing_outcomes.push(ConversionOutcomeEntry {
                        category: "missing",
                        entity_kind: "prd",
                        source_id: redact_text(&prd.id),
                        target_id: Some(target_prd_id.as_str().to_owned()),
                        code,
                        detail: bound_redacted(&msg),
                    });
                } else {
                    unsupported_outcomes.push(ConversionOutcomeEntry {
                        category: "unsupported",
                        entity_kind: "prd",
                        source_id: redact_text(&prd.id),
                        target_id: Some(target_prd_id.as_str().to_owned()),
                        code,
                        detail: bound_redacted(&msg),
                    });
                }
                continue;
            }
        };

        let source_sha = sha256_hex(&raw_bytes);
        let Ok(text) = std::str::from_utf8(&raw_bytes) else {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "prd",
                source_id: redact_text(&prd.id),
                target_id: Some(target_prd_id.as_str().to_owned()),
                code: "invalid_prd_markdown",
                detail: bound_redacted(&format!(
                    "PRD `{}` source bytes are not valid UTF-8",
                    prd.id
                )),
            });
            continue;
        };

        let parsed = match parse_prd(text) {
            Ok(p) => p,
            Err(err) => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "prd",
                    source_id: redact_text(&prd.id),
                    target_id: Some(target_prd_id.as_str().to_owned()),
                    code: "invalid_prd_markdown",
                    detail: bound_redacted(&format!(
                        "PRD `{}` failed Rust Markdown parser validation ({} error(s))",
                        prd.id,
                        err.diagnostics.len()
                    )),
                });
                continue;
            }
        };

        let metadata = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
        mapped_outcomes.push(ConversionOutcomeEntry {
            category: "mapped",
            entity_kind: "prd",
            source_id: redact_text(&prd.id),
            target_id: Some(target_prd_id.as_str().to_owned()),
            code: "prd_mapped",
            detail: bound_redacted(&format!(
                "mapped PRD `{}` -> `{}` (sha256={}, {} requirement(s))",
                prd.id,
                target_prd_id.as_str(),
                source_sha,
                parsed.requirements.len()
            )),
        });

        if norm_status == "approved" {
            historical_outcomes.push(ConversionOutcomeEntry {
                category: "historical",
                entity_kind: "approval",
                source_id: redact_text(&prd.id),
                target_id: Some(target_prd_id.as_str().to_owned()),
                code: "foreign_prd_approval",
                detail: bound_redacted(&format!(
                    "foreign Python PRD approval for `{}` retained as attributed history; staged as `reviewed` pending native Rust approval",
                    prd.id
                )),
            });
            historical_entries.push(redact_json_value(&json!({
                "kind": "foreign_prd_approval",
                "source_format": "python_anvil_v28",
                "source_prd_id": prd.id,
                "target_prd_id": target_prd_id.as_str(),
                "source_status": prd.status,
                "last_reviewed_by": prd.last_reviewed_by,
                "last_reviewed_at": prd.last_reviewed_at,
                "review_event_id": prd.review_event_id,
                "source_sha256": source_sha,
            })));
        } else if matches!(norm_status.as_str(), "superseded" | "archived") {
            historical_outcomes.push(ConversionOutcomeEntry {
                category: "historical",
                entity_kind: "prd",
                source_id: redact_text(&prd.id),
                target_id: Some(target_prd_id.as_str().to_owned()),
                code: "foreign_prd_lifecycle_status",
                detail: bound_redacted(&format!(
                    "foreign Python PRD lifecycle status `{norm_status}` for `{}` retained as attributed history",
                    prd.id
                )),
            });
            historical_entries.push(redact_json_value(&json!({
                "kind": "foreign_prd_lifecycle_status",
                "source_format": "python_anvil_v28",
                "source_prd_id": prd.id,
                "target_prd_id": target_prd_id.as_str(),
                "source_status": norm_status,
            })));
        }

        prepared_prds.push(PreparedPythonPrd {
            raw_id: prd.id.clone(),
            target_id: target_prd_id,
            source_status: norm_status,
            raw_bytes,
            source_sha256: source_sha,
            parsed_title: parsed.title,
            parsed_material_sha256: parsed.material_sha256,
            metadata,
        });
    }

    // 7. Select, map, and validate tasks belonging to selected PRDs + dependency closure.
    let selected_tasks: Vec<&anvil_store::prd_store::PythonTaskRecord> = py_snap
        .tasks
        .iter()
        .filter(|t| selected_raw_prd_ids.contains(t.prd_id.as_str()))
        .collect();

    let mut raw_to_target_task: BTreeMap<String, TaskId> = BTreeMap::new();
    let mut used_target_tasks: BTreeSet<String> = BTreeSet::new();
    for task in &selected_tasks {
        let target_prd = raw_to_target_prd.get(&task.prd_id);
        match map_python_task_id(&task.id, target_prd, &mut used_target_tasks) {
            Ok((tid, changed, reason)) => {
                id_mappings.push(ImportIdMappingRecord {
                    kind: "task",
                    source_id: redact_text(&task.id),
                    target_id: tid.as_str().to_owned(),
                    changed,
                    reason,
                });
                raw_to_target_task.insert(task.id.clone(), tid);
            }
            Err(msg) => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "task",
                    source_id: redact_text(&task.id),
                    target_id: None,
                    code: "unsupported_mandatory_field",
                    detail: bound_redacted(&msg),
                });
            }
        }
    }

    // Build conflict_groups membership map from `conflict_groups` table as well.
    let mut extra_task_conflict_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for cg in &py_snap.conflict_groups {
        if let Ok(tids) = serde_json::from_str::<Vec<String>>(&cg.task_ids_json) {
            for tid in tids {
                extra_task_conflict_groups
                    .entry(tid)
                    .or_default()
                    .push(cg.id.clone());
            }
        }
    }

    let mut prepared_tasks: Vec<PreparedPythonTask> = Vec::with_capacity(selected_tasks.len());
    for task in &selected_tasks {
        let (Some(target_task_id), Some(target_prd_id)) = (
            raw_to_target_task.get(&task.id).cloned(),
            raw_to_target_prd.get(&task.prd_id).cloned(),
        ) else {
            continue;
        };

        let title = task.title.trim().to_owned();
        if title.is_empty()
            || title.len() > MAX_TITLE_BYTES
            || title.chars().any(|c| c.is_control() || is_bidi_control(c))
        {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "task",
                source_id: redact_text(&task.id),
                target_id: Some(target_task_id.as_str().to_owned()),
                code: "unsupported_mandatory_field",
                detail: bound_redacted(&format!(
                    "task `{}` has empty, oversized, or control-character title",
                    task.id
                )),
            });
            continue;
        }

        let norm_status = task.status.trim().to_ascii_lowercase();
        match norm_status.as_str() {
            "proposed" | "drafted" | "reviewed" | "ready" | "blocked" | "needs_review"
            | "accepted" | "done" | "rejected" | "closed" => {}
            "claimed" | "in_progress" => {
                // Active claim rows were already checked above; if this specific task has no
                // active claim row, report unverifiable claim state explicitly.
                if !active_claimed_task_ids.contains(task.id.as_str()) {
                    unsupported_outcomes.push(ConversionOutcomeEntry {
                        category: "unsupported",
                        entity_kind: "task",
                        source_id: redact_text(&task.id),
                        target_id: Some(target_task_id.as_str().to_owned()),
                        code: "unverifiable_source_claims",
                        detail: bound_redacted(&format!(
                            "task `{}` has status `{norm_status}` without a verifiable active claim row",
                            task.id
                        )),
                    });
                }
                continue;
            }
            _ => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "task",
                    source_id: redact_text(&task.id),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "unsupported_mandatory_field",
                    detail: bound_redacted(&format!(
                        "unsupported Python task status `{}` for task `{}`",
                        task.status, task.id
                    )),
                });
                continue;
            }
        }

        let priority = match parse_python_priority(&task.priority) {
            Ok(p) => p,
            Err(msg) => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "task",
                    source_id: redact_text(&task.id),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "unsupported_mandatory_field",
                    detail: bound_redacted(&msg),
                });
                continue;
            }
        };

        let raw_deps: Vec<String> = match serde_json::from_str(&task.dependencies_json) {
            Ok(v) => v,
            Err(_) => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "task",
                    source_id: redact_text(&task.id),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "unsupported_mandatory_field",
                    detail: bound_redacted(&format!(
                        "task `{}` has malformed `dependencies` JSON",
                        task.id
                    )),
                });
                continue;
            }
        };

        let mut mapped_deps: Vec<TaskId> = Vec::with_capacity(raw_deps.len());
        let mut dep_ok = true;
        for dep_raw in &raw_deps {
            if dep_raw == &task.id {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "dependency",
                    source_id: redact_text(&format!("{} -> {}", task.id, dep_raw)),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "self_dependency",
                    detail: bound_redacted(&format!("task `{}` depends on itself", task.id)),
                });
                dep_ok = false;
                continue;
            }
            if let Some(mapped_dep) = raw_to_target_task.get(dep_raw) {
                if !mapped_deps.contains(mapped_dep) {
                    mapped_deps.push(mapped_dep.clone());
                }
            } else if let Some(other_prd) = all_task_prd_map.get(dep_raw.as_str()) {
                missing_outcomes.push(ConversionOutcomeEntry {
                    category: "missing",
                    entity_kind: "dependency",
                    source_id: redact_text(dep_raw),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "outside_selection_dependency",
                    detail: bound_redacted(&format!(
                        "task `{}` depends on `{dep_raw}` from unselected PRD `{other_prd}`; incomplete dependency closure blocks activation",
                        task.id
                    )),
                });
                dep_ok = false;
            } else {
                missing_outcomes.push(ConversionOutcomeEntry {
                    category: "missing",
                    entity_kind: "dependency",
                    source_id: redact_text(dep_raw),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "missing_dependency",
                    detail: bound_redacted(&format!(
                        "task `{}` references missing upstream dependency `{dep_raw}`",
                        task.id
                    )),
                });
                dep_ok = false;
            }
        }
        if !dep_ok {
            continue;
        }

        let acceptance_criteria: Vec<String> =
            match serde_json::from_str(&task.acceptance_criteria_json) {
                Ok(v) => v,
                Err(_) => {
                    unsupported_outcomes.push(ConversionOutcomeEntry {
                        category: "unsupported",
                        entity_kind: "task",
                        source_id: redact_text(&task.id),
                        target_id: Some(target_task_id.as_str().to_owned()),
                        code: "unsupported_mandatory_field",
                        detail: bound_redacted(&format!(
                            "task `{}` has malformed `acceptance_criteria` JSON",
                            task.id
                        )),
                    });
                    continue;
                }
            };

        let raw_likely_files: Vec<String> = match serde_json::from_str(&task.likely_files_json) {
            Ok(v) => v,
            Err(_) => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "task",
                    source_id: redact_text(&task.id),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "unsupported_mandatory_field",
                    detail: bound_redacted(&format!(
                        "task `{}` has malformed `likely_files` JSON",
                        task.id
                    )),
                });
                continue;
            }
        };
        let mut conflict_files: Vec<String> = Vec::new();
        let mut files_ok = true;
        for raw_file in &raw_likely_files {
            let trimmed = raw_file.trim();
            if trimmed.is_empty() {
                continue;
            }
            match normalize_conflict_path(trimmed) {
                Ok(norm) => {
                    if !conflict_files.contains(&norm) {
                        conflict_files.push(norm);
                    }
                }
                Err(_) => {
                    unsupported_outcomes.push(ConversionOutcomeEntry {
                        category: "unsupported",
                        entity_kind: "task",
                        source_id: redact_text(&task.id),
                        target_id: Some(target_task_id.as_str().to_owned()),
                        code: "unsupported_mandatory_field",
                        detail: bound_redacted(&format!(
                            "task `{}` has unsafe or invalid likely_files path `{trimmed}`",
                            task.id
                        )),
                    });
                    files_ok = false;
                }
            }
        }
        if !files_ok {
            continue;
        }

        let raw_cgs: Vec<String> = match serde_json::from_str(&task.conflict_groups_json) {
            Ok(v) => v,
            Err(_) => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "task",
                    source_id: redact_text(&task.id),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "unsupported_mandatory_field",
                    detail: bound_redacted(&format!(
                        "task `{}` has malformed `conflict_groups` JSON",
                        task.id
                    )),
                });
                continue;
            }
        };
        let mut conflict_groups: Vec<String> = Vec::new();
        let combined_cgs = raw_cgs.into_iter().chain(
            extra_task_conflict_groups
                .get(&task.id)
                .cloned()
                .unwrap_or_default(),
        );
        for cg_raw in combined_cgs {
            let trimmed = cg_raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = normalize_conflict_group_id(trimmed).or_else(|_| {
                let sanitized = sanitize_conflict_group_token(trimmed);
                normalize_conflict_group_id(&sanitized)
            });
            if let Ok(norm) = normalized
                && !conflict_groups.contains(&norm)
            {
                conflict_groups.push(norm);
            }
        }

        let verification_val: Value = match serde_json::from_str(&task.verification_json) {
            Ok(v @ Value::Object(_)) => v,
            _ => {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "task",
                    source_id: redact_text(&task.id),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "unsupported_mandatory_field",
                    detail: bound_redacted(&format!(
                        "task `{}` has malformed `verification` JSON object",
                        task.id
                    )),
                });
                continue;
            }
        };
        let (verification_contract, ver_extra) =
            parse_python_verification_contract(&task.id, &verification_val);
        if let Some(extra_obj) = ver_extra {
            if value_contains_secret_literal(&extra_obj) {
                unsupported_outcomes.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "unknown_field",
                    source_id: redact_text(&task.id),
                    target_id: Some(target_task_id.as_str().to_owned()),
                    code: "secret_in_unknown_field",
                    detail: bound_redacted(&format!(
                        "refusing to archive secret-bearing extra verification field on task `{}`",
                        task.id
                    )),
                });
                continue;
            }
            archived_outcomes.push(ConversionOutcomeEntry {
                category: "archived",
                entity_kind: "unknown_field",
                source_id: redact_text(&format!("{}.verification", task.id)),
                target_id: Some(target_task_id.as_str().to_owned()),
                code: "unknown_field_archived",
                detail: bound_redacted(&format!(
                    "archived non-secret extra verification metadata for task `{}`",
                    task.id
                )),
            });
            archived_unknown_entries.push(redact_json_value(&json!({
                "kind": "task_verification_extra",
                "source_task_id": task.id,
                "target_task_id": target_task_id.as_str(),
                "fields": extra_obj,
            })));
        }

        let closure = if norm_status == "closed" {
            match parse_python_closure(
                &task.id,
                task.closure_json.as_deref(),
                &raw_to_target_task,
                &all_task_prd_map,
            ) {
                Ok(parsed_closure) => Some(parsed_closure),
                Err((code, msg)) => {
                    if matches!(code, "outside_selection_dependency" | "missing_dependency") {
                        missing_outcomes.push(ConversionOutcomeEntry {
                            category: "missing",
                            entity_kind: "dependency",
                            source_id: redact_text(&task.id),
                            target_id: Some(target_task_id.as_str().to_owned()),
                            code,
                            detail: bound_redacted(&msg),
                        });
                    } else {
                        unsupported_outcomes.push(ConversionOutcomeEntry {
                            category: "unsupported",
                            entity_kind: "task",
                            source_id: redact_text(&task.id),
                            target_id: Some(target_task_id.as_str().to_owned()),
                            code,
                            detail: bound_redacted(&msg),
                        });
                    }
                    continue;
                }
            }
        } else {
            None
        };

        if matches!(norm_status.as_str(), "needs_review" | "accepted" | "done") {
            historical_outcomes.push(ConversionOutcomeEntry {
                category: "historical",
                entity_kind: "approval",
                source_id: redact_text(&task.id),
                target_id: Some(target_task_id.as_str().to_owned()),
                code: "foreign_task_proof_status",
                detail: bound_redacted(&format!(
                    "foreign Python task status `{norm_status}` for `{}` retained as attributed history rather than native Rust proof",
                    task.id
                )),
            });
            historical_entries.push(redact_json_value(&json!({
                "kind": "foreign_task_status",
                "source_format": "python_anvil_v28",
                "source_task_id": task.id,
                "target_task_id": target_task_id.as_str(),
                "source_status": norm_status,
                "updated_at": task.updated_at,
            })));
        } else if matches!(norm_status.as_str(), "blocked" | "rejected") {
            historical_outcomes.push(ConversionOutcomeEntry {
                category: "historical",
                entity_kind: "task",
                source_id: redact_text(&task.id),
                target_id: Some(target_task_id.as_str().to_owned()),
                code: "foreign_task_lifecycle_status",
                detail: bound_redacted(&format!(
                    "foreign Python task status `{norm_status}` for `{}` recorded in attributed history; staged as `drafted`",
                    task.id
                )),
            });
            historical_entries.push(redact_json_value(&json!({
                "kind": "foreign_task_status",
                "source_format": "python_anvil_v28",
                "source_task_id": task.id,
                "target_task_id": target_task_id.as_str(),
                "source_status": norm_status,
                "updated_at": task.updated_at,
            })));
        }

        mapped_outcomes.push(ConversionOutcomeEntry {
            category: "mapped",
            entity_kind: "task",
            source_id: redact_text(&task.id),
            target_id: Some(target_task_id.as_str().to_owned()),
            code: "task_mapped",
            detail: bound_redacted(&format!(
                "mapped task `{}` -> `{}` ({} dependency(ies), {} verification command(s))",
                task.id,
                target_task_id.as_str(),
                mapped_deps.len(),
                verification_contract.required_commands.len()
            )),
        });

        prepared_tasks.push(PreparedPythonTask {
            raw_id: task.id.clone(),
            target_id: target_task_id,
            target_prd_id,
            source_status: norm_status,
            title,
            description: task.description.clone(),
            priority,
            acceptance_criteria,
            conflict_files,
            conflict_groups,
            depends_on: mapped_deps,
            verification_contract,
            closure,
        });
    }

    // Topological sort over prepared tasks to detect cycles before writing.
    let ordered_tasks = match toposort_python_tasks(prepared_tasks) {
        Ok(ordered) => ordered,
        Err(cycle_ids) => {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "dependency",
                source_id: redact_text(&cycle_ids.join(", ")),
                target_id: None,
                code: "dependency_cycle",
                detail: bound_redacted(&format!(
                    "dependency cycle detected among tasks: {}",
                    cycle_ids.join(", ")
                )),
            });
            Vec::new()
        }
    };

    // 8. Collect foreign evidence, reviews, decisions, and sync_mappings as attributed history ONLY.
    let selected_raw_task_ids: BTreeSet<&str> =
        selected_tasks.iter().map(|t| t.id.as_str()).collect();

    for ev in &py_snap.evidence {
        if !selected_raw_task_ids.contains(ev.task_id.as_str()) {
            continue;
        }
        let target_tid = raw_to_target_task
            .get(&ev.task_id)
            .map(|t| t.as_str().to_owned());
        historical_outcomes.push(ConversionOutcomeEntry {
            category: "historical",
            entity_kind: "evidence",
            source_id: redact_text(&ev.id),
            target_id: target_tid.clone(),
            code: "foreign_evidence_record",
            detail: bound_redacted(&format!(
                "retained foreign Python evidence `{}` for task `{}` as attributed history (not native Rust proof)",
                ev.id, ev.task_id
            )),
        });
        historical_entries.push(redact_json_value(&json!({
            "kind": "foreign_evidence",
            "source_format": "python_anvil_v28",
            "evidence_id": ev.id,
            "source_task_id": ev.task_id,
            "target_task_id": target_tid,
            "source_claim_id": ev.claim_id,
            "category": ev.category,
            "submitted_by": ev.submitted_by,
            "submitted_at": ev.submitted_at,
            "pr_url": ev.pr_url,
            "commit_sha": ev.commit_sha,
            "commands_run": serde_json::from_str::<Value>(&ev.commands_run_json).unwrap_or(Value::Null),
            "files_changed": serde_json::from_str::<Value>(&ev.files_changed_json).unwrap_or(Value::Null),
            "proofs": serde_json::from_str::<Value>(&ev.proofs_json).unwrap_or(Value::Null),
        })));
    }

    for rev in &py_snap.reviews {
        let relevant = (rev.target_kind == "prd"
            && selected_raw_prd_ids.contains(rev.target_id.as_str()))
            || (rev.target_kind == "task"
                && selected_raw_task_ids.contains(rev.target_id.as_str()));
        if !relevant {
            continue;
        }
        let target_mapped = if rev.target_kind == "prd" {
            raw_to_target_prd
                .get(&rev.target_id)
                .map(|p| p.as_str().to_owned())
        } else {
            raw_to_target_task
                .get(&rev.target_id)
                .map(|t| t.as_str().to_owned())
        };
        historical_outcomes.push(ConversionOutcomeEntry {
            category: "historical",
            entity_kind: "review",
            source_id: redact_text(&rev.id),
            target_id: target_mapped.clone(),
            code: "foreign_review_record",
            detail: bound_redacted(&format!(
                "retained foreign Python {} review `{}` (decision={}) as attributed history (not native proof)",
                rev.target_kind, rev.id, rev.decision
            )),
        });
        historical_entries.push(redact_json_value(&json!({
            "kind": "foreign_review",
            "source_format": "python_anvil_v28",
            "review_id": rev.id,
            "target_kind": rev.target_kind,
            "source_target_id": rev.target_id,
            "target_id": target_mapped,
            "reviewed_by": rev.reviewed_by,
            "decision": rev.decision,
            "notes": rev.notes,
            "rejection_category": rev.rejection_category,
            "rejection_reason_code": rev.rejection_reason_code,
            "supporting_evidence_digest": rev.supporting_evidence_digest,
            "created_at": rev.created_at,
        })));
    }

    for dec in &py_snap.decisions {
        historical_outcomes.push(ConversionOutcomeEntry {
            category: "historical",
            entity_kind: "decision",
            source_id: redact_text(&dec.id),
            target_id: None,
            code: "foreign_decision_record",
            detail: bound_redacted(&format!(
                "retained foreign Python architectural decision `{}` as attributed history",
                dec.id
            )),
        });
        historical_entries.push(redact_json_value(&json!({
            "kind": "foreign_decision",
            "source_format": "python_anvil_v28",
            "decision_id": dec.id,
            "title": dec.title,
            "context": dec.context,
            "decision": dec.decision,
            "consequences": dec.consequences,
            "created_at": dec.created_at,
        })));
    }

    for sm in &py_snap.sync_mappings {
        if !selected_raw_task_ids.contains(sm.task_id.as_str()) {
            continue;
        }
        let target_tid = raw_to_target_task
            .get(&sm.task_id)
            .map(|t| t.as_str().to_owned());
        historical_outcomes.push(ConversionOutcomeEntry {
            category: "historical",
            entity_kind: "sync_mapping",
            source_id: redact_text(&format!("{}:{}", sm.external_system, sm.external_id)),
            target_id: target_tid.clone(),
            code: "foreign_sync_mapping",
            detail: bound_redacted(&format!(
                "retained foreign {} sync mapping `{}` for task `{}` as attributed history",
                sm.external_system, sm.external_id, sm.task_id
            )),
        });
        historical_entries.push(redact_json_value(&json!({
            "kind": "foreign_sync_mapping",
            "source_format": "python_anvil_v28",
            "source_task_id": sm.task_id,
            "target_task_id": target_tid,
            "external_system": sm.external_system,
            "external_id": sm.external_id,
            "external_url": sm.external_url,
            "sync_state": sm.sync_state,
            "last_synced_at": sm.last_synced_at,
        })));
    }

    // 9. Handle unknown tables & unknown columns (explicitly archive non-secret records; refuse secret-bearing ones).
    for tbl in &py_snap.unknown_tables {
        if is_sensitive_filename(tbl) {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "unknown_table",
                source_id: redact_text(tbl),
                target_id: None,
                code: "secret_in_unknown_field",
                detail: bound_redacted(&format!(
                    "refusing to archive sensitive unknown table `{tbl}`"
                )),
            });
        } else {
            archived_outcomes.push(ConversionOutcomeEntry {
                category: "archived",
                entity_kind: "unknown_table",
                source_id: redact_text(tbl),
                target_id: None,
                code: "unknown_table_archived",
                detail: bound_redacted(&format!(
                    "archived metadata for unknown non-secret Python SQLite table `{tbl}`"
                )),
            });
            archived_unknown_entries.push(redact_json_value(&json!({
                "kind": "unknown_table",
                "table": tbl,
            })));
        }
    }

    for col in &py_snap.unknown_columns {
        if is_sensitive_filename(&col.column) {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "unknown_column",
                source_id: redact_text(&format!("{}.{}", col.table, col.column)),
                target_id: None,
                code: "secret_in_unknown_field",
                detail: bound_redacted(&format!(
                    "refusing to archive sensitive unknown column `{}.{}`",
                    col.table, col.column
                )),
            });
            continue;
        }
        let mut col_vals = Vec::new();
        let mut has_secret = false;
        for val in py_snap
            .unknown_column_values
            .iter()
            .filter(|v| v.table == col.table && v.column == col.column)
        {
            if contains_secret_literal(&val.value) {
                has_secret = true;
                break;
            }
            col_vals.push(json!({
                "row_id": redact_text(&val.row_id),
                "value": redact_text(&val.value),
            }));
        }
        if has_secret {
            unsupported_outcomes.push(ConversionOutcomeEntry {
                category: "unsupported",
                entity_kind: "unknown_column",
                source_id: redact_text(&format!("{}.{}", col.table, col.column)),
                target_id: None,
                code: "secret_in_unknown_field",
                detail: bound_redacted(&format!(
                    "refusing to archive secret literal found in unknown column `{}.{}`",
                    col.table, col.column
                )),
            });
        } else {
            archived_outcomes.push(ConversionOutcomeEntry {
                category: "archived",
                entity_kind: "unknown_column",
                source_id: redact_text(&format!("{}.{}", col.table, col.column)),
                target_id: None,
                code: "unknown_column_archived",
                detail: bound_redacted(&format!(
                    "archived {} non-secret value(s) from unknown column `{}.{}`",
                    col_vals.len(),
                    col.table,
                    col.column
                )),
            });
            archived_unknown_entries.push(redact_json_value(&json!({
                "kind": "unknown_column",
                "table": col.table,
                "column": col.column,
                "values": col_vals,
            })));
        }
    }

    // Pre-scan associated artifacts so any symlink/secret issue blocks BEFORE writing staged store.
    let staged_state_dir = item_dir.join("state");
    let (_, artifact_precheck_issues) =
        collect_and_stage_associated_artifacts(source_dir, &staged_state_dir, false)?;
    for issue in artifact_precheck_issues {
        if issue.category == "missing" {
            missing_outcomes.push(issue);
        } else {
            unsupported_outcomes.push(issue);
        }
    }

    // 10. Check whether ANY unsupported mandatory field, missing required artifact, incomplete
    //     dependency closure, or active/unverifiable claim blocks activation.
    let changed_id_count = id_mappings.iter().filter(|m| m.changed).count();
    let activation_blocked = !unsupported_outcomes.is_empty()
        || !missing_outcomes.is_empty()
        || !claim_blockers.is_empty();

    if activation_blocked {
        let primary_code = if !claim_blockers.is_empty() {
            "active_source_claims"
        } else if let Some(m) = missing_outcomes.first() {
            m.code
        } else if let Some(u) = unsupported_outcomes.first() {
            u.code
        } else {
            "unsupported_mandatory_field"
        };
        let primary_msg = if !claim_blockers.is_empty() {
            format!(
                "refusing to stage Python v{PINNED_PYTHON_SCHEMA_VERSION} state with {} active claim blocker(s)",
                claim_blockers.len()
            )
        } else if let Some(m) = missing_outcomes.first() {
            m.detail.clone()
        } else if let Some(u) = unsupported_outcomes.first() {
            u.detail.clone()
        } else {
            "Python v28 conversion blocked activation".to_owned()
        };

        let report = ConversionReport {
            source_format: "python_anvil_v28",
            foreign_sqlite_installed_as_native: false,
            foreign_events_installed_as_native: false,
            activation_blocked: true,
            summary: ConversionReportSummary {
                mapped_count: mapped_outcomes.len(),
                historical_count: historical_outcomes.len(),
                archived_count: archived_outcomes.len(),
                unsupported_count: unsupported_outcomes.len(),
                missing_count: missing_outcomes.len(),
                artifacts_count: 0,
                changed_id_count,
            },
            mapped: mapped_outcomes,
            historical: historical_outcomes,
            archived: archived_outcomes,
            unsupported: unsupported_outcomes,
            missing: missing_outcomes,
            artifacts: Vec::new(),
            config_staged: false,
            config_source_sha256: None,
            config_staged_sha256: None,
        };
        return Err(StageFailure::with_report(
            primary_code,
            primary_msg,
            claim_blockers,
            report,
        ));
    }

    // 11. Materialize a brand-new native Rust v2 store via Rust `Store` APIs ONLY.
    ensure_private_dir_all(&staged_state_dir)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
    let store = Store::init(
        &staged_state_dir,
        target_project_id,
        project_name,
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .map_err(|err| {
        map_store_error_to_stage_failure(err, "failed to initialize native staged store")
    })?;

    let mut prd_records: Vec<StagedPrdDigestRecord> = Vec::with_capacity(prepared_prds.len());
    for prd in &prepared_prds {
        store
            .sync_prd_bytes(
                prd.target_id.clone(),
                &prd.raw_bytes,
                prd.metadata.clone(),
                actor.clone(),
                now,
            )
            .map_err(|err| {
                map_store_error_to_stage_failure(err, "failed to sync converted Python PRD")
            })?;
        // Legal non-approval transition: `draft -> reviewed` for reviewed/approved foreign PRDs
        // (NEVER forge native `Approved` from foreign Python approvals!).
        if matches!(prd.source_status.as_str(), "reviewed" | "approved") {
            store
                .transition_prd(
                    &prd.target_id,
                    PrdStatus::Reviewed,
                    None,
                    None,
                    actor.clone(),
                    now,
                )
                .map_err(|err| {
                    map_store_error_to_stage_failure(
                        err,
                        "failed to transition converted PRD to reviewed",
                    )
                })?;
        }

        let staged_prd_path = staged_state_dir
            .join(MANAGED_PRDS_DIRNAME)
            .join(format!("{}.md", prd.target_id.as_str()));
        let staged_prd_bytes = read_regular_file_bounded(&staged_prd_path, MAX_PRD_BYTES)
            .map_err(|msg| StageFailure::new("staging_io_error", msg))?;
        let staged_prd_sha = sha256_hex(&staged_prd_bytes);
        if staged_prd_sha != prd.source_sha256 {
            return Err(StageFailure::new(
                "source_digest_mismatch",
                format!(
                    "staged PRD `{}` digest disagreed with Python source bytes",
                    prd.raw_id
                ),
            ));
        }

        prd_records.push(StagedPrdDigestRecord {
            prd_id: prd.target_id.as_str().to_owned(),
            title: redact_text(&prd.parsed_title),
            revision: 1,
            source_sha256: prd.source_sha256.clone(),
            staged_sha256: Some(staged_prd_sha),
            material_sha256: Some(prd.parsed_material_sha256.clone()),
            source_file_staged: true,
            digest_matched: true,
        });
    }

    for task in &ordered_tasks {
        store
            .create_task_with_metadata(
                CreateTaskInput {
                    task_id: task.target_id.clone(),
                    prd_id: task.target_prd_id.clone(),
                    title: task.title.clone(),
                    acceptance_criteria: task.acceptance_criteria.clone(),
                    conflict_files: task.conflict_files.clone(),
                    conflict_groups: task.conflict_groups.clone(),
                    depends_on: task.depends_on.clone(),
                    verification_contract: task.verification_contract.clone(),
                },
                task.description.clone(),
                task.priority,
                actor.clone(),
                now,
            )
            .map_err(|err| {
                map_store_error_to_stage_failure(
                    err,
                    &format!("failed to create converted task `{}`", task.raw_id),
                )
            })?;

        if task.source_status == "closed"
            && let Some((ref resolution, ref reason)) = task.closure
        {
            store
                .close_task_with_resolution(
                    &task.target_id,
                    resolution.clone(),
                    reason.clone(),
                    actor.clone(),
                    now,
                )
                .map_err(|err| {
                    map_store_error_to_stage_failure(
                        err,
                        &format!("failed to close converted task `{}`", task.raw_id),
                    )
                })?;
        } else if matches!(
            task.source_status.as_str(),
            "reviewed" | "ready" | "needs_review" | "accepted" | "done"
        ) && !task.acceptance_criteria.is_empty()
        {
            store
                .transition_task(
                    &task.target_id,
                    TaskStatus::Reviewed,
                    None,
                    actor.clone(),
                    now,
                )
                .map_err(|err| {
                    map_store_error_to_stage_failure(
                        err,
                        &format!(
                            "failed to transition converted task `{}` to reviewed",
                            task.raw_id
                        ),
                    )
                })?;
        }
    }

    // 12. Stage validated project `config.yaml` meaning and associated non-secret artifacts.
    let (config_staged, config_source_sha256, config_staged_sha256) =
        stage_optional_project_config_yaml(target_state_dir, &staged_state_dir, staged_configs)?;
    if config_staged {
        mapped_outcomes.push(ConversionOutcomeEntry {
            category: "mapped",
            entity_kind: "config",
            source_id: "config.yaml".to_owned(),
            target_id: Some("config.yaml".to_owned()),
            code: "config_transformed",
            detail: "transformed non-secret project CLI config.yaml into staged Rust state"
                .to_owned(),
        });
    }

    let (staged_artifacts, write_artifact_issues) =
        collect_and_stage_associated_artifacts(source_dir, &staged_state_dir, true)?;
    if let Some(first_issue) = write_artifact_issues.first() {
        return Err(StageFailure::new(first_issue.code, &first_issue.detail));
    }

    // 13. Verify native Rust staged state invariants (zero live claims, zero foreign proof rows,
    //     zero foreign SQLite/event bytes installed as native state, exact replay equivalence).
    let snapshot = store
        .canonical_snapshot()
        .map_err(|err| map_store_error_to_stage_failure(err, "staged snapshot read failed"))?;
    if let Err(blockers) = snapshot.verify_quiescent_for_import(None) {
        return Err(StageFailure::with_blockers(
            "active_source_claims",
            "unexpected active claim in newly converted Rust store",
            blockers,
        ));
    }
    if !snapshot.document.evidence_records.is_empty() {
        return Err(StageFailure::new(
            "foreign_proof_contamination",
            "converted Rust store unexpectedly contained native proof rows",
        ));
    }

    let staged_events_bytes = read_regular_file_bounded(
        &staged_state_dir.join(EVENTS_LOG_FILENAME),
        MAX_STAGED_EVENTS_BYTES,
    )
    .map_err(|msg| StageFailure::new("staging_io_error", msg))?;
    let staged_events_sha = sha256_hex(&staged_events_bytes);
    if source_events_sha256.as_deref() == Some(staged_events_sha.as_str()) {
        return Err(StageFailure::new(
            "foreign_events_installed",
            "foreign events.jsonl bytes must never be installed as native Rust state",
        ));
    }

    drop(store);

    let staged_db_bytes = read_regular_file_bounded(
        &staged_state_dir.join(STATE_DB_FILENAME),
        MAX_STAGED_DB_BYTES,
    )
    .map_err(|msg| StageFailure::new("staging_io_error", msg))?;
    if sha256_hex(&staged_db_bytes) == source_db_sha256 {
        return Err(StageFailure::new(
            "foreign_sqlite_installed",
            "foreign SQLite bytes must never be installed as native Rust state",
        ));
    }

    let equiv = {
        let mut ro = ReadOnlyStore::open(&staged_state_dir).map_err(|err| {
            map_store_error_to_stage_failure(
                err,
                "converted Rust store read-only verification failed",
            )
        })?;
        ro.verify_replay_equivalence_readonly().map_err(|err| {
            map_store_error_to_stage_failure(err, "converted Rust store replay verification failed")
        })?
    };
    if !equiv.matches || equiv.replayed_state_sha256 != snapshot.state_sha256 {
        return Err(StageFailure::new(
            "unverifiable_source_claims",
            "converted Rust store failed replay equivalence verification",
        ));
    }

    // 14. Persist traceable provenance bundle (`provenance.json`, `history.json`, optional `archived-unknown.json`).
    let provenance_dir = staged_state_dir.join(IMPORT_PROVENANCE_DIRNAME);
    ensure_private_dir_all(&provenance_dir)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;

    let history_doc = redact_json_value(&json!({
        "schema_version": 1,
        "source_format": "python_anvil_v28",
        "source_db_sha256": source_db_sha256,
        "source_events_sha256": source_events_sha256,
        "foreign_event_count": py_snap.foreign_event_count,
        "authoritative_native_proof": false,
        "entries": historical_entries,
    }));
    let mut history_bytes = serde_json::to_vec_pretty(&history_doc)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
    history_bytes.push(b'\n');
    let history_path = provenance_dir.join("history.json");
    write_atomic_private_bytes(&history_path, &history_bytes)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;

    let archived_path_str = if !archived_unknown_entries.is_empty() {
        let archived_doc = redact_json_value(&json!({
            "schema_version": 1,
            "source_format": "python_anvil_v28",
            "source_db_sha256": source_db_sha256,
            "entries": archived_unknown_entries,
        }));
        let mut archived_bytes = serde_json::to_vec_pretty(&archived_doc)
            .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
        archived_bytes.push(b'\n');
        let archived_path = provenance_dir.join("archived-unknown.json");
        write_atomic_private_bytes(&archived_path, &archived_bytes)
            .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
        Some(redact_text(&archived_path.display().to_string()))
    } else {
        None
    };

    let conversion_report = ConversionReport {
        source_format: "python_anvil_v28",
        foreign_sqlite_installed_as_native: false,
        foreign_events_installed_as_native: false,
        activation_blocked: false,
        summary: ConversionReportSummary {
            mapped_count: mapped_outcomes.len(),
            historical_count: historical_outcomes.len(),
            archived_count: archived_outcomes.len(),
            unsupported_count: 0,
            missing_count: 0,
            artifacts_count: staged_artifacts.len(),
            changed_id_count,
        },
        mapped: mapped_outcomes,
        historical: historical_outcomes,
        archived: archived_outcomes,
        unsupported: Vec::new(),
        missing: Vec::new(),
        artifacts: staged_artifacts,
        config_staged,
        config_source_sha256,
        config_staged_sha256,
    };

    let provenance_doc = redact_json_value(&json!({
        "schema_version": 1,
        "source_format": "python_anvil_v28",
        "source_schema_version": py_snap.schema_version,
        "source_path": source_dir.display().to_string(),
        "source_db_sha256": source_db_sha256,
        "source_events_sha256": source_events_sha256,
        "foreign_event_count": py_snap.foreign_event_count,
        "foreign_sqlite_installed_as_native": false,
        "foreign_events_installed_as_native": false,
        "staged_at": now.to_string(),
        "staged_events_sha256": staged_events_sha,
        "staged_state_sha256": snapshot.state_sha256,
        "history_path": history_path.display().to_string(),
        "archived_unknown_path": archived_path_str,
        "id_mappings": id_mappings,
        "conversion_report": conversion_report,
    }));
    let mut provenance_bytes = serde_json::to_vec_pretty(&provenance_doc)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
    provenance_bytes.push(b'\n');
    let provenance_path = provenance_dir.join("provenance.json");
    write_atomic_private_bytes(&provenance_path, &provenance_bytes)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;

    Ok(StagedStateOutcome {
        item_id: item_id.to_owned(),
        source_kind: SourceKind::StateDir,
        detected_format: PinnedFormat::PythonAnvilV28,
        source_path: redact_text(&source_dir.display().to_string()),
        target_workspace_key: cand.target_workspace_key.clone(),
        target_state_dir: redact_text(&target_state_dir.display().to_string()),
        target_exists: cand.target_exists,
        requires_replace_on_apply: cand.target_exists,
        staged_state_dir: redact_text(&staged_state_dir.display().to_string()),
        project_id: snapshot.document.status.project_id.as_str().to_owned(),
        events_count: equiv.events_replayed,
        last_event_seq: snapshot.document.status.last_event_seq,
        last_event_id: snapshot
            .document
            .status
            .last_event_id
            .as_ref()
            .map(|id| id.as_str().to_owned()),
        events_sha256: staged_events_sha,
        source_events_sha256,
        events_digest_matched: true,
        state_sha256: snapshot.state_sha256,
        source_state_sha256: None,
        state_digest_matched: true,
        source_db_sha256: Some(source_db_sha256),
        foreign_sqlite_installed_as_native: false,
        foreign_events_installed_as_native: false,
        active_claim_count: 0,
        conflict_lock_count: 0,
        prds: prd_records,
        provenance_path: Some(redact_text(&provenance_path.display().to_string())),
        id_mappings,
        conversion_report: Some(conversion_report),
    })
}

fn map_python_project_identity(
    project: Option<&anvil_store::prd_store::PythonProjectRecord>,
    workspace_key: Option<&str>,
    target_state_dir: &Path,
    id_mappings: &mut Vec<ImportIdMappingRecord>,
    mapped_outcomes: &mut Vec<ConversionOutcomeEntry>,
) -> Result<(ProjectId, String), StageFailure> {
    if let Some(proj) = project {
        let name = if proj.name.trim().is_empty() {
            proj.id.clone()
        } else {
            proj.name.trim().to_owned()
        };
        if let Ok(pid) = ProjectId::new(proj.id.clone()) {
            id_mappings.push(ImportIdMappingRecord {
                kind: "project",
                source_id: redact_text(&proj.id),
                target_id: pid.as_str().to_owned(),
                changed: false,
                reason: None,
            });
            mapped_outcomes.push(ConversionOutcomeEntry {
                category: "mapped",
                entity_kind: "project",
                source_id: redact_text(&proj.id),
                target_id: Some(pid.as_str().to_owned()),
                code: "project_mapped",
                detail: "preserved native-representable Python project ID".to_owned(),
            });
            return Ok((pid, name));
        }

        let (pid, _) = derive_staged_project_identity(Some(&proj.id), target_state_dir)?;
        id_mappings.push(ImportIdMappingRecord {
            kind: "project",
            source_id: redact_text(&proj.id),
            target_id: pid.as_str().to_owned(),
            changed: true,
            reason: Some("normalized_non_representable_project_id".to_owned()),
        });
        mapped_outcomes.push(ConversionOutcomeEntry {
            category: "mapped",
            entity_kind: "project",
            source_id: redact_text(&proj.id),
            target_id: Some(pid.as_str().to_owned()),
            code: "project_id_remapped",
            detail: bound_redacted(&format!(
                "remapped Python project ID `{}` -> `{}`",
                proj.id,
                pid.as_str()
            )),
        });
        return Ok((pid, name));
    }

    let (pid, name) = derive_staged_project_identity(workspace_key, target_state_dir)?;
    id_mappings.push(ImportIdMappingRecord {
        kind: "project",
        source_id: "(implicit)".to_owned(),
        target_id: pid.as_str().to_owned(),
        changed: true,
        reason: Some("derived_from_target_workspace".to_owned()),
    });
    Ok((pid, name))
}

fn sanitize_ascii_id_slug(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= max_len {
            break;
        }
    }
    let trimmed = out.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if trimmed.is_empty() {
        "imported".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn map_python_prd_id(
    raw: &str,
    used: &mut BTreeSet<String>,
) -> Result<(PrdId, bool, Option<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(format!("invalid Python PRD ID `{}`", redact_text(raw)));
    }
    if let Ok(direct) = PrdId::new(trimmed.to_owned())
        && used.insert(direct.as_str().to_owned())
    {
        return Ok((direct, false, None));
    }

    let stripped = trimmed
        .strip_prefix("PRD-")
        .or_else(|| trimmed.strip_prefix("prd-"))
        .unwrap_or(trimmed);
    let slug = sanitize_ascii_id_slug(stripped, 50);
    let base = format!("PRD-{slug}");
    let candidate = if used.insert(base.clone()) {
        base
    } else {
        let digest = sha256_hex(trimmed.as_bytes());
        let suffix = digest.get(..8).unwrap_or("00000000");
        let short_slug = sanitize_ascii_id_slug(stripped, 40);
        let dedup = format!("PRD-{short_slug}-{suffix}");
        if !used.insert(dedup.clone()) {
            return Err(format!(
                "duplicate or colliding Python PRD ID `{}`",
                redact_text(raw)
            ));
        }
        dedup
    };
    let prd_id = PrdId::new(candidate)
        .map_err(|e| format!("unable to map Python PRD ID `{}`: {e}", redact_text(raw)))?;
    let changed = prd_id.as_str() != raw;
    let reason = changed.then(|| "normalized_to_rust_prd_id".to_owned());
    Ok((prd_id, changed, reason))
}

fn map_python_task_id(
    raw: &str,
    target_prd: Option<&PrdId>,
    used: &mut BTreeSet<String>,
) -> Result<(TaskId, bool, Option<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(format!("invalid Python task ID `{}`", redact_text(raw)));
    }
    if let Ok(direct) = TaskId::new(trimmed.to_owned())
        && used.insert(direct.as_str().to_owned())
    {
        return Ok((direct, false, None));
    }

    let (raw_prefix, raw_bare) = match trimmed.split_once(':') {
        Some((p, b)) => (Some(p), b),
        None => (None, trimmed),
    };
    let norm_bare = normalize_python_bare_task_id(raw_bare)?;
    let candidate_str = match raw_prefix {
        Some(prefix) => {
            let clean_prefix = sanitize_ascii_id_slug(prefix, 60);
            format!("{clean_prefix}:{norm_bare}")
        }
        None => norm_bare,
    };

    let final_str = if used.insert(candidate_str.clone()) {
        candidate_str
    } else if let Some(prd) = target_prd {
        let bare_only = candidate_str
            .split_once(':')
            .map_or(candidate_str.as_str(), |(_, b)| b);
        let qual = format!("{}:{bare_only}", prd.as_str());
        if !used.insert(qual.clone()) {
            return Err(format!(
                "colliding Python task ID `{}` after normalization",
                redact_text(raw)
            ));
        }
        qual
    } else {
        return Err(format!(
            "colliding Python task ID `{}` after normalization",
            redact_text(raw)
        ));
    };

    let tid = TaskId::new(final_str)
        .map_err(|e| format!("unable to map Python task ID `{}`: {e}", redact_text(raw)))?;
    let changed = tid.as_str() != raw;
    let reason = changed.then(|| "normalized_non_representable_task_id".to_owned());
    Ok((tid, changed, reason))
}

fn normalize_python_bare_task_id(raw: &str) -> Result<String, String> {
    if TaskId::new(raw.to_owned()).is_ok() {
        return Ok(raw.to_owned());
    }
    let upper = raw.trim().to_ascii_uppercase();
    let rest = upper
        .strip_prefix("TASK-")
        .or_else(|| upper.strip_prefix("TASK_"))
        .or_else(|| upper.strip_prefix('T'))
        .ok_or_else(|| format!("unmappable Python task ID `{}`", redact_text(raw)))?;
    let mut parts = rest.split('.');
    let root = parts
        .next()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.len() <= 9)
        .ok_or_else(|| format!("unmappable Python task ID `{}`", redact_text(raw)))?;
    let padded_root = if root.len() < 3 {
        format!("{root:0>3}")
    } else {
        root.to_owned()
    };
    let mut out = format!("T{padded_root}");
    for (idx, seg) in parts.enumerate() {
        if idx >= 4 || seg.is_empty() || seg.len() > 4 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("unmappable Python task ID `{}`", redact_text(raw)));
        }
        out.push('.');
        out.push_str(seg);
    }
    Ok(out)
}

fn parse_python_priority(raw: &str) -> Result<TaskPriority, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(TaskPriority::Critical),
        "high" => Ok(TaskPriority::High),
        "medium" => Ok(TaskPriority::Medium),
        "low" => Ok(TaskPriority::Low),
        other => Err(format!(
            "unsupported Python task priority `{}`",
            redact_text(other)
        )),
    }
}

fn parse_python_verification_contract(
    _task_id: &str,
    val: &Value,
) -> (VerificationContract, Option<Value>) {
    let mut commands: Vec<String> = Vec::new();
    let mut extra_map = serde_json::Map::new();

    if let Some(obj) = val.as_object() {
        if let Some(cmds) = obj.get("commands").and_then(Value::as_array) {
            for c in cmds {
                if let Some(s) = c.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && !commands.iter().any(|existing| existing == trimmed) {
                        commands.push(trimmed.to_owned());
                    }
                }
            }
        }
        if let Some(proofs) = obj.get("required_proofs").and_then(Value::as_array) {
            for p in proofs {
                if p.get("kind").and_then(Value::as_str) == Some("command")
                    && let Some(cmd) = p.get("command").and_then(Value::as_str)
                {
                    let trimmed = cmd.trim();
                    if !trimmed.is_empty() && !commands.iter().any(|existing| existing == trimmed) {
                        commands.push(trimmed.to_owned());
                    }
                }
            }
        }
        for (k, v) in obj {
            if k == "commands" {
                continue;
            }
            let is_empty_default = match v {
                Value::Null => true,
                Value::Array(a) => a.is_empty(),
                Value::Object(m) => m.is_empty(),
                _ => false,
            };
            if !is_empty_default {
                extra_map.insert(k.clone(), v.clone());
            }
        }
    }

    let contract = VerificationContract {
        required_commands: commands,
        ..VerificationContract::default()
    };
    let extra = if extra_map.is_empty() {
        None
    } else {
        Some(Value::Object(extra_map))
    };
    (contract, extra)
}

fn parse_python_closure(
    source_task_id: &str,
    closure_json: Option<&str>,
    raw_to_target_task: &BTreeMap<String, TaskId>,
    all_task_prd_map: &BTreeMap<&str, &str>,
) -> Result<(ClosureResolution, String), (&'static str, String)> {
    let raw = closure_json.map(str::trim).unwrap_or_default();
    if raw.is_empty() {
        return Err((
            "unsupported_mandatory_field",
            format!(
                "closed Python task `{source_task_id}` is missing mandatory `closure` disposition JSON"
            ),
        ));
    }
    let val: Value = serde_json::from_str(raw).map_err(|_| {
        (
            "unsupported_mandatory_field",
            format!("closed Python task `{source_task_id}` has malformed `closure` JSON"),
        )
    })?;
    let Some(obj) = val.as_object() else {
        return Err((
            "unsupported_mandatory_field",
            format!("closed Python task `{source_task_id}` `closure` must be a JSON object"),
        ));
    };
    let Some(res_str) = obj
        .get("resolution")
        .or_else(|| obj.get("kind"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    else {
        return Err((
            "unsupported_mandatory_field",
            format!(
                "closed Python task `{source_task_id}` `closure` is missing a `resolution` field"
            ),
        ));
    };
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Imported closed task disposition")
        .to_owned();
    let resolution = match res_str.as_str() {
        "cancelled" | "canceled" => ClosureResolution::Cancelled,
        "wont_do" | "won't_do" | "wontdo" => ClosureResolution::WontDo,
        "obsolete" => ClosureResolution::Obsolete,
        "cannot_reproduce" => ClosureResolution::CannotReproduce,
        "duplicate" => {
            let Some(dup_raw) = obj
                .get("duplicate_of")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err((
                    "unsupported_mandatory_field",
                    format!(
                        "closed duplicate task `{source_task_id}` is missing required `duplicate_of` target"
                    ),
                ));
            };
            if dup_raw == source_task_id {
                return Err((
                    "unsupported_mandatory_field",
                    format!(
                        "closed duplicate task `{source_task_id}` cannot reference itself as `duplicate_of`"
                    ),
                ));
            }
            if let Some(dup_id) = raw_to_target_task.get(dup_raw) {
                ClosureResolution::Duplicate {
                    duplicate_of: dup_id.clone(),
                }
            } else if let Some(other_prd) = all_task_prd_map.get(dup_raw) {
                return Err((
                    "outside_selection_dependency",
                    format!(
                        "closed duplicate task `{source_task_id}` references `duplicate_of` task `{dup_raw}` from unselected PRD `{other_prd}`; incomplete selection closure blocks activation"
                    ),
                ));
            } else {
                return Err((
                    "missing_dependency",
                    format!(
                        "closed duplicate task `{source_task_id}` references nonexistent `duplicate_of` task `{dup_raw}`"
                    ),
                ));
            }
        }
        other => {
            return Err((
                "unsupported_mandatory_field",
                format!(
                    "closed Python task `{source_task_id}` has unsupported closure resolution `{}`",
                    redact_text(other)
                ),
            ));
        }
    };
    Ok((resolution, reason))
}

fn sanitize_conflict_group_token(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':') {
            out.push(ch);
        } else {
            out.push('-');
        }
        if out.len() >= 120 {
            break;
        }
    }
    out
}

fn toposort_python_tasks(
    tasks: Vec<PreparedPythonTask>,
) -> Result<Vec<PreparedPythonTask>, Vec<String>> {
    let present_ids: BTreeSet<TaskId> = tasks.iter().map(|t| t.target_id.clone()).collect();
    let mut by_id: BTreeMap<TaskId, PreparedPythonTask> = BTreeMap::new();
    let mut in_degree: BTreeMap<TaskId, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<TaskId, Vec<TaskId>> = BTreeMap::new();

    for t in tasks {
        let tid = t.target_id.clone();
        let mut deg = 0usize;
        for dep in &t.depends_on {
            // Only count edges to tasks that survived per-task validation; otherwise an
            // invalid upstream task would trigger a spurious `dependency_cycle`.
            if present_ids.contains(dep) {
                deg += 1;
                dependents.entry(dep.clone()).or_default().push(tid.clone());
            }
        }
        in_degree.insert(tid.clone(), deg);
        by_id.insert(tid, t);
    }

    let mut ready: VecDeque<TaskId> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut ordered: Vec<PreparedPythonTask> = Vec::with_capacity(by_id.len());

    while let Some(next_id) = ready.pop_front() {
        if let Some(task) = by_id.remove(&next_id) {
            ordered.push(task);
        }
        if let Some(children) = dependents.get(&next_id) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push_back(child.clone());
                    }
                }
            }
        }
    }

    if !by_id.is_empty() {
        let remaining: Vec<String> = by_id.values().map(|t| t.raw_id.clone()).collect();
        return Err(remaining);
    }
    Ok(ordered)
}

fn resolve_python_prd_source_bytes(
    source_dir: &Path,
    prd: &anvil_store::prd_store::PythonPrdRecord,
    target_prd_id: &PrdId,
) -> Result<Vec<u8>, (&'static str, String)> {
    // 1. Prefer verified `source_bytes` BLOB stored inside Python v28 `prds` table when present.
    if prd.content_available
        && let Some(ref blob) = prd.source_bytes
        && !blob.is_empty()
    {
        if let Some(ref expected) = prd.source_sha256 {
            let actual = sha256_hex(blob);
            if actual != *expected {
                return Err((
                    "source_digest_mismatch",
                    format!(
                        "Python PRD `{}` DB source_bytes SHA-256 ({actual}) disagreed with recorded source_sha256 ({expected})",
                        prd.id
                    ),
                ));
            }
        }
        return Ok(blob.clone());
    }

    // 2. Fallback to safe non-symlink on-disk PRD Markdown under `<source_dir>/prds/` or `<source_dir>/prd.md`.
    let mut candidates: Vec<PathBuf> = Vec::new();
    let prds_dir = source_dir.join(MANAGED_PRDS_DIRNAME);
    match fs::symlink_metadata(&prds_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err((
                "symlink_rejected",
                format!(
                    "refusing symlink or non-directory `{MANAGED_PRDS_DIRNAME}` in {}",
                    source_dir.display()
                ),
            ));
        }
        Ok(_) => {
            if !prd.id.contains('/') && !prd.id.contains('\\') && !prd.id.contains("..") {
                candidates.push(prds_dir.join(format!("{}.md", prd.id)));
            }
            candidates.push(prds_dir.join(format!("{}.md", target_prd_id.as_str())));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err((
                "source_unreadable",
                format!("unable to inspect `{MANAGED_PRDS_DIRNAME}`: {err}"),
            ));
        }
    }
    if prd.is_default || prd.id == "default" {
        candidates.push(source_dir.join("prd.md"));
    }

    for path in candidates {
        match fs::symlink_metadata(&path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err((
                    "source_unreadable",
                    format!("unable to inspect PRD file {}: {err}", path.display()),
                ));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err((
                        "symlink_rejected",
                        format!(
                            "refusing symlink or non-regular PRD file {}",
                            path.display()
                        ),
                    ));
                }
                let raw = read_regular_file_bounded(&path, MAX_PRD_BYTES)
                    .map_err(|msg| ("source_unreadable", msg))?;
                if let Some(ref expected) = prd.source_sha256 {
                    let actual = sha256_hex(&raw);
                    if actual != *expected {
                        return Err((
                            "source_digest_mismatch",
                            format!(
                                "PRD file {} SHA-256 ({actual}) disagreed with Python DB source_sha256 ({expected})",
                                path.display()
                            ),
                        ));
                    }
                }
                return Ok(raw);
            }
        }
    }

    Err((
        "missing_required_artifact",
        format!(
            "selected Python PRD `{}` has neither SQLite `source_bytes` nor a matching on-disk Markdown file",
            prd.id
        ),
    ))
}

fn stage_optional_project_config_yaml(
    target_state_dir: &Path,
    staged_state_dir: &Path,
    staged_configs: &BTreeMap<PathBuf, StagedConfigTarget>,
) -> Result<(bool, Option<String>, Option<String>), StageFailure> {
    let dest_key = target_state_dir.join("config.yaml");
    let Some(staged_cfg) = staged_configs.get(&dest_key) else {
        return Ok((false, None, None));
    };
    let StagedConfigPayload::CliYaml {
        ref rendered_yaml, ..
    } = staged_cfg.payload
    else {
        return Ok((false, None, None));
    };
    let staged_cfg_path = staged_state_dir.join("config.yaml");
    write_atomic_private_bytes(&staged_cfg_path, rendered_yaml.as_bytes())
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
    let staged_sha = sha256_hex(rendered_yaml.as_bytes());
    let src_sha = staged_cfg.source_sha256s.first().cloned();
    Ok((true, src_sha, Some(staged_sha)))
}

fn collect_and_stage_associated_artifacts(
    source_dir: &Path,
    staged_state_dir: &Path,
    write_files: bool,
) -> Result<(Vec<StagedArtifactRecord>, Vec<ConversionOutcomeEntry>), StageFailure> {
    let mut records: Vec<StagedArtifactRecord> = Vec::new();
    let mut issues: Vec<ConversionOutcomeEntry> = Vec::new();
    let mut seen_artifacts: usize = 0;
    let artifacts_root = staged_state_dir
        .join(IMPORT_PROVENANCE_DIRNAME)
        .join("artifacts");

    for subdir in ["decisions", "packets", "artifacts"] {
        let src_sub = source_dir.join(subdir);
        match fs::symlink_metadata(&src_sub) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                issues.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "artifact",
                    source_id: subdir.to_owned(),
                    target_id: None,
                    code: "source_unreadable",
                    detail: bound_redacted(&format!(
                        "unable to inspect artifact directory `{subdir}`: {err}"
                    )),
                });
                continue;
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                issues.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "artifact",
                    source_id: subdir.to_owned(),
                    target_id: None,
                    code: "symlink_rejected",
                    detail: bound_redacted(&format!(
                        "refusing symlink or non-directory artifact path `{subdir}`"
                    )),
                });
                continue;
            }
            Ok(_) => {}
        }

        let entries = match fs::read_dir(&src_sub) {
            Ok(rd) => rd,
            Err(err) => {
                issues.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "artifact",
                    source_id: subdir.to_owned(),
                    target_id: None,
                    code: "source_unreadable",
                    detail: bound_redacted(&format!(
                        "unable to list artifact directory `{subdir}`: {err}"
                    )),
                });
                continue;
            }
        };

        let mut names: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    issues.push(ConversionOutcomeEntry {
                        category: "unsupported",
                        entity_kind: "artifact",
                        source_id: subdir.to_owned(),
                        target_id: None,
                        code: "source_unreadable",
                        detail: bound_redacted(&format!(
                            "error reading entry in artifact directory `{subdir}`: {err}"
                        )),
                    });
                    continue;
                }
            };
            let raw_os_name = entry.file_name();
            let Some(name) = raw_os_name.to_str().map(str::to_owned) else {
                issues.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "artifact",
                    source_id: format!("{subdir}/<non-utf8>"),
                    target_id: None,
                    code: "unsafe_artifact_filename",
                    detail: bound_redacted(&format!(
                        "refusing non-UTF-8 artifact filename in `{subdir}`"
                    )),
                });
                continue;
            };
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.contains('/')
                || name.contains('\\')
                || name.chars().any(|c| c.is_control() || is_bidi_control(c))
            {
                issues.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "artifact",
                    source_id: format!("{subdir}/{}", redact_text(&name)),
                    target_id: None,
                    code: "unsafe_artifact_filename",
                    detail: bound_redacted(&format!(
                        "refusing unsafe artifact filename in `{subdir}`"
                    )),
                });
                continue;
            }
            names.push((name, entry.path()));
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in names {
            if seen_artifacts >= MAX_STAGED_ARTIFACTS {
                issues.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "artifact",
                    source_id: format!("{subdir}/{name}"),
                    target_id: None,
                    code: "artifact_limit_exceeded",
                    detail: format!(
                        "associated artifact count exceeded maximum bound of {MAX_STAGED_ARTIFACTS}"
                    ),
                });
                break;
            }
            if is_sensitive_filename(&name) {
                continue;
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => {
                    issues.push(ConversionOutcomeEntry {
                        category: "unsupported",
                        entity_kind: "artifact",
                        source_id: format!("{subdir}/{name}"),
                        target_id: None,
                        code: "source_unreadable",
                        detail: bound_redacted(&format!(
                            "unable to inspect artifact `{subdir}/{name}`: {err}"
                        )),
                    });
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                issues.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "artifact",
                    source_id: format!("{subdir}/{name}"),
                    target_id: None,
                    code: "symlink_rejected",
                    detail: bound_redacted(&format!(
                        "refusing symlinked associated artifact `{subdir}/{name}`"
                    )),
                });
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let raw = match read_regular_file_bounded(&path, MAX_PRD_BYTES) {
                Ok(b) => b,
                Err(msg) => {
                    issues.push(ConversionOutcomeEntry {
                        category: "unsupported",
                        entity_kind: "artifact",
                        source_id: format!("{subdir}/{name}"),
                        target_id: None,
                        code: "source_unreadable",
                        detail: bound_redacted(&msg),
                    });
                    continue;
                }
            };
            let lossy_text = String::from_utf8_lossy(&raw);
            if contains_secret_literal(&lossy_text) {
                issues.push(ConversionOutcomeEntry {
                    category: "unsupported",
                    entity_kind: "artifact",
                    source_id: format!("{subdir}/{name}"),
                    target_id: None,
                    code: "secret_in_artifact",
                    detail: bound_redacted(&format!(
                        "refusing to copy associated artifact `{subdir}/{name}` containing a secret literal"
                    )),
                });
                continue;
            }

            let src_sha = sha256_hex(&raw);
            let rel_src = format!("{subdir}/{name}");
            let rel_staged = format!("{IMPORT_PROVENANCE_DIRNAME}/artifacts/{subdir}/{name}");
            seen_artifacts += 1;
            if write_files {
                let dst = artifacts_root.join(subdir).join(&name);
                write_atomic_private_bytes(&dst, &raw)
                    .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
                let verify = read_regular_file_bounded(&dst, MAX_PRD_BYTES)
                    .map_err(|msg| StageFailure::new("staging_io_error", msg))?;
                let staged_sha = sha256_hex(&verify);
                if staged_sha != src_sha {
                    return Err(StageFailure::new(
                        "source_digest_mismatch",
                        format!("staged artifact `{rel_src}` digest verification failed"),
                    ));
                }
                records.push(StagedArtifactRecord {
                    source_rel_path: rel_src,
                    staged_rel_path: rel_staged,
                    source_sha256: src_sha,
                    staged_sha256: staged_sha,
                    digest_matched: true,
                });
            }
        }
    }

    Ok((records, issues))
}

fn stage_matching_prd_files(
    source_dir: &Path,
    staged_state_dir: &Path,
    prds: &[anvil_store::PrdView],
    require_source_files: bool,
) -> Result<Vec<StagedPrdDigestRecord>, StageFailure> {
    if prds.is_empty() {
        return Ok(Vec::new());
    }

    let source_prds_dir = source_dir.join(MANAGED_PRDS_DIRNAME);
    let has_prds_dir = match fs::symlink_metadata(&source_prds_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(StageFailure::new(
                "source_unreadable",
                format!(
                    "unable to inspect `{MANAGED_PRDS_DIRNAME}` directory in {}: {err}",
                    source_dir.display()
                ),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StageFailure::new(
                    "symlink_rejected",
                    format!(
                        "refusing symlink or non-directory `{MANAGED_PRDS_DIRNAME}` in {}",
                        source_dir.display()
                    ),
                ));
            }
            true
        }
    };

    if !has_prds_dir {
        if require_source_files {
            return Err(StageFailure::new(
                "missing_source_file",
                format!(
                    "native Rust state source {} records {} PRD(s) but is missing `{MANAGED_PRDS_DIRNAME}/`",
                    source_dir.display(),
                    prds.len()
                ),
            ));
        }
        return Ok(prds
            .iter()
            .map(|prd| StagedPrdDigestRecord {
                prd_id: prd.prd_id.as_str().to_owned(),
                title: redact_text(&prd.title),
                revision: prd.revision,
                source_sha256: prd.content_sha256.clone(),
                staged_sha256: None,
                material_sha256: prd.material_sha256.clone(),
                source_file_staged: false,
                digest_matched: true,
            })
            .collect());
    }

    let staged_prds_dir = staged_state_dir.join(MANAGED_PRDS_DIRNAME);
    ensure_private_dir_all(&staged_prds_dir)
        .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;

    let mut records = Vec::with_capacity(prds.len());
    for prd in prds {
        let filename = format!("{}.md", prd.prd_id.as_str());
        let src_prd_path = source_prds_dir.join(&filename);
        match fs::symlink_metadata(&src_prd_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(StageFailure::new(
                    "missing_source_file",
                    format!(
                        "missing managed PRD source file `{MANAGED_PRDS_DIRNAME}/{filename}` in {}",
                        source_dir.display()
                    ),
                ));
            }
            Err(err) => {
                return Err(StageFailure::new(
                    "source_unreadable",
                    format!("unable to inspect PRD source `{filename}`: {err}"),
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(StageFailure::new(
                    "symlink_rejected",
                    format!(
                        "refusing symlink or non-regular PRD source `{MANAGED_PRDS_DIRNAME}/{filename}` in {}",
                        source_dir.display()
                    ),
                ));
            }
            Ok(_) => {}
        }

        let raw = read_regular_file_bounded(&src_prd_path, MAX_PRD_BYTES)
            .map_err(|msg| StageFailure::new("source_unreadable", msg))?;
        let actual_sha = sha256_hex(&raw);
        if actual_sha != prd.content_sha256 {
            return Err(StageFailure::new(
                "source_digest_mismatch",
                format!(
                    "PRD source `{MANAGED_PRDS_DIRNAME}/{filename}` SHA-256 ({actual_sha}) disagreed with verified event-log digest ({})",
                    prd.content_sha256
                ),
            ));
        }

        let dst_prd_path = staged_prds_dir.join(&filename);
        write_atomic_private_bytes(&dst_prd_path, &raw)
            .map_err(|err| StageFailure::new("staging_io_error", err.to_string()))?;
        let verify_bytes = read_regular_file_bounded(&dst_prd_path, MAX_PRD_BYTES)
            .map_err(|msg| StageFailure::new("staging_io_error", msg))?;
        let staged_sha = sha256_hex(&verify_bytes);
        if staged_sha != prd.content_sha256 {
            return Err(StageFailure::new(
                "source_digest_mismatch",
                format!("staged PRD `{filename}` digest verification failed"),
            ));
        }

        records.push(StagedPrdDigestRecord {
            prd_id: prd.prd_id.as_str().to_owned(),
            title: redact_text(&prd.title),
            revision: prd.revision,
            source_sha256: prd.content_sha256.clone(),
            staged_sha256: Some(staged_sha),
            material_sha256: prd.material_sha256.clone(),
            source_file_staged: true,
            digest_matched: true,
        });
    }

    Ok(records)
}

fn ensure_real_non_symlink_dir(path: &Path, label: &str) -> Result<(), StageFailure> {
    validate_no_symlink_ancestors(path, label)
        .map_err(|msg| StageFailure::new("symlink_rejected", msg))?;
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            StageFailure::new(
                "missing_source_file",
                format!("{label} does not exist: {}", path.display()),
            )
        } else {
            StageFailure::new(
                "source_unreadable",
                format!("unable to inspect {label} {}: {err}", path.display()),
            )
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StageFailure::new(
            "symlink_rejected",
            format!(
                "refusing symlink or non-directory {label}: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn map_store_error_to_stage_failure(err: StoreError, context: &str) -> StageFailure {
    let code = match &err {
        StoreError::UnsupportedSchemaVersion { .. } => "unsupported_snapshot_version",
        StoreError::InvalidSchema(msg) if msg.contains("manifest_version") => {
            "unsupported_snapshot_version"
        }
        StoreError::NotFound { .. } | StoreError::NotInitialized(_) => "missing_source_file",
        StoreError::CorruptEventLog { .. }
        | StoreError::InvalidSchema(_)
        | StoreError::Sqlite(_) => "unverifiable_source_claims",
        _ => "staging_verification_failed",
    };
    StageFailure::new(code, format!("{context}: {err}"))
}

fn derive_staged_project_identity(
    workspace_key: Option<&str>,
    target_state_dir: &Path,
) -> Result<(ProjectId, String), StageFailure> {
    let raw_name = workspace_key
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            target_state_dir
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "staged-project".to_owned());

    let mut slug = String::new();
    for ch in raw_name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch == ' ') && !slug.ends_with('-') && !slug.is_empty()
        {
            slug.push('-');
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    let candidate = if trimmed.is_empty() {
        "staged-project".to_owned()
    } else {
        trimmed.to_owned()
    };
    let project_id = ProjectId::new(candidate)
        .or_else(|_| ProjectId::new("staged-project"))
        .map_err(|err| StageFailure::new("invalid_project_id", err.to_string()))?;
    Ok((project_id, raw_name))
}

fn write_atomic_private_bytes(dest_path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    ensure_no_symlink_target(dest_path)
        .map_err(|e| CliError::InvalidStateRoot(bound_redacted(&e.message)))?;
    let parent = dest_path.parent().ok_or_else(|| {
        CliError::InvalidStateRoot("staged file path has no parent directory".to_owned())
    })?;
    ensure_private_dir_all(parent)?;
    ensure_no_symlink_target(dest_path)
        .map_err(|e| CliError::InvalidStateRoot(bound_redacted(&e.message)))?;
    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(CliError::InvalidStateRoot(format!(
            "refusing to overwrite symlink or non-regular staged file: {}",
            dest_path.display()
        )));
    }

    let seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("staged");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let mut tmp = opts.open(&tmp_path)?;
    let res = (|| -> std::io::Result<()> {
        tmp.write_all(bytes)?;
        tmp.sync_all()?;
        Ok(())
    })();
    drop(tmp);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn render_config_layer_yaml(layer: &ConfigLayer) -> Result<String, String> {
    let val = serde_json::to_value(layer)
        .map_err(|e| format!("failed to serialize CLI config layer: {e}"))?;
    let Some(obj) = val.as_object() else {
        return Err("CLI config layer did not serialize as a mapping".to_owned());
    };
    let mut out = String::new();
    write_yaml_object(obj, 0, &mut out);
    if out.is_empty() {
        out.push_str("{}\n");
    }
    Ok(out)
}

fn write_yaml_object(map: &serde_json::Map<String, Value>, indent: usize, out: &mut String) {
    let mut keys: Vec<&String> = map
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, _)| k)
        .collect();
    keys.sort();
    let pad = " ".repeat(indent);
    for key in keys {
        let Some(val) = map.get(key) else {
            continue;
        };
        match val {
            Value::Null => {}
            Value::Bool(b) => {
                out.push_str(&format!("{pad}{key}: {b}\n"));
            }
            Value::Number(n) => {
                out.push_str(&format!("{pad}{key}: {n}\n"));
            }
            Value::String(s) => {
                let quoted = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
                out.push_str(&format!("{pad}{key}: {quoted}\n"));
            }
            Value::Array(items) => {
                if items.is_empty() {
                    out.push_str(&format!("{pad}{key}: []\n"));
                } else {
                    out.push_str(&format!("{pad}{key}:\n"));
                    for item in items {
                        let rendered = match item {
                            Value::String(s) => {
                                serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
                            }
                            other => other.to_string(),
                        };
                        out.push_str(&format!("{pad}  - {rendered}\n"));
                    }
                }
            }
            Value::Object(child) => {
                let has_non_null = child.values().any(|v| !v.is_null());
                if has_non_null {
                    out.push_str(&format!("{pad}{key}:\n"));
                    write_yaml_object(child, indent + 2, out);
                } else {
                    out.push_str(&format!("{pad}{key}: {{}}\n"));
                }
            }
        }
    }
}

fn write_atomic_config_yaml(dest_path: &Path, yaml: &str) -> Result<(), CliError> {
    ensure_no_symlink_target(dest_path)
        .map_err(|e| CliError::InvalidStateRoot(bound_redacted(&e.message)))?;
    let parent = dest_path.parent().ok_or_else(|| {
        CliError::InvalidStateRoot("configuration target path has no parent directory".to_owned())
    })?;
    ensure_private_dir_all(parent)?;
    ensure_no_symlink_target(dest_path)
        .map_err(|e| CliError::InvalidStateRoot(bound_redacted(&e.message)))?;
    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(CliError::InvalidStateRoot(format!(
            "refusing to overwrite symlink or non-regular configuration path: {}",
            dest_path.display()
        )));
    }

    let seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.yaml");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let mut tmp = opts.open(&tmp_path)?;
    let res = (|| -> std::io::Result<()> {
        tmp.write_all(yaml.as_bytes())?;
        tmp.sync_all()?;
        Ok(())
    })();
    drop(tmp);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn backup_existing_config_file(
    dest_path: &Path,
    rust_home: Option<&Path>,
) -> Result<(PathBuf, String), CliError> {
    let raw = read_regular_file_bounded(dest_path, MAX_SERVE_CATALOG_BYTES)
        .map_err(CliError::InvalidInput)?;
    let digest = sha256_hex(&raw);

    let backup_root = rust_home
        .map(|rh| rh.join(".import-backups"))
        .or_else(|| dest_path.parent().map(|p| p.join(".import-backups")))
        .ok_or_else(|| {
            CliError::InvalidStateRoot("unable to resolve backup directory".to_owned())
        })?;
    ensure_no_symlink_target(&backup_root)
        .map_err(|e| CliError::InvalidStateRoot(bound_redacted(&e.message)))?;
    ensure_private_dir_all(&backup_root)?;

    let seq = CONFIG_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = chrono::Utc::now().timestamp();
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let backup_path =
        backup_root.join(format!("{file_name}.bak.{ts}.{}.{seq}", std::process::id()));
    let tmp_backup_path = backup_root.join(format!(
        ".{file_name}.bak.tmp.{ts}.{}.{seq}",
        std::process::id()
    ));
    ensure_no_symlink_target(&backup_path)
        .map_err(|e| CliError::InvalidStateRoot(bound_redacted(&e.message)))?;
    ensure_no_symlink_target(&tmp_backup_path)
        .map_err(|e| CliError::InvalidStateRoot(bound_redacted(&e.message)))?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(&tmp_backup_path)?;
    let write_res = (|| -> std::io::Result<()> {
        f.write_all(&raw)?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_backup_path);
        return Err(CliError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_backup_path, &backup_path) {
        let _ = fs::remove_file(&tmp_backup_path);
        return Err(CliError::Io(err));
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(&backup_root) {
        let _ = dir.sync_all();
    }
    Ok((backup_path, digest))
}

fn ensure_private_dir_all(dir: &Path) -> Result<(), CliError> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)?;
    Ok(())
}

fn validate_env_var_name(name: &str, field: &str) -> Result<(), String> {
    if contains_secret_literal(name) {
        return Err(format!(
            "`{field}` must be an env var name, not a secret literal"
        ));
    }
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(format!(
            "`{field}` is not a valid environment variable identifier"
        ));
    }
    Ok(())
}

fn validate_url_no_userinfo_or_secret(url: &str, field: &str) -> Result<(), String> {
    if contains_secret_literal(url) || url.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(format!(
            "`{field}` contains disallowed secret or control characters"
        ));
    }
    if let Some((_, rest)) = url.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.contains('@') {
            return Err(format!(
                "`{field}` must not contain embedded URL credentials/userinfo"
            ));
        }
    }
    Ok(())
}

fn map_contains_secret_literal(map: &BTreeMap<String, Value>) -> bool {
    for (k, v) in map {
        if value_contains_secret_literal(v) {
            return true;
        }
        // Detect literal secret assignments under non-reference key names (excluding declared
        // env-var/path reference fields like `api_key_env`, `custom_api_key_env`, `api_key_file`,
        // `secrets_dir`, `credentials_path`).
        let kl = k.to_ascii_lowercase();
        let is_declared_ref = matches!(
            kl.as_str(),
            "api_key_env"
                | "custom_api_key_env"
                | "api_key_file"
                | "secrets_dir"
                | "credentials_path"
                | "keys_dir"
                | "trust_list_path"
        );
        if !is_declared_ref
            && (kl.contains("secret")
                || kl.contains("token")
                || kl.contains("password")
                || kl.contains("api_key"))
            && v.as_str().is_some_and(|s| !s.trim().is_empty())
        {
            return true;
        }
    }
    false
}

fn value_contains_secret_literal(val: &Value) -> bool {
    match val {
        Value::String(s) => contains_secret_literal(s),
        Value::Array(items) => items.iter().any(value_contains_secret_literal),
        Value::Object(obj) => obj.iter().any(|(k, v)| {
            let kl = k.to_ascii_lowercase();
            let is_declared_ref = matches!(
                kl.as_str(),
                "api_key_env"
                    | "custom_api_key_env"
                    | "api_key_file"
                    | "secrets_dir"
                    | "credentials_path"
                    | "keys_dir"
                    | "trust_list_path"
            );
            value_contains_secret_literal(v)
                || (!is_declared_ref
                    && (kl.contains("secret")
                        || kl.contains("token")
                        || kl.contains("password")
                        || kl.contains("api_key"))
                    && v.as_str().is_some_and(|s| !s.trim().is_empty()))
        }),
        _ => false,
    }
}

fn path_has_legacy_dot_anvil_component(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(seg) => seg == LEGACY_ANVIL_STATE_DIRNAME,
        _ => false,
    })
}

fn config_mapping_status(target_exists: bool, replace_requested: bool) -> MappingStatus {
    if !target_exists {
        MappingStatus::Mapped
    } else if replace_requested {
        MappingStatus::ReplacePreview
    } else {
        MappingStatus::Conflict
    }
}

fn is_cli_only_config_key(key: &str) -> bool {
    matches!(
        key,
        "project_id"
            | "project_name"
            | "state_layout"
            | "default_lease_secs"
            | "max_claim_age_secs"
            | "default_heartbeat_secs"
            | "lease_warning_secs"
            | "worktree_isolation"
            | "merge_check"
            | "evidence_gate"
            | "max_command_timeout_secs"
            | "max_output_bytes"
            | "capture_evidence"
            | "fast_lane_complexity_max"
            | "fast_lane_blast_radius_max"
            | "review_tier_max_min"
            | "review_tier_light_risk_max"
            | "keys_dir"
            | "trust_list_path"
            | "credentials_path"
            | "secrets_dir"
            | "api_key_file"
            | "api_key_env"
            | "llm_base_url"
            | "worktree_setup_commands"
    )
}

fn is_web_only_config_key(key: &str) -> bool {
    matches!(
        key,
        "llm_provider"
            | "llm_model"
            | "llm_tier"
            | "llm_reasoning_effort"
            | "auto_expand"
            | "score_ceiling"
            | "default_actor"
            | "bedrock_region"
            | "bedrock_profile"
            | "custom_base_url"
            | "custom_api_key_env"
    )
}

fn load_web_workspaces_registry(
    collector: &mut PreviewCollector,
    home_dir: &Path,
    out: &mut Vec<HomeRegistryRecord>,
) {
    if !is_non_symlink_dir(&home_dir.join("web")) {
        return;
    }
    let path = home_dir.join("web").join("workspaces.json");
    if fs::symlink_metadata(&path).is_err() {
        return;
    }
    let raw = match read_regular_file_bounded(&path, MAX_WEB_JSON_BYTES) {
        Ok(b) => b,
        Err(msg) => {
            collector.push_unsupported(&path, "registry_unreadable", &msg);
            return;
        }
    };
    let doc: LegacyWebWorkspacesDoc = match serde_json::from_slice(&raw) {
        Ok(d) => d,
        Err(_) => {
            collector.push_unsupported(
                &path,
                "unsupported_registry_format",
                format!(
                    "malformed or unsupported web workspaces registry: {} (contents withheld)",
                    path.display()
                ),
            );
            return;
        }
    };
    if doc.schema_id != PINNED_WEB_WORKSPACES_SCHEMA_ID {
        collector.push_unsupported(
            &path,
            "unsupported_registry_schema",
            format!(
                "unsupported web workspaces schema_id `{}` in {} (expected `{PINNED_WEB_WORKSPACES_SCHEMA_ID}`)",
                redact_text(&doc.schema_id),
                path.display()
            ),
        );
        return;
    }
    for repo in doc.repositories.into_iter().take(MAX_INVENTORY_ENTRIES) {
        let root_path = PathBuf::from(&repo.root);
        if validate_cli_path_syntax(&root_path, "registered root").is_err()
            || !root_path.is_absolute()
        {
            collector.push_unsupported(
                &path,
                "invalid_registered_root",
                format!(
                    "ignoring invalid registered repository root in {}",
                    path.display()
                ),
            );
            continue;
        }
        out.push(HomeRegistryRecord {
            origin: "web_workspaces_v1",
            repo_root_raw: root_path,
            state_dir_hint: None,
            project_id: repo.project_id,
            label: repo.label,
        });
    }
}

fn load_web_config_registry(
    collector: &mut PreviewCollector,
    home_dir: &Path,
    out: &mut Vec<HomeRegistryRecord>,
) {
    if !is_non_symlink_dir(&home_dir.join("web")) {
        return;
    }
    let path = home_dir.join("web").join("config.json");
    if fs::symlink_metadata(&path).is_err() {
        return;
    }
    let raw = match read_regular_file_bounded(&path, MAX_WEB_JSON_BYTES) {
        Ok(b) => b,
        Err(msg) => {
            collector.push_unsupported(&path, "registry_unreadable", &msg);
            return;
        }
    };
    let doc: LegacyWebConfigDoc = match serde_json::from_slice(&raw) {
        Ok(d) => d,
        Err(_) => {
            // Already surfaced as MalformedConfig by `inspect_home_config_candidates`.
            return;
        }
    };
    if doc.schema_id != PINNED_WEB_CONFIG_SCHEMA_ID {
        return;
    }
    for repo in doc.repositories.into_iter().take(MAX_INVENTORY_ENTRIES) {
        let root_path = PathBuf::from(&repo.root);
        if validate_cli_path_syntax(&root_path, "registered root").is_err()
            || !root_path.is_absolute()
        {
            continue;
        }
        out.push(HomeRegistryRecord {
            origin: "web_config_v1",
            repo_root_raw: root_path,
            state_dir_hint: None,
            project_id: repo.project_id,
            label: repo.label,
        });
    }
}

fn load_serve_catalog_registry(home_dir: &Path, out: &mut Vec<HomeRegistryRecord>) {
    let path = home_dir.join("serve-catalog.json");
    if fs::symlink_metadata(&path).is_err() {
        return;
    }
    let raw = match read_regular_file_bounded(&path, MAX_SERVE_CATALOG_BYTES) {
        Ok(b) => b,
        Err(_) => return,
    };
    let doc: LegacyServeCatalogDoc = match serde_json::from_slice(&raw) {
        Ok(d) => d,
        Err(_) => return,
    };
    if !matches!(doc.schema_version, 1 | 2) {
        return;
    }
    for repo in doc.repositories.into_iter().take(MAX_INVENTORY_ENTRIES) {
        let root_path = PathBuf::from(&repo.repo_root);
        if validate_cli_path_syntax(&root_path, "catalog repo_root").is_err()
            || !root_path.is_absolute()
        {
            continue;
        }
        let state_hint = repo.state_dir.map(PathBuf::from).filter(|p| {
            validate_cli_path_syntax(p, "catalog state_dir").is_ok() && p.is_absolute()
        });
        out.push(HomeRegistryRecord {
            origin: "serve_catalog",
            repo_root_raw: root_path,
            state_dir_hint: state_hint,
            project_id: repo.project_id,
            label: repo.label,
        });
    }
}

enum HomeStateLookup {
    Found(PathBuf),
    Rejected(&'static str, PathBuf, String),
    Missing,
}

enum LocatedHomeState {
    Found(PathBuf),
    SymlinkRejected(PathBuf),
    Missing,
}

enum OptionalDirCheck {
    Dir,
    Missing,
    SymlinkOrNonDir,
}

fn check_optional_non_symlink_dir(path: &Path) -> OptionalDirCheck {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => OptionalDirCheck::Missing,
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => OptionalDirCheck::Dir,
        _ => OptionalDirCheck::SymlinkOrNonDir,
    }
}

fn validate_target_prds_dir_safe(st_dir: &Path) -> Result<(), String> {
    validate_no_symlink_ancestors(st_dir, "target state directory")?;
    match check_optional_non_symlink_dir(st_dir) {
        OptionalDirCheck::SymlinkOrNonDir => {
            return Err(format!(
                "refusing symlink or non-directory target state path: {}",
                st_dir.display()
            ));
        }
        OptionalDirCheck::Missing => return Ok(()),
        OptionalDirCheck::Dir => {}
    }
    let prds_dir = st_dir.join(MANAGED_PRDS_DIRNAME);
    if matches!(
        check_optional_non_symlink_dir(&prds_dir),
        OptionalDirCheck::SymlinkOrNonDir
    ) {
        return Err(format!(
            "refusing symlink or non-directory target managed prds directory: {}",
            prds_dir.display()
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn find_home_state_dir_for_record(
    home_dir: &Path,
    rec: &HomeRegistryRecord,
    mapped_root: &Path,
    canonical_repo: &Path,
    repo_exists_on_disk: bool,
    reverse_host_roots: &[PathBuf],
    disk_workspaces: &BTreeMap<String, PathBuf>,
    matched_disk_keys: &mut BTreeSet<String>,
) -> HomeStateLookup {
    // 1. Direct state_dir hint from serve-catalog.json: must be symlink-free AND strictly confined
    //    within `home_dir` or `canonical_repo` (never probe arbitrary out-of-scope filesystem paths!).
    if let Some(ref hint) = rec.state_dir_hint {
        if let Err(msg) = validate_no_symlink_ancestors(hint, "catalog state_dir") {
            return HomeStateLookup::Rejected("symlink_rejected", hint.clone(), msg);
        }
        match check_optional_non_symlink_dir(hint) {
            OptionalDirCheck::SymlinkOrNonDir => {
                return HomeStateLookup::Rejected(
                    "symlink_rejected",
                    hint.clone(),
                    format!(
                        "refusing symlinked or non-directory catalog `state_dir`: {}",
                        hint.display()
                    ),
                );
            }
            OptionalDirCheck::Dir => {
                let Ok(hint_canon) = fs::canonicalize(hint) else {
                    return HomeStateLookup::Rejected(
                        "out_of_scope_state_dir_hint",
                        hint.clone(),
                        format!(
                            "refusing unverifiable catalog `state_dir`: {}",
                            hint.display()
                        ),
                    );
                };
                let within_home = fs::canonicalize(home_dir)
                    .ok()
                    .is_some_and(|hc| hint_canon == hc || hint_canon.starts_with(&hc));
                let within_repo = repo_exists_on_disk
                    && fs::canonicalize(canonical_repo)
                        .ok()
                        .is_some_and(|rc| hint_canon == rc || hint_canon.starts_with(&rc));
                if !within_home && !within_repo {
                    return HomeStateLookup::Rejected(
                        "out_of_scope_state_dir_hint",
                        hint.clone(),
                        format!(
                            "refusing out-of-scope `serve-catalog.json` `state_dir` outside selected home/repo: {}",
                            hint.display()
                        ),
                    );
                }
                for (dir_name, ws_dir) in disk_workspaces {
                    if let LocatedHomeState::Found(st) = locate_state_dir_in_home_workspace(ws_dir)
                        && fs::canonicalize(&st).ok().as_ref() == Some(&hint_canon)
                    {
                        matched_disk_keys.insert(dir_name.clone());
                    }
                }
                return HomeStateLookup::Found(hint.clone());
            }
            OptionalDirCheck::Missing => {
                // Non-existent hint still cannot silently target outside scope if caller expects fallback;
                // fall through only when hint sits within the selected home or repo, otherwise reject.
                let lex_within_home = hint.starts_with(home_dir);
                let lex_within_repo = hint.starts_with(canonical_repo);
                if !lex_within_home && !lex_within_repo {
                    return HomeStateLookup::Rejected(
                        "out_of_scope_state_dir_hint",
                        hint.clone(),
                        format!(
                            "refusing out-of-scope `serve-catalog.json` `state_dir` outside selected home/repo: {}",
                            hint.display()
                        ),
                    );
                }
            }
        }
    }

    // 2. Match against candidate keys (Python key and Rust key for raw, mapped, canonical,
    //    and reverse-mapped host roots so host-mounted linked worktrees locate the host main workspace).
    let mut candidate_keys = BTreeSet::new();
    for root in [&rec.repo_root_raw, mapped_root, canonical_repo]
        .into_iter()
        .chain(reverse_host_roots.iter().map(PathBuf::as_path))
    {
        candidate_keys.insert(python_workspace_key_for_root(root));
        candidate_keys.insert(workspace_key_for_root(root));
    }

    for key in &candidate_keys {
        if let Some(ws_dir) = disk_workspaces.get(key) {
            match locate_state_dir_in_home_workspace(ws_dir) {
                LocatedHomeState::Found(st) => {
                    matched_disk_keys.insert(key.clone());
                    return HomeStateLookup::Found(st);
                }
                LocatedHomeState::SymlinkRejected(bad) => {
                    matched_disk_keys.insert(key.clone());
                    return HomeStateLookup::Rejected(
                        "symlink_rejected",
                        bad.clone(),
                        format!(
                            "refusing symlinked or non-directory workspace state path: {}",
                            bad.display()
                        ),
                    );
                }
                LocatedHomeState::Missing => {}
            }
        }
    }

    // 3. Match bare-name workspace directory ONLY when explicitly bound by `workspace-owner.json`.
    for (dir_name, ws_dir) in disk_workspaces {
        if let LocatedHomeState::Found(st) = locate_state_dir_in_home_workspace(ws_dir)
            && let OwnerMarkerOutcome::Valid(owner_root) = read_workspace_owner_marker(&st)
            && (owner_root == rec.repo_root_raw
                || owner_root == mapped_root
                || owner_root == canonical_repo)
        {
            matched_disk_keys.insert(dir_name.clone());
            return HomeStateLookup::Found(st);
        }
    }

    // 4. Fallback: project-local `.anvil` inside the mapped/canonical repo root.
    let local_legacy = canonical_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    match check_optional_non_symlink_dir(&local_legacy) {
        OptionalDirCheck::Dir => return HomeStateLookup::Found(local_legacy),
        OptionalDirCheck::SymlinkOrNonDir => {
            return HomeStateLookup::Rejected(
                "symlink_rejected",
                local_legacy.clone(),
                format!(
                    "refusing symlinked or non-directory project state path: {}",
                    local_legacy.display()
                ),
            );
        }
        OptionalDirCheck::Missing => {}
    }

    HomeStateLookup::Missing
}

fn locate_state_dir_in_home_workspace(ws_dir: &Path) -> LocatedHomeState {
    let legacy = ws_dir.join(LEGACY_ANVIL_STATE_DIRNAME);
    match check_optional_non_symlink_dir(&legacy) {
        OptionalDirCheck::Dir => return LocatedHomeState::Found(legacy),
        OptionalDirCheck::SymlinkOrNonDir => return LocatedHomeState::SymlinkRejected(legacy),
        OptionalDirCheck::Missing => {}
    }
    let rust = ws_dir.join(ANVIL_STATE_DIRNAME);
    match check_optional_non_symlink_dir(&rust) {
        OptionalDirCheck::Dir => return LocatedHomeState::Found(rust),
        OptionalDirCheck::SymlinkOrNonDir => return LocatedHomeState::SymlinkRejected(rust),
        OptionalDirCheck::Missing => {}
    }
    if has_any_direct_state_file(ws_dir) {
        return LocatedHomeState::Found(ws_dir.to_path_buf());
    }
    LocatedHomeState::Missing
}

/// Exact Python `_workspace_key(root)` algorithm (`anvil/cli/_helpers.py`) for correlating
/// legacy `~/.anvil/workspaces/<slug>-<hash8>/.anvil` entries without mutating them.
fn python_workspace_key_for_root(root: &Path) -> String {
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let slug: String = if name.is_empty() {
        "project".to_owned()
    } else {
        name.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect()
    };
    let slug = if slug.is_empty() {
        "project".to_owned()
    } else {
        slug
    };
    let digest = sha256_hex(root.to_string_lossy().as_bytes());
    let hash8 = digest.get(..8).unwrap_or("00000000");
    format!("{slug}-{hash8}")
}

enum OwnerMarkerOutcome {
    Valid(PathBuf),
    Missing,
    Invalid(String),
}

fn read_workspace_owner_marker(state_dir: &Path) -> OwnerMarkerOutcome {
    let marker_path = state_dir.join(WORKSPACE_OWNER_MARKER_FILENAME);
    match fs::symlink_metadata(&marker_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return OwnerMarkerOutcome::Missing;
        }
        Err(err) => return OwnerMarkerOutcome::Invalid(err.to_string()),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return OwnerMarkerOutcome::Invalid("symlink or non-regular file".to_owned());
            }
        }
    }

    let raw = match read_regular_file_bounded(&marker_path, MAX_OWNER_MARKER_BYTES) {
        Ok(b) => b,
        Err(msg) => return OwnerMarkerOutcome::Invalid(msg),
    };
    let parsed: LegacyWorkspaceOwnerMarker = match serde_json::from_slice(&raw) {
        Ok(p) => p,
        Err(_) => return OwnerMarkerOutcome::Invalid("malformed JSON".to_owned()),
    };
    if parsed.version != 1 {
        return OwnerMarkerOutcome::Invalid(format!("unsupported version {}", parsed.version));
    }
    let root = PathBuf::from(parsed.canonical_root.trim());
    if validate_cli_path_syntax(&root, "workspace-owner canonical_root").is_err()
        || !root.is_absolute()
    {
        return OwnerMarkerOutcome::Invalid("non-absolute or unsafe canonical_root".to_owned());
    }
    OwnerMarkerOutcome::Valid(root)
}

enum CandidateRepoIdentity {
    Resolved {
        canonical_repo: PathBuf,
        linked_worktree_alias: Option<PathBuf>,
        exists_on_disk: bool,
    },
    SymlinkRejected(String),
}

fn resolve_candidate_repo_identity(path: &Path) -> CandidateRepoIdentity {
    if let Err(msg) = validate_no_symlink_ancestors(path, "repository root") {
        return CandidateRepoIdentity::SymlinkRejected(msg);
    }
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return CandidateRepoIdentity::Resolved {
                canonical_repo: path.to_path_buf(),
                linked_worktree_alias: None,
                exists_on_disk: false,
            };
        }
        Err(err) => {
            return CandidateRepoIdentity::SymlinkRejected(format!(
                "unable to inspect repository root {}: {err}",
                path.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return CandidateRepoIdentity::SymlinkRejected(format!(
                    "refusing symlinked or non-directory repository root: {}",
                    path.display()
                ));
            }
        }
    }
    let Ok(checkout_canon) = fs::canonicalize(path) else {
        return CandidateRepoIdentity::Resolved {
            canonical_repo: path.to_path_buf(),
            linked_worktree_alias: None,
            exists_on_disk: false,
        };
    };
    let Ok(repo_canon) = canonicalize_repo_root(&checkout_canon) else {
        return CandidateRepoIdentity::Resolved {
            canonical_repo: checkout_canon,
            linked_worktree_alias: None,
            exists_on_disk: true,
        };
    };
    let linked_alias = (repo_canon != checkout_canon).then_some(checkout_canon);
    CandidateRepoIdentity::Resolved {
        canonical_repo: repo_canon,
        linked_worktree_alias: linked_alias,
        exists_on_disk: true,
    }
}

fn list_managed_prds_readonly(state_dir: &Path) -> Vec<String> {
    let mut prds = BTreeSet::new();

    // Legacy Python root `<state_dir>/prd.md` maps canonically to `PRD-default`.
    if is_regular_non_symlink_file(&state_dir.join("prd.md")) {
        prds.insert("PRD-default".to_owned());
    }

    let prds_dir = state_dir.join(MANAGED_PRDS_DIRNAME);
    if is_non_symlink_dir(&prds_dir)
        && let Ok(entries) = fs::read_dir(&prds_dir)
    {
        for entry in entries.flatten().take(MAX_PRDS_PER_PROJECT) {
            let p = entry.path();
            if is_regular_non_symlink_file(&p)
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            {
                let canonical = normalize_prd_input(stem)
                    .map(|id| id.as_str().to_owned())
                    .unwrap_or_else(|_| stem.to_owned());
                prds.insert(canonical);
            }
        }
    }

    prds.into_iter().collect()
}

fn record_sensitive_entries_in_dir(collector: &mut PreviewCollector, dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<(String, PathBuf)> = entries
        .flatten()
        .take(MAX_INVENTORY_ENTRIES)
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    names.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in names {
        if is_sensitive_filename(&name) {
            collector.excluded_sensitive.push(ExcludedSensitiveEntry {
                source_path: redact_text(&path.display().to_string()),
                reason: "sensitive_file_never_imported",
            });
        }
    }
}

fn is_sensitive_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "keys"
        || lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.contains("credential")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.starts_with("account")
        || lower.starts_with("auth")
        || lower.starts_with("session")
}

fn has_any_direct_state_file(dir: &Path) -> bool {
    for name in [
        STATE_DB_FILENAME,
        EVENTS_LOG_FILENAME,
        "anvil.db",
        "tasks.db",
    ] {
        if fs::symlink_metadata(dir.join(name)).is_ok() {
            return true;
        }
    }
    false
}

fn has_any_home_marker(dir: &Path) -> bool {
    let web_dir = dir.join("web");
    let has_safe_web_registry = is_non_symlink_dir(&web_dir)
        && (fs::symlink_metadata(web_dir.join("workspaces.json")).is_ok()
            || fs::symlink_metadata(web_dir.join("config.json")).is_ok());
    fs::symlink_metadata(dir.join("workspaces")).is_ok()
        || has_safe_web_registry
        || fs::symlink_metadata(dir.join("serve-catalog.json")).is_ok()
}

fn is_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn is_probable_home_dir(path: &Path) -> bool {
    is_non_symlink_dir(path)
        && has_any_home_marker(path)
        && !has_any_direct_state_file(path)
        && fs::symlink_metadata(path.join(".git")).is_err()
        && fs::symlink_metadata(path.join(LEGACY_ANVIL_STATE_DIRNAME)).is_err()
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("unable to inspect {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular file: {}",
            path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|err| format!("unable to open {} safely: {err}", path.display()))?;
    if !file
        .metadata()
        .map_err(|err| format!("unable to stat {}: {err}", path.display()))?
        .is_file()
    {
        return Err(format!("refusing non-regular file: {}", path.display()));
    }

    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| format!("unable to read {}: {err}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file {} exceeds maximum bounded size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

/// Read SQLite's 100-byte file header directly on an `O_NOFOLLOW | O_NONBLOCK` file descriptor
/// without opening SQLite or creating `-shm`/`-wal` sidecars.
fn read_sqlite_user_version_readonly(path: &Path) -> Result<Option<u32>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("unable to inspect {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular database file: {}",
            path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts
        .open(path)
        .map_err(|err| format!("unable to open database {}: {err}", path.display()))?;
    if !file
        .metadata()
        .map_err(|err| format!("unable to stat database {}: {err}", path.display()))?
        .is_file()
    {
        return Err(format!(
            "refusing non-regular database file: {}",
            path.display()
        ));
    }

    let mut header = [0u8; 100];
    let mut read_total = 0usize;
    while read_total < header.len() {
        let n = file
            .read(&mut header[read_total..])
            .map_err(|err| format!("unable to read database header {}: {err}", path.display()))?;
        if n == 0 {
            break;
        }
        read_total += n;
    }
    if read_total < 100 || &header[0..16] != b"SQLite format 3\0" {
        return Ok(None);
    }
    let version = u32::from_be_bytes([header[60], header[61], header[62], header[63]]);
    Ok(Some(version))
}

fn parse_map_path_rules(raw_rules: &[String]) -> Result<Vec<PathMappingRule>, CliError> {
    let mut rules = Vec::with_capacity(raw_rules.len());
    let mut seen_from = BTreeSet::new();

    for raw in raw_rules {
        let Some((from_str, to_str)) = raw.split_once('=') else {
            return Err(CliError::InvalidInput(format!(
                "invalid `--map-path` entry `{}`; expected `FROM=TO` with absolute paths",
                redact_text(raw)
            )));
        };
        let from_trimmed = from_str.trim();
        let to_trimmed = to_str.trim();
        let from_path = PathBuf::from(from_trimmed);
        let to_path = PathBuf::from(to_trimmed);

        validate_cli_path_syntax(&from_path, "--map-path FROM")?;
        validate_cli_path_syntax(&to_path, "--map-path TO")?;
        if !from_path.is_absolute() || !to_path.is_absolute() {
            return Err(CliError::InvalidInput(format!(
                "invalid `--map-path` entry `{}`; both FROM and TO must be absolute paths",
                redact_text(raw)
            )));
        }

        let norm_from = strip_trailing_separators(&from_path);
        let norm_to = strip_trailing_separators(&to_path);
        if !seen_from.insert(norm_from.clone()) {
            return Err(CliError::InvalidInput(format!(
                "duplicate `--map-path` prefix `{}` (ambiguous path mapping)",
                norm_from.display()
            )));
        }
        rules.push(PathMappingRule {
            from: norm_from,
            to: norm_to,
        });
    }

    // Apply most-specific (longest) prefix first.
    rules.sort_by(|a, b| {
        b.from
            .components()
            .count()
            .cmp(&a.from.components().count())
            .then_with(|| b.from.as_os_str().len().cmp(&a.from.as_os_str().len()))
    });
    Ok(rules)
}

fn strip_trailing_separators(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        out.push(comp.as_os_str());
    }
    out
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn validate_cli_path_syntax(path: &Path, label: &str) -> Result<(), CliError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(CliError::InvalidInput(format!("{label} cannot be empty")));
    }
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(CliError::InvalidInput(format!(
            "{label} cannot contain control or bidi characters"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CliError::InvalidInput(format!(
            "{label} cannot contain `..` traversal segments: {}",
            redact_text(&path.display().to_string())
        )));
    }
    Ok(())
}

fn validate_no_symlink_ancestors(path: &Path, label: &str) -> Result<(), String> {
    let mut cursor = path.parent();
    while let Some(ancestor) = cursor {
        let is_root = ancestor.parent().is_none();
        let is_top_level_os_dir = ancestor.parent().is_some_and(|p| p.parent().is_none());
        if !is_root && !is_top_level_os_dir {
            match fs::symlink_metadata(ancestor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(format!(
                            "refusing symlink or non-directory ancestor for {label}: {}",
                            ancestor.display()
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!(
                        "unable to inspect ancestor for {label} ({}): {err}",
                        ancestor.display()
                    ));
                }
            }
        }
        cursor = ancestor.parent();
    }
    Ok(())
}

fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    let cleaned = strip_trailing_separators(path);
    if let Ok(canon) = fs::canonicalize(&cleaned) {
        return canon;
    }
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = cleaned.as_path();
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            missing_tail.push(name.to_os_string());
        }
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut out = canon_parent;
            for seg in missing_tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        cursor = parent;
    }
    cleaned
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let ca = canonicalize_existing_prefix(a);
    let cb = canonicalize_existing_prefix(b);
    ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca)
}

fn trim_ascii_ws(line: &[u8]) -> &[u8] {
    let start = line
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r'))
        .unwrap_or(line.len());
    let end = line
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t' | b'\r'))
        .map_or(start, |idx| idx + 1);
    &line[start..end]
}

fn bound_redacted(raw: &str) -> String {
    let redacted = redact_text(raw);
    if redacted.len() <= MAX_DIAGNOSTIC_MSG_BYTES {
        return redacted;
    }
    let mut end = MAX_DIAGNOSTIC_MSG_BYTES;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &redacted[..end])
}
