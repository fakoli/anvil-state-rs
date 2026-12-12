//! Explicit one-way import inventory and read-only preview (`anvil-rs import --source`, `v0.4 R008`, `R009`, `T007`).
//!
//! Safety & isolation invariants:
//! - **Preview by default with zero writes:** Preview mode never creates directories, opens SQLite
//!   connections (zero `-shm`/`-wal` side effects), modifies legacy sources, or mutates Rust targets.
//! - **Application fail-closed in T007:** Passing `--apply` exits non-zero before touching the
//!   filesystem until staged conversion (`T017`–`T020`) is enabled.
//! - **Explicit source scope only:** Only explicitly selected `--source` paths and registered entries
//!   inside a selected home (`web/workspaces.json`, `web/config.json`, `serve-catalog.json`,
//!   `workspaces/<entry>`) are inspected; unrelated directories are never scanned.
//! - **Zero configuration content disclosure:** Configuration files (`config.yaml`, `web-settings.yaml`,
//!   `web/config.json`, `serve-catalog.json`) are classified by pinned schema only; raw contents,
//!   parsed values, and secrets are never printed or returned in JSON. Sensitive files (`keys/`,
//!   `.env*`, `*.pem`) are recorded as excluded without reading them.
//! - **Canonical linked-worktree deduplication:** Multiple checkouts or linked Git worktrees of the
//!   same repository collapse into a single canonical project entry.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use anvil_core::{
    ConfigLayer, Event, MAX_CONFIG_BYTES, MAX_PRD_BYTES, StateLayout, contains_secret_literal,
    parse_bounded_yaml_default, parse_prd, redact_json_value, redact_text, sha256_hex,
};
use anvil_server::settings::StoredGlobalSettings;
use anvil_store::{
    ANVIL_RS_HOME_ENV, ANVIL_STATE_DIRNAME, EVENTS_LOG_FILENAME, LEGACY_ANVIL_STATE_DIRNAME,
    MANAGED_PRDS_DIRNAME, SCHEMA_VERSION, SNAPSHOT_DB_FILENAME, SNAPSHOT_EVENTS_FILENAME,
    SNAPSHOT_MANIFEST_FILENAME, SNAPSHOT_MANIFEST_SCHEMA_VERSION, STATE_DB_FILENAME,
    canonicalize_repo_root, resolve_rust_home_dir_from_env, resolve_workspace_paths_in_rust_home,
    validate_direct_rust_state_dir, workspace_key_for_root,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::commands::{CommandOutput, LayoutArg};
use crate::workspace::{CliError, GlobalOpts, normalize_prd_input, resolve_cli_rust_home_dir};

/// Pinned supported Python Anvil SQLite `PRAGMA user_version` (`anvil 0.6.38`).
pub const PINNED_PYTHON_SCHEMA_VERSION: u32 = 28;
/// Pinned Python Web workspaces registry `schema_id`.
pub const PINNED_WEB_WORKSPACES_SCHEMA_ID: &str = "anvil.web.workspaces.v1";
/// Pinned Python Web config `schema_id`.
pub const PINNED_WEB_CONFIG_SCHEMA_ID: &str = "anvil.web.config.v1";
/// Pinned legacy workspace-owner marker filename.
pub const WORKSPACE_OWNER_MARKER_FILENAME: &str = "workspace-owner.json";

const MAX_OWNER_MARKER_BYTES: usize = 4 * 1024;
const MAX_WEB_JSON_BYTES: usize = 64 * 1024;
const MAX_SERVE_CATALOG_BYTES: usize = 1024 * 1024;
const MAX_EVENT_LINE_PROBE_BYTES: usize = 64 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_INVENTORY_ENTRIES: usize = 512;
const MAX_PRDS_PER_PROJECT: usize = 256;
const MAX_DIAGNOSTICS: usize = 128;
const MAX_DIAGNOSTIC_MSG_BYTES: usize = 512;

/// Long help text documenting selection, mapping, apply, and replacement for `anvil-rs import --help`.
pub const IMPORT_LONG_ABOUT: &str = "Explicit one-way importer from legacy `.anvil` homes, project-local `.anvil` states, native Rust snapshot backups, or standalone PRD Markdown files into isolated Rust `.anvil-rs` state.\n\n\
SELECTION:\n\
  Pass one or more `--source <PATH>` targets (legacy home directory such as `~/.anvil` or `/host-anvil`, repository root, direct `.anvil` state directory, snapshot backup directory, or standalone `.md` PRD file). Use `--project <FILTER>` to narrow a home inventory to selected workspace keys, project IDs, or repository paths, and `--prd <ID>` to scope PRDs. Unrelated directories are never scanned.\n\n\
MAPPING:\n\
  Use `--map-path <FROM=TO>` to remap host repository path prefixes recorded in a legacy home (for example `/host/repos=/workspaces`) onto mounted paths, `--target-root <DIR>` for standalone PRDs or unmapped state directories, and `--layout <home|local>` to target `$ANVIL_RS_HOME/workspaces/<key>/.anvil-rs` or `<repo>/.anvil-rs`. Linked Git worktrees collapse into their canonical main repository project.\n\n\
APPLY & REPLACEMENT:\n\
  Preview is the default and writes zero files to source or destination paths. Pass `--apply` to activate staged conversion (disabled until staged conversion lands). Existing Rust destinations are refused by default; pass `--replace` to preview replacement impact or request recoverable backed-up replacement together with `--apply`.";

/// Explicit one-way importer CLI arguments (`anvil-rs import --source ...`).
#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Explicit source path(s) to inventory/preview: legacy home dir (e.g. `~/.anvil` or `/host-anvil`),
    /// repository root, direct `.anvil` state dir, native snapshot backup dir, or standalone PRD `.md` file.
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

    /// Explicitly apply staged import into isolated Rust state (preview is default; disabled until staged conversion lands).
    #[arg(long)]
    pub apply: bool,

    /// Explicitly preview or request recoverable replacement of an existing Rust destination (never overwrites without `--replace --apply`).
    #[arg(long)]
    pub replace: bool,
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
    StandalonePrd,
    Missing,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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
struct TargetConflictInfo {
    kind: &'static str,
    replace_requested: bool,
    existing_entries: Vec<String>,
    existing_prds: Vec<String>,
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

#[derive(Debug, Deserialize)]
struct LegacyWebConfigDoc {
    schema_id: String,
    #[serde(default)]
    repositories: Vec<LegacyWebWorkspaceEntry>,
}

#[derive(Debug, Deserialize)]
struct LegacyServeCatalogDoc {
    schema_version: u32,
    #[serde(default)]
    repositories: Vec<LegacyServeCatalogEntry>,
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
}

#[derive(Debug, Deserialize)]
struct BackupManifestProbe {
    manifest_version: u32,
    schema_version: u32,
}

struct PreviewCollector {
    layout: StateLayout,
    rust_home: Option<PathBuf>,
    direct_state_dir: Option<PathBuf>,
    target_root: Option<PathBuf>,
    prd_filter: Option<String>,
    project_filters: Vec<String>,
    map_rules: Vec<PathMappingRule>,
    replace_requested: bool,
    sources: Vec<SourceInspectionEntry>,
    /// Keyed by canonical grouping identity (`repo:<canon>` or `unmapped:<path>`).
    projects: BTreeMap<String, ProjectMappingEntry>,
    standalone_prds: Vec<StandalonePrdMappingEntry>,
    configs: Vec<ConfigInventoryEntry>,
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

/// Dispatch `anvil-rs import --source ...` (read-only preview by default; `--apply` disabled in T007).
pub fn handle_import(args: ImportArgs, global: &GlobalOpts) -> Result<CommandOutput, CliError> {
    // 1. Validate `--apply` fail-closed immediately before inspecting or touching any path.
    if args.apply {
        return Err(CliError::InvalidInput(
            "import `--apply` is currently disabled until staged conversion (T017-T020) is available; re-run without `--apply` for read-only inventory and preview".to_owned(),
        ));
    }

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
        replace_requested: args.replace,
        sources: Vec::new(),
        projects: BTreeMap::new(),
        standalone_prds: Vec::new(),
        configs: Vec::new(),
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
        collector.push_diagnostic(
            DiagnosticSeverity::Error,
            "ambiguous_direct_state_dir",
            None,
            Some(&direct_target),
            "multiple projects were inventoried while a single global `--state-dir` was set; omit `--state-dir` or select one project via `--project`",
        );
    }

    let projects_vec: Vec<ProjectMappingEntry> = collector.projects.into_values().collect();
    let mapped_projects = projects_vec
        .iter()
        .filter(|p| {
            matches!(
                p.status,
                MappingStatus::Mapped | MappingStatus::ReplacePreview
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
                MappingStatus::Mapped | MappingStatus::ReplacePreview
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
        "excluded_sensitive_count": collector.excluded_sensitive.len(),
        "unsupported_count": unsupported_count,
        "ambiguous_count": ambiguous_count,
        "missing_count": collector.missing_items.len(),
        "blocking_diagnostics_count": blocking_diagnostics_count,
        "diagnostics_truncated": collector.diagnostics_truncated,
    });

    let data = redact_json_value(&json!({
        "mode": "preview",
        "apply_enabled": false,
        "replace_requested": collector.replace_requested,
        "wrote_any_files": false,
        "layout": collector.layout,
        "rust_home": collector.rust_home.as_ref().map(|p| p.display().to_string()),
        "direct_state_dir": collector.direct_state_dir.as_ref().map(|p| p.display().to_string()),
        "pinned_formats": [
            "python_anvil_v28",
            "rust_v2_state",
            "rust_snapshot_backup_v1",
            "standalone_prd_markdown_v1"
        ],
        "sources": collector.sources,
        "projects": projects_vec,
        "standalone_prds": collector.standalone_prds,
        "configs": collector.configs,
        "excluded_sensitive": collector.excluded_sensitive,
        "unsupported_items": collector.unsupported_items,
        "missing_items": collector.missing_items,
        "diagnostics": collector.diagnostics,
        "summary": summary,
    }));

    let text = format!(
        "Import preview (read-only, wrote 0 files, --apply disabled): {} source(s), {} project(s) ({} mapped, {} conflict(s), {} deduplicated worktree(s)), {} standalone PRD(s), {} config item(s), {} unsupported, {} ambiguous, {} missing, {} blocking diagnostic(s)",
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
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::Unsupported,
            status: "excluded",
            detail: Some("sensitive credential/key file excluded".to_owned()),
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

    let is_markdown = file_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));

    if !is_markdown {
        collector.sources.push(SourceInspectionEntry {
            source_path: source_str,
            source_kind: SourceKind::Unsupported,
            status: "unsupported",
            detail: Some("unsupported file format (expected standalone `.md` PRD)".to_owned()),
        });
        collector.push_unsupported(
            file_path,
            "unsupported_source_format",
            format!(
                "unsupported file source {} (only standalone `.md` PRD files are supported as file sources)",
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
    let (target_managed_prd_path, target_exists, conflict, status) = match target_state_dir {
        Ok(ref st_dir) => {
            if let Err(msg) = validate_target_prds_dir_safe(st_dir) {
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
                    let conflict_info = TargetConflictInfo {
                        kind: "target_prd_already_exists",
                        replace_requested: collector.replace_requested,
                        existing_entries: vec![format!("{MANAGED_PRDS_DIRNAME}/{prd_id_raw}.md")],
                        existing_prds: vec![prd_id_raw.clone()],
                        remediation: if collector.replace_requested {
                            "replacement previewed; explicit `--replace --apply` will back up existing target before replacing once apply is enabled".to_owned()
                        } else {
                            "existing Rust managed PRD would be overwritten; pass `--replace` to preview replacement or choose another `--prd` ID".to_owned()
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

    collector.sources.push(SourceInspectionEntry {
        source_path: source_str.clone(),
        source_kind: SourceKind::StandalonePrd,
        status: "inspected",
        detail: Some("pinned standalone PRD Markdown".to_owned()),
    });

    collector.standalone_prds.push(StandalonePrdMappingEntry {
        source_path: source_str,
        prd_id: prd_id_raw,
        title: Some(redact_text(&parsed.title)),
        requirement_count: parsed.requirements.len(),
        task_count: parsed.tasks.len(),
        source_sha256: Some(sha256_hex(&raw_bytes)),
        detected_format: PinnedFormat::StandalonePrdMarkdownV1,
        target_state_dir: target_state_dir.ok().map(|p| p.display().to_string()),
        target_managed_prd_path,
        target_exists,
        conflict,
        status,
    });
}

fn inspect_home_source(collector: &mut PreviewCollector, home_dir: &Path) {
    // 1. Record excluded sensitive entries under the selected home without reading them.
    record_sensitive_entries_in_dir(collector, home_dir);

    // 2. Inventory home-level config candidates (classification only, NEVER display contents!).
    inspect_home_config_candidates(collector, home_dir);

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
        inspect_project_config_candidate(collector, st, &canonical_repo);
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
        inspect_project_config_candidate(collector, state_dir, &canonical_repo);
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

    collector.projects.insert(
        group_key.clone(),
        ProjectMappingEntry {
            project_key: target_workspace_key
                .clone()
                .unwrap_or_else(|| group_key.clone()),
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

            let has_state = existing_entries.iter().any(|name| {
                matches!(
                    name.as_str(),
                    EVENTS_LOG_FILENAME | STATE_DB_FILENAME | MANAGED_PRDS_DIRNAME | "config.yaml"
                )
            }) || !existing_prds.is_empty();

            if !has_state {
                return (false, None, None);
            }

            let remediation = if replace_requested {
                "replacement previewed; `--replace --apply` will back up existing Rust destination before replacing once staged apply is enabled".to_owned()
            } else {
                "destination Rust workspace already exists and is protected by default; pass `--replace` to preview recoverable replacement".to_owned()
            };

            (
                true,
                Some(TargetConflictInfo {
                    kind: "target_already_exists",
                    replace_requested,
                    existing_entries,
                    existing_prds,
                    remediation,
                }),
                None,
            )
        }
    }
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
    canonical_repo_root: &Path,
) {
    let cfg_path = source_state_dir.join("config.yaml");
    if fs::symlink_metadata(&cfg_path).is_ok() {
        classify_config_file(collector, &cfg_path, "project", Some(canonical_repo_root));
    }
}

/// Classify a configuration file by pinned schema ONLY.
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
    let max_bytes = if file_name == "serve-catalog.json" {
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
            collector.push_unsupported(path, "config_unreadable", &msg);
            return;
        }
    };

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
        collector.push_unsupported(path, "malformed_config", &msg);
        return;
    };

    let has_secret_indicator = contains_secret_literal(raw_text);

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
                    contains_secret_indicator: has_secret_indicator,
                    contents_displayed: false,
                    status: MappingStatus::Unsupported,
                    note: Some("malformed JSON (contents withheld)".to_owned()),
                });
                collector.push_unsupported(path, "malformed_config", &msg);
                return;
            }
        };

        let (classification, target_path, status, note) =
            if parsed_val.get("schema_id").and_then(Value::as_str)
                == Some(PINNED_WEB_CONFIG_SCHEMA_ID)
            {
                let tgt = collector
                    .rust_home
                    .as_ref()
                    .map(|rh| rh.join("serve-catalog.json"));
                let exists = tgt
                    .as_ref()
                    .is_some_and(|p| fs::symlink_metadata(p).is_ok());
                let st = config_mapping_status(exists, collector.replace_requested);
                (
                    ConfigClassification::LegacyWebConfigJsonV1,
                    tgt,
                    st,
                    Some("pinned legacy web config v1 (contents withheld)".to_owned()),
                )
            } else if file_name == "serve-catalog.json"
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
                    .map(|rh| rh.join("serve-catalog.json"));
                let exists = tgt
                    .as_ref()
                    .is_some_and(|p| fs::symlink_metadata(p).is_ok());
                let st = config_mapping_status(exists, collector.replace_requested);
                (
                    cls,
                    tgt,
                    st,
                    Some("pinned Rust serve catalog (contents withheld)".to_owned()),
                )
            } else {
                let msg = format!(
                    "unsupported JSON configuration schema in {} (contents withheld)",
                    path.display()
                );
                collector.push_unsupported(path, "unsupported_config_format", &msg);
                (
                    ConfigClassification::UnsupportedConfigFormat,
                    None,
                    MappingStatus::Unsupported,
                    Some("unsupported JSON config schema (contents withheld)".to_owned()),
                )
            };

        let target_exists = target_path
            .as_ref()
            .is_some_and(|p| fs::symlink_metadata(p).is_ok());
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
                contains_secret_indicator: has_secret_indicator,
                contents_displayed: false,
                status: MappingStatus::Unsupported,
                note: Some("malformed YAML (contents withheld)".to_owned()),
            });
            collector.push_unsupported(path, "malformed_config", &msg);
            return;
        }
    };

    let cli_ok = parse_bounded_yaml_default::<ConfigLayer>(raw_text).is_ok();
    let web_ok = parse_bounded_yaml_default::<StoredGlobalSettings>(raw_text).is_ok();
    let is_web_filename = file_name == "web-settings.yaml";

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
            .map(|rh| rh.join("web-settings.yaml")),
        _ => None,
    };

    let target_exists = target_path
        .as_ref()
        .is_some_and(|p| fs::symlink_metadata(p).is_ok());

    let (status, note) = match classification {
        ConfigClassification::RustCliConfigYaml | ConfigClassification::RustWebSettingsYaml => {
            let st = config_mapping_status(target_exists, collector.replace_requested);
            (
                st,
                Some("pinned YAML schema (contents withheld)".to_owned()),
            )
        }
        ConfigClassification::AmbiguousConfigYaml => {
            let msg = format!(
                "ambiguous YAML config schema in {} (matches both CLI and Web schemas; contents withheld)",
                path.display()
            );
            collector.push_ambiguous(path, "ambiguous_config_schema", &msg);
            (
                MappingStatus::Ambiguous,
                Some("ambiguous CLI/Web YAML schema (contents withheld)".to_owned()),
            )
        }
        ConfigClassification::AmbiguousMixedConfigYaml => {
            let msg = format!(
                "ambiguous mixed CLI + Web settings keys in {} (contents withheld)",
                path.display()
            );
            collector.push_ambiguous(path, "ambiguous_mixed_config", &msg);
            (
                MappingStatus::Ambiguous,
                Some("mixed CLI and Web keys (contents withheld)".to_owned()),
            )
        }
        _ => {
            let msg = format!(
                "unsupported YAML configuration schema in {} (contents withheld)",
                path.display()
            );
            collector.push_unsupported(path, "unsupported_config_format", &msg);
            (
                MappingStatus::Unsupported,
                Some("unsupported YAML schema (contents withheld)".to_owned()),
            )
        }
    };

    if has_secret_indicator {
        collector.push_diagnostic(
            DiagnosticSeverity::Warning,
            "config_secret_indicator_detected",
            Some(path),
            target_path.as_deref(),
            format!(
                "configuration file {} contains a secret-like literal; secret values are withheld and will not be copied",
                path.display()
            ),
        );
    }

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
            | "keys_dir"
    )
}

fn is_web_only_config_key(key: &str) -> bool {
    matches!(
        key,
        "llm_provider"
            | "llm_allow_api"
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

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let ca = fs::canonicalize(a).unwrap_or_else(|_| strip_trailing_separators(a));
    let cb = fs::canonicalize(b).unwrap_or_else(|_| strip_trailing_separators(b));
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
