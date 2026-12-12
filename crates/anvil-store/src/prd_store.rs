//! Multi-PRD revision lineage, canonical repo-hash HOME workspaces, atomic `--file`
//! managed PRD source sync, and lossless unbounded evidence capture attempts (`R007`, `R011`, `T008`).
//!
//! Architectural invariants:
//! - **Zero Markdown parsing inside `anvil-store` (`R012`):** callers parse PRDs via
//!   `anvil_core::parse_prd` and supply pre-computed [`ParsedPrdSyncMetadata`] so both
//!   live commits and `replay_from_empty()` operate solely on canonical event payloads.
//! - **Canonical repo-hash HOME workspaces (`R011`, `v0.4 R002`):** two clones with identical
//!   directory basenames hash distinct canonical roots into
//!   `$ANVIL_RS_HOME/workspaces/<slug>-<hash8>/.anvil-rs/` (default `~/.anvil-rs/workspaces/...`)
//!   with zero state collision and complete isolation from legacy `.anvil/`, while linked git
//!   worktrees of the same clone resolve to their shared repository workspace.
//! - **Exact 4-tuple approval lineage:** `(revision, source_sha256, material_sha256, content_event_id)`
//!   is persisted across `prds` and `prd_revisions`; revisions demote approval to `draft` and
//!   supersede changed/removed requirements non-destructively without deleting historical rows
//!   or revoking active claims.
//! - **Lossless evidence attempts (`R007`):** every passing and failing evidence capture
//!   attempt is retained with exact `duration_ms` and zero truncation cap.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anvil_core::prd_parser::PrdRichContext;
use anvil_core::{
    ActorId, ClaimId, ClaimStatus, Event, EventId, EventPayload, EvidenceAttemptRecordedData,
    MAX_PRD_BYTES, MAX_TITLE_BYTES, ParsedPrd, PrdEntity, PrdId, PrdParsedData,
    PrdRequirementRecord, PrdRevisedData, PrdStatus, ProofId, StateLayout, TaskId, Timestamp,
    TransitionError, normalize_conflict_path, redact_text, revise_prd, sha256_hex,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::projection;
use crate::schema::{SCHEMA_V2_DDL, SCHEMA_VERSION};
use crate::snapshot::{
    ActiveClaimBlocker, ActiveClaimBlockerKind, EvidenceAttemptView, PrdRequirementStatus,
    PrdRequirementView, PrdRevisionView, PrdView, TaskView,
};
use crate::store::{
    AuditKind, AuditRecord, EVENTS_LOG_FILENAME, RegularOpenMode, STATE_DB_FILENAME,
    STATE_LOCK_FILENAME, Store, ensure_real_directory, inspect_regular_file, open_regular_file,
    open_store_db, read_and_verify_event_log, sync_dir,
};

/// Subdirectory inside a state directory holding atomically synced managed PRD source files.
pub const MANAGED_PRDS_DIRNAME: &str = "prds";
/// Default isolated Rust state directory name nested inside a Rust workspace or local repository root.
pub const ANVIL_STATE_DIRNAME: &str = ".anvil-rs";
/// Legacy Anvil state directory name (never silently opened or mutated by Rust commands).
pub const LEGACY_ANVIL_STATE_DIRNAME: &str = ".anvil";
/// Environment variable selecting the isolated Rust home root (defaults to `$HOME/.anvil-rs`).
pub const ANVIL_RS_HOME_ENV: &str = "ANVIL_RS_HOME";
/// Maximum byte length of the sanitized directory-basename slug in a workspace key.
pub const MAX_WORKSPACE_SLUG_BYTES: usize = 48;

const MAX_GITDIR_POINTER_BYTES: usize = 4 * 1024;
const MAX_DIRECT_STATE_PROBE_LINE_BYTES: usize = 64 * 1024;
const MAX_REQUIREMENT_ID_BYTES: usize = 64;
const MAX_REQUIREMENT_TEXT_BYTES: usize = 16 * 1024;
const MAX_COMMAND_BYTES: usize = 65_536;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Resolved workspace and state paths for a repository checkout under [`StateLayout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePaths {
    /// Canonical repository root path (resolving symlinks and linked git worktree pointers).
    pub canonical_repo_root: PathBuf,
    /// Deterministic workspace key (`<sanitized-basename>-<hash8>`).
    pub workspace_key: String,
    /// Workspace root directory (`<rust_home>/workspaces/<key>` for `Home`, or `canonical_repo_root` for `Local`).
    pub workspace_dir: PathBuf,
    /// Authoritative `.anvil-rs` state directory holding `events.jsonl`, `state.db`, `state.lock`, and `prds/`.
    pub state_dir: PathBuf,
    /// Directory inside `state_dir` holding atomically synced managed PRD Markdown files.
    pub managed_prds_dir: PathBuf,
}

impl WorkspacePaths {
    /// Return the managed PRD source file path for `prd_id` (`<state_dir>/prds/<prd_id>.md`).
    #[must_use]
    pub fn managed_prd_path(&self, prd_id: &PrdId) -> PathBuf {
        self.managed_prds_dir
            .join(format!("{}.md", prd_id.as_str()))
    }
}

/// Resolve the canonical repository root for `repo_path`.
///
/// - Resolves filesystem symlinks via `fs::canonicalize` and verifies `is_dir()`.
/// - If `<canonical>/.git` is a linked worktree pointer file (`gitdir: ...`), resolves
///   to the main repository root so linked worktrees of the same clone share one workspace
///   while independent clones with identical basenames map to distinct canonical roots.
pub fn canonicalize_repo_root(repo_path: impl AsRef<Path>) -> Result<PathBuf, StoreError> {
    let raw = repo_path.as_ref();
    if raw.as_os_str().is_empty() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "repository path cannot be empty",
        )));
    }
    let canonical = fs::canonicalize(raw)?;
    if !canonical.is_dir() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("repository path is not a directory: {}", raw.display()),
        )));
    }

    if let Some(main_root) = resolve_linked_worktree_main_root(&canonical) {
        return Ok(main_root);
    }
    Ok(canonical)
}

fn resolve_linked_worktree_main_root(canonical_checkout: &Path) -> Option<PathBuf> {
    let dot_git = canonical_checkout.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }

    let raw = read_bounded_small_text(&dot_git, MAX_GITDIR_POINTER_BYTES)?;
    let first_line = raw.lines().next()?.trim();
    let target_raw = first_line.strip_prefix("gitdir:")?.trim();
    if target_raw.is_empty() {
        return None;
    }

    let target_path = Path::new(target_raw);
    let gitdir_abs = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        canonical_checkout.join(target_path)
    };
    let canonical_gitdir = fs::canonicalize(&gitdir_abs).ok()?;
    if !canonical_gitdir.is_dir() {
        return None;
    }

    // Standard git linked worktree metadata exposes `<gitdir>/commondir` (typically `../..`).
    let commondir_file = canonical_gitdir.join("commondir");
    let common_git_dir = if let Some(rel_common) =
        read_bounded_small_text(&commondir_file, MAX_GITDIR_POINTER_BYTES)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    {
        let p = Path::new(&rel_common);
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else {
            canonical_gitdir.join(p)
        };
        fs::canonicalize(joined).ok()?
    } else {
        // Fallback: `<common_git_dir>/worktrees/<name>` -> grandparent.
        let parent = canonical_gitdir.parent()?;
        if parent.file_name().and_then(|n| n.to_str()) != Some("worktrees") {
            return None;
        }
        parent.parent()?.to_path_buf()
    };

    if common_git_dir.file_name().and_then(|n| n.to_str()) != Some(".git") {
        return None;
    }
    let main_root = fs::canonicalize(common_git_dir.parent()?).ok()?;
    main_root.is_dir().then_some(main_root)
}

fn read_bounded_small_text(path: &Path, max_bytes: usize) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Compute the deterministic `<sanitized-basename>-<hash8>` workspace key for a canonical root.
#[must_use]
pub fn workspace_key_for_root(canonical_root: &Path) -> String {
    let basename = canonical_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let slug = sanitize_workspace_slug(&basename);

    let normalized_path = canonical_root.to_string_lossy().replace('\\', "/");
    let digest = sha256_hex(normalized_path.as_bytes());
    let hash8 = digest.get(..8).unwrap_or("00000000");
    format!("{slug}-{hash8}")
}

fn sanitize_workspace_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        if out.len() >= MAX_WORKSPACE_SLUG_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "workspace".to_owned()
    } else {
        out
    }
}

fn invalid_path_input(msg: impl Into<String>) -> StoreError {
    StoreError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        msg.into(),
    ))
}

fn path_has_legacy_dot_anvil_component(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(seg) => seg == LEGACY_ANVIL_STATE_DIRNAME,
        _ => false,
    })
}

fn path_has_dot_git_component(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(seg) => seg == ".git",
        _ => false,
    })
}

fn validate_path_syntax(path: &Path, label: &str) -> Result<(), StoreError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(invalid_path_input(format!("{label} cannot be empty")));
    }
    if raw.chars().any(char::is_control) {
        return Err(invalid_path_input(format!(
            "{label} cannot contain control characters"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid_path_input(format!(
            "{label} cannot contain '..' traversal segments: {}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_directory_target_no_symlinks(
    path: &Path,
    label: &str,
    reject_canonical_legacy: bool,
) -> Result<(), StoreError> {
    let (path_existed, nearest_existing) = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(invalid_path_input(format!(
                    "refusing symlink or non-directory {label}: {}",
                    path.display()
                )));
            }
            (true, Some(path.to_path_buf()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut cursor = path.parent();
            let mut found = None;
            while let Some(ancestor) = cursor {
                match fs::symlink_metadata(ancestor) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(invalid_path_input(format!(
                                "refusing symlink or non-directory ancestor for {label}: {}",
                                ancestor.display()
                            )));
                        }
                        found = Some(ancestor.to_path_buf());
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        cursor = ancestor.parent();
                    }
                    Err(err) => return Err(StoreError::Io(err)),
                }
            }
            (false, found)
        }
        Err(err) => return Err(StoreError::Io(err)),
    };

    if let Some(existing) = nearest_existing {
        // Walk ancestors of the nearest existing directory to reject symlinked parents
        // (skipping direct children of `/` such as macOS `/tmp` -> `/private/tmp` and `/var`).
        let mut parent_cursor = existing.parent();
        while let Some(ancestor) = parent_cursor {
            let is_top_level_os_dir = ancestor.parent().is_some_and(is_filesystem_root);
            if !is_filesystem_root(ancestor) && !is_top_level_os_dir {
                let meta = fs::symlink_metadata(ancestor)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(invalid_path_input(format!(
                        "refusing symlink or non-directory ancestor for {label}: {}",
                        ancestor.display()
                    )));
                }
            }
            parent_cursor = ancestor.parent();
        }

        let canonical = fs::canonicalize(&existing)?;
        if reject_canonical_legacy && path_has_legacy_dot_anvil_component(&canonical) {
            return Err(invalid_path_input(format!(
                "refusing canonical legacy `.anvil` destination as {label}: {}; use `.anvil-rs` or `anvil-rs import`",
                path.display()
            )));
        }
        if path_has_dot_git_component(&canonical) {
            return Err(invalid_path_input(format!(
                "refusing `.git` directory destination as {label}: {}",
                path.display()
            )));
        }
        if path_existed && is_filesystem_root(&canonical) {
            return Err(invalid_path_input(format!(
                "refusing filesystem root as {label}: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn is_filesystem_root(path: &Path) -> bool {
    path.parent().is_none()
}

/// Read SQLite's 100-byte file header directly on an `O_NOFOLLOW` descriptor and return
/// `Some(user_version)` for valid SQLite 3 files without opening SQLite or creating `-shm`/`-wal` sidecars.
fn read_sqlite_user_version_readonly(path: &Path) -> Result<Option<u32>, StoreError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid_path_input(format!(
            "refusing non-regular database file: {}",
            path.display()
        )));
    }
    let mut header = [0u8; 100];
    let mut read_total = 0usize;
    while read_total < header.len() {
        let n = file.read(&mut header[read_total..])?;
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

fn validate_existing_state_entries_not_legacy(state_dir: &Path) -> Result<(), StoreError> {
    if !state_dir.exists() {
        return Ok(());
    }

    if fs::symlink_metadata(state_dir.join(".git")).is_ok() {
        return Err(invalid_path_input(format!(
            "refusing direct state directory that contains a .git repository: {}",
            state_dir.display()
        )));
    }

    for file_name in [
        EVENTS_LOG_FILENAME,
        STATE_DB_FILENAME,
        STATE_LOCK_FILENAME,
        "config.yaml",
    ] {
        let entry = state_dir.join(file_name);
        match fs::symlink_metadata(&entry) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(invalid_path_input(format!(
                        "refusing symlink or non-regular state entry: {}",
                        entry.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(StoreError::Io(err)),
        }
    }

    let prds_entry = state_dir.join(MANAGED_PRDS_DIRNAME);
    match fs::symlink_metadata(&prds_entry) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(invalid_path_input(format!(
                    "refusing symlink or non-directory managed prds path: {}",
                    prds_entry.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(StoreError::Io(err)),
    }

    let db_path = state_dir.join(STATE_DB_FILENAME);
    let events_path = state_dir.join(EVENTS_LOG_FILENAME);
    let events_exists = fs::symlink_metadata(&events_path).is_ok();

    if fs::symlink_metadata(&db_path).is_ok() {
        match read_sqlite_user_version_readonly(&db_path)? {
            Some(version) if version == SCHEMA_VERSION => {}
            Some(version) => {
                return Err(invalid_path_input(format!(
                    "refusing legacy or incompatible state database at {} (SQLite user_version={version}, expected Rust v{SCHEMA_VERSION}); use `anvil-rs import` instead",
                    state_dir.display()
                )));
            }
            None => {
                return Err(invalid_path_input(format!(
                    "refusing corrupt or non-SQLite state database at {}",
                    db_path.display()
                )));
            }
        }
    }

    for legacy_db in ["anvil.db", "tasks.db"] {
        if fs::symlink_metadata(state_dir.join(legacy_db)).is_ok() {
            return Err(invalid_path_input(format!(
                "refusing legacy database ({legacy_db}) in direct state directory {}; use `anvil-rs import` instead",
                state_dir.display()
            )));
        }
    }

    if events_exists {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = opts.open(&events_path)?;
        if !file.metadata()?.is_file() {
            return Err(invalid_path_input(format!(
                "refusing non-regular event log file: {}",
                events_path.display()
            )));
        }
        let mut buf = Vec::new();
        file.take((MAX_DIRECT_STATE_PROBE_LINE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)?;
        let hit_cap_without_newline =
            buf.len() > MAX_DIRECT_STATE_PROBE_LINE_BYTES && !buf.contains(&b'\n');
        if hit_cap_without_newline {
            return Err(invalid_path_input(format!(
                "refusing oversized first line in event log at {}; use `anvil-rs import` instead",
                events_path.display()
            )));
        }
        let first_line_bytes = buf
            .split(|&b| b == b'\n')
            .map(|line| {
                let start = line
                    .iter()
                    .position(|b| !matches!(b, b' ' | b'\t' | b'\r'))
                    .unwrap_or(line.len());
                let end = line
                    .iter()
                    .rposition(|b| !matches!(b, b' ' | b'\t' | b'\r'))
                    .map_or(start, |idx| idx + 1);
                &line[start..end]
            })
            .find(|line| !line.is_empty());
        let Some(raw_line) = first_line_bytes else {
            return Err(invalid_path_input(format!(
                "refusing empty event log at {}",
                events_path.display()
            )));
        };
        let first_non_empty = std::str::from_utf8(raw_line).map_err(|_| {
            invalid_path_input(format!(
                "refusing non-UTF-8 event log at {}",
                events_path.display()
            ))
        })?;
        if serde_json::from_str::<Event>(first_non_empty).is_err() {
            return Err(invalid_path_input(format!(
                "refusing legacy or invalid Rust event log at {}; use `anvil-rs import` instead",
                events_path.display()
            )));
        }
    }

    Ok(())
}

/// Resolve and validate the isolated Rust home root (`ANVIL_RS_HOME` or `<user_home>/.anvil-rs`).
///
/// Never reads legacy `ANVIL_HOME` or `ANVIL_ROOT`, and rejects relative `ANVIL_RS_HOME`,
/// `..` traversal, control characters, symlinks, legacy `.anvil` paths, or `.git` repositories.
pub fn resolve_rust_home_dir(
    anvil_rs_home: Option<&Path>,
    user_home: Option<&Path>,
) -> Result<PathBuf, StoreError> {
    if let Some(explicit) = anvil_rs_home {
        validate_path_syntax(explicit, ANVIL_RS_HOME_ENV)?;
        if !explicit.is_absolute() {
            return Err(invalid_path_input(format!(
                "{ANVIL_RS_HOME_ENV} must be an absolute directory path: {}",
                explicit.display()
            )));
        }
        if is_filesystem_root(explicit) {
            return Err(invalid_path_input(format!(
                "{ANVIL_RS_HOME_ENV} cannot be the filesystem root: {}",
                explicit.display()
            )));
        }
        if path_has_legacy_dot_anvil_component(explicit) {
            return Err(invalid_path_input(format!(
                "refusing legacy `.anvil` path as {ANVIL_RS_HOME_ENV}: {}; use `~/.anvil-rs` or a dedicated Rust home directory",
                explicit.display()
            )));
        }
        if path_has_dot_git_component(explicit) {
            return Err(invalid_path_input(format!(
                "refusing `.git` path as {ANVIL_RS_HOME_ENV}: {}",
                explicit.display()
            )));
        }
        validate_directory_target_no_symlinks(explicit, ANVIL_RS_HOME_ENV, true)?;
        validate_existing_state_entries_not_legacy(explicit)?;
        return Ok(explicit.to_path_buf());
    }

    let home = user_home
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "HOME / USERPROFILE environment variable is not set",
            ))
        })?;
    validate_path_syntax(home, "HOME")?;
    if !home.is_absolute() {
        return Err(invalid_path_input(format!(
            "HOME must be an absolute directory path: {}",
            home.display()
        )));
    }
    if path_has_legacy_dot_anvil_component(home) {
        return Err(invalid_path_input(format!(
            "refusing legacy `.anvil` path as HOME: {}",
            home.display()
        )));
    }
    let rust_home = home.join(ANVIL_STATE_DIRNAME);
    validate_directory_target_no_symlinks(&rust_home, "Rust home directory", true)?;
    Ok(rust_home)
}

/// Resolve the isolated Rust home root from process environment (`ANVIL_RS_HOME` > `$HOME/.anvil-rs`).
///
/// Explicitly ignores legacy `ANVIL_HOME` and `ANVIL_ROOT`.
pub fn resolve_rust_home_dir_from_env() -> Result<PathBuf, StoreError> {
    let explicit = std::env::var_os(ANVIL_RS_HOME_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let user_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_rust_home_dir(explicit.as_deref(), user_home.as_deref())
}

/// Validate an explicit direct Rust state directory override (`--state-dir` / `ANVIL_RS_STATE_DIR`).
///
/// Fails closed before any mutation when targeting:
/// - empty paths, control characters, or `..` traversal segments,
/// - filesystem root `/` or a directory containing `.git`,
/// - any legacy `.anvil` path component,
/// - symlinked state targets, symlinked ancestors, or non-directory targets,
/// - existing directories containing legacy/non-v2 SQLite databases or non-Rust event logs.
pub fn validate_direct_rust_state_dir(state_dir: impl AsRef<Path>) -> Result<PathBuf, StoreError> {
    let path = state_dir.as_ref();
    validate_path_syntax(path, "state_dir")?;
    if is_filesystem_root(path) {
        return Err(invalid_path_input(format!(
            "refusing filesystem root as state_dir: {}",
            path.display()
        )));
    }
    if path_has_legacy_dot_anvil_component(path) {
        return Err(invalid_path_input(format!(
            "refusing legacy `.anvil` destination as direct Rust state_dir: {}; use `.anvil-rs` or `anvil-rs import`",
            path.display()
        )));
    }
    if path_has_dot_git_component(path) {
        return Err(invalid_path_input(format!(
            "refusing `.git` destination as direct Rust state_dir: {}",
            path.display()
        )));
    }
    validate_directory_target_no_symlinks(path, "state_dir", true)?;
    validate_existing_state_entries_not_legacy(path)?;
    Ok(path.to_path_buf())
}

/// Resolve deterministic [`WorkspacePaths`] for `repo_root` against an explicit isolated `rust_home`
/// (e.g., `$ANVIL_RS_HOME` or `$HOME/.anvil-rs`).
///
/// - `StateLayout::Home`: `<rust_home>/workspaces/<slug>-<hash8>/.anvil-rs`
/// - `StateLayout::Local`: `<canonical_repo_root>/.anvil-rs`
pub fn resolve_workspace_paths_in_rust_home(
    repo_root: impl AsRef<Path>,
    rust_home: impl AsRef<Path>,
    layout: StateLayout,
) -> Result<WorkspacePaths, StoreError> {
    let canonical_repo_root = canonicalize_repo_root(repo_root)?;
    let workspace_key = workspace_key_for_root(&canonical_repo_root);

    let (workspace_dir, state_dir) = match layout {
        StateLayout::Home => {
            let rh = rust_home.as_ref();
            validate_path_syntax(rh, "rust_home")?;
            if path_has_legacy_dot_anvil_component(rh) {
                return Err(invalid_path_input(format!(
                    "refusing legacy `.anvil` path as rust_home: {}",
                    rh.display()
                )));
            }
            validate_directory_target_no_symlinks(rh, "rust_home", true)?;
            let ws_dir = rh.join("workspaces").join(&workspace_key);
            let st_dir = ws_dir.join(ANVIL_STATE_DIRNAME);
            validate_directory_target_no_symlinks(&st_dir, "home state directory", true)?;
            (ws_dir, st_dir)
        }
        StateLayout::Local => {
            let st_dir = canonical_repo_root.join(ANVIL_STATE_DIRNAME);
            validate_directory_target_no_symlinks(&st_dir, "local state directory", false)?;
            (canonical_repo_root.clone(), st_dir)
        }
    };
    let managed_prds_dir = state_dir.join(MANAGED_PRDS_DIRNAME);

    Ok(WorkspacePaths {
        canonical_repo_root,
        workspace_key,
        workspace_dir,
        state_dir,
        managed_prds_dir,
    })
}

/// Resolve deterministic [`WorkspacePaths`] for `repo_root` against an explicit user `home_dir`
/// (placing Home-layout workspaces under `<home_dir>/.anvil-rs/workspaces/<key>/.anvil-rs`).
///
/// Using an explicit `home_dir` avoids process-global environment mutation in library code
/// and tests (`unsafe_code = "forbid"` in Rust 2024).
pub fn resolve_workspace_paths(
    repo_root: impl AsRef<Path>,
    home_dir: impl AsRef<Path>,
    layout: StateLayout,
) -> Result<WorkspacePaths, StoreError> {
    let home = home_dir.as_ref();
    if home.as_os_str().is_empty() {
        return Err(invalid_path_input("home_dir cannot be empty"));
    }
    let rust_home = home.join(ANVIL_STATE_DIRNAME);
    resolve_workspace_paths_in_rust_home(repo_root, &rust_home, layout)
}

/// Resolve [`WorkspacePaths`] reading `ANVIL_RS_HOME` (default `$HOME/.anvil-rs`) for `Home` layout.
pub fn resolve_workspace_paths_from_env(
    repo_root: impl AsRef<Path>,
    layout: StateLayout,
) -> Result<WorkspacePaths, StoreError> {
    match layout {
        StateLayout::Home => {
            let rust_home = resolve_rust_home_dir_from_env()?;
            resolve_workspace_paths_in_rust_home(repo_root, &rust_home, StateLayout::Home)
        }
        StateLayout::Local => {
            resolve_workspace_paths_in_rust_home(repo_root, Path::new(""), StateLayout::Local)
        }
    }
}

/// Exact 4-tuple PRD revision lineage (`R011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRevisionLineage {
    /// Monotonic 1-based revision number.
    pub revision: u64,
    /// Exact lowercase hex SHA-256 of PRD source bytes.
    pub source_sha256: String,
    /// Optional title-invariant material SHA-256 hex digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_sha256: Option<String>,
    /// Authoritative `EventId` of the event introducing this content revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_event_id: Option<EventId>,
}

/// Full multi-PRD lineage summary combining current/approved 4-tuples, historical revisions,
/// and active/superseded requirement records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdLineageView {
    /// Target PRD identifier.
    pub prd_id: PrdId,
    /// Current PRD title.
    pub title: String,
    /// Current PRD lifecycle status.
    pub status: PrdStatus,
    /// Current 4-tuple revision lineage.
    pub current: PrdRevisionLineage,
    /// Approved 4-tuple revision lineage, if this PRD has ever been approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<PrdRevisionLineage>,
    /// Complete immutable history of revisions sorted ascending.
    pub revisions: Vec<PrdRevisionView>,
    /// Currently active requirement rows sorted by `requirement_id`.
    pub active_requirements: Vec<PrdRequirementView>,
    /// Historical superseded requirement rows sorted by `(requirement_id, revision)`.
    pub superseded_requirements: Vec<PrdRequirementView>,
}

impl PrdLineageView {
    /// Return the current revision's context only if it matches the inspected source.
    /// A changed managed file or a mismatched lineage has no usable projection.
    #[must_use]
    pub fn current_rich_context(&self, source_sha256: &str) -> Option<&PrdRichContext> {
        self.revisions
            .last()
            .filter(|row| {
                row.prd_id == self.prd_id
                    && row.revision == self.current.revision
                    && row.source_sha256 == source_sha256
                    && row.source_sha256 == self.current.source_sha256
                    && row.material_sha256 == self.current.material_sha256
                    && Some(&row.content_event_id) == self.current.content_event_id.as_ref()
            })
            .map(|row| &row.rich_context)
    }

    /// Return `true` iff the PRD is currently `Approved` and all four lineage coordinates
    /// `(revision, source_sha256, material_sha256, content_event_id)` match the approved lineage.
    #[must_use]
    pub fn is_approval_current(&self) -> bool {
        self.status == PrdStatus::Approved
            && self.current.content_event_id.is_some()
            && self.approved.as_ref() == Some(&self.current)
    }
}

/// Pre-parsed PRD metadata computed externally via `anvil_core::parse_prd` (`R012`).
///
/// Decouples Markdown parsing from `anvil-store` while persisting exact `material_sha256`
/// and requirement sets inside canonical `prd_parsed` / `prd_revised` events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPrdSyncMetadata {
    /// Digest of the exact input the caller parsed, checked before publication.
    pub source_sha256: String,
    /// Rich sections carried by this revision, if present.
    pub rich_context: PrdRichContext,
    /// Parsed PRD title (H1 heading).
    pub title: String,
    /// Title-invariant material SHA-256 hex digest computed by `anvil_core::parse_prd`.
    pub material_sha256: String,
    /// Requirement snapshots declared by this PRD revision.
    pub requirements: Vec<PrdRequirementRecord>,
}

impl ParsedPrdSyncMetadata {
    /// Build sync metadata directly from an [`anvil_core::ParsedPrd`].
    #[must_use]
    pub fn from_parsed_prd(parsed: &ParsedPrd) -> Self {
        let requirements = parsed
            .requirements
            .iter()
            .map(|r| PrdRequirementRecord {
                requirement_id: r.id.clone(),
                text: r.text.clone(),
            })
            .collect();
        Self {
            title: parsed.title.clone(),
            source_sha256: parsed.source_sha256.clone(),
            rich_context: parsed.rich_context.clone(),
            material_sha256: parsed.material_sha256.clone(),
            requirements,
        }
    }
}

/// Result returned by [`Store::sync_prd_from_file`] and [`Store::sync_prd_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrdSyncOutcome {
    /// Brand-new PRD created at revision `1` (`prd_parsed`) and managed file atomically written.
    Created {
        /// Emitted `prd_parsed` event.
        event: Event,
        /// Path to the atomically synced managed PRD file.
        managed_path: PathBuf,
        /// Materialized PRD view after commit.
        prd: PrdView,
    },
    /// Existing PRD revised non-destructively (`prd_revised`), demoted to `draft`,
    /// managed file atomically updated, active claims and historical rows preserved.
    Revised {
        /// Emitted `prd_revised` event.
        event: Event,
        /// Path to the atomically synced managed PRD file.
        managed_path: PathBuf,
        /// Materialized PRD view after commit.
        prd: PrdView,
        /// Previous PRD status before draft demotion.
        previous_status: PrdStatus,
    },
    /// Source content and metadata matched the current revision; recorded an idempotent
    /// no-op in `audit.jsonl` without demoting approval or writing to `events.jsonl`.
    Unchanged {
        /// Path to the managed PRD file (re-synced atomically if absent/drifted).
        managed_path: PathBuf,
        /// Current unchanged PRD view.
        prd: PrdView,
    },
}

impl PrdSyncOutcome {
    /// Borrow the managed PRD source file path.
    #[must_use]
    pub fn managed_path(&self) -> &Path {
        match self {
            Self::Created { managed_path, .. }
            | Self::Revised { managed_path, .. }
            | Self::Unchanged { managed_path, .. } => managed_path,
        }
    }

    /// Borrow the resulting [`PrdView`].
    #[must_use]
    pub fn prd(&self) -> &PrdView {
        match self {
            Self::Created { prd, .. } | Self::Revised { prd, .. } | Self::Unchanged { prd, .. } => {
                prd
            }
        }
    }

    /// Borrow the emitted event, if a state mutation occurred (`None` on `Unchanged`).
    #[must_use]
    pub fn event(&self) -> Option<&Event> {
        match self {
            Self::Created { event, .. } | Self::Revised { event, .. } => Some(event),
            Self::Unchanged { .. } => None,
        }
    }
}

/// Input parameters for recording a single lossless passing or failing evidence capture attempt.
#[derive(Debug, Clone)]
pub struct RecordEvidenceAttemptInput {
    /// Unique attempt identifier (`PRF-...`).
    pub attempt_id: ProofId,
    /// Target task identifier.
    pub task_id: TaskId,
    /// Active claim identifier bound to this attempt.
    pub claim_id: ClaimId,
    /// Actor recording the capture attempt (must match the active claim holder).
    pub actor: ActorId,
    /// Literal command executed.
    pub command: String,
    /// Observed exit code (`0` on pass, non-zero or `-1` on failure/timeout).
    pub exit_code: i32,
    /// Whether this capture attempt passed.
    pub passed: bool,
    /// Exact wall-clock execution duration in milliseconds (never truncated).
    pub duration_ms: u64,
    /// Lowercase hex SHA-256 of stdout.
    pub stdout_sha256: String,
    /// Lowercase hex SHA-256 of stderr.
    pub stderr_sha256: String,
    /// Optional repository-relative working directory.
    pub working_dir_rel: Option<String>,
    /// Capture timestamp.
    pub now: Timestamp,
}

impl Store {
    /// Return the managed PRD source directory (`<state_dir>/prds`).
    #[must_use]
    pub fn managed_prds_dir(&self) -> PathBuf {
        self.state_dir().join(MANAGED_PRDS_DIRNAME)
    }

    /// Return the managed PRD Markdown path for `prd_id` (`<state_dir>/prds/<prd_id>.md`).
    #[must_use]
    pub fn managed_prd_path(&self, prd_id: &PrdId) -> PathBuf {
        self.managed_prds_dir()
            .join(format!("{}.md", prd_id.as_str()))
    }

    /// Fetch a single PRD by ID.
    pub fn get_prd(&self, prd_id: &PrdId) -> Result<PrdView, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::load_prd(&conn, prd_id)
    }

    /// List all tasks partitioned under `prd_id`, ordered by `task_id`.
    pub fn list_tasks_for_prd(&self, prd_id: &PrdId) -> Result<Vec<TaskView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        let _ = projection::load_prd(&conn, prd_id)?;
        projection::list_tasks_for_prd(&conn, prd_id)
    }

    /// List all immutable historical revisions for `prd_id`, ordered by ascending revision.
    pub fn list_prd_revisions(&self, prd_id: &PrdId) -> Result<Vec<PrdRevisionView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        let _ = projection::load_prd(&conn, prd_id)?;
        projection::list_prd_revisions(&conn, Some(prd_id))
    }

    /// List all active and historical superseded requirement rows for `prd_id`.
    pub fn list_prd_requirements(
        &self,
        prd_id: &PrdId,
    ) -> Result<Vec<PrdRequirementView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        let _ = projection::load_prd(&conn, prd_id)?;
        projection::list_prd_requirements(&conn, Some(prd_id), false)
    }

    /// List only currently active requirement rows for `prd_id`.
    pub fn list_active_prd_requirements(
        &self,
        prd_id: &PrdId,
    ) -> Result<Vec<PrdRequirementView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        let _ = projection::load_prd(&conn, prd_id)?;
        projection::list_prd_requirements(&conn, Some(prd_id), true)
    }

    /// Load the complete 4-tuple approval lineage and requirement history for `prd_id`.
    pub fn get_prd_lineage(&self, prd_id: &PrdId) -> Result<PrdLineageView, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        let prd = projection::load_prd(&conn, prd_id)?;
        let revisions = projection::list_prd_revisions(&conn, Some(prd_id))?;
        let all_requirements = projection::list_prd_requirements(&conn, Some(prd_id), false)?;

        let mut active_requirements = Vec::new();
        let mut superseded_requirements = Vec::new();
        for req in all_requirements {
            match req.status {
                PrdRequirementStatus::Active => active_requirements.push(req),
                PrdRequirementStatus::Superseded => superseded_requirements.push(req),
            }
        }

        let current = PrdRevisionLineage {
            revision: prd.revision,
            source_sha256: prd.content_sha256,
            material_sha256: prd.material_sha256,
            content_event_id: prd.content_event_id,
        };
        let approved = prd.approved_revision.map(|rev| PrdRevisionLineage {
            revision: rev,
            source_sha256: prd.approved_content_sha256.unwrap_or_default(),
            material_sha256: prd.approved_material_sha256,
            content_event_id: prd.approved_content_event_id,
        });

        Ok(PrdLineageView {
            prd_id: prd.prd_id,
            title: prd.title,
            status: prd.status,
            current,
            approved,
            revisions,
            active_requirements,
            superseded_requirements,
        })
    }

    /// Atomically sync a PRD from an external `--file <path>` source into `<state_dir>/prds/<prd_id>.md`
    /// and persist `prd_parsed` (rev 1) or non-destructive `prd_revised` (rev N+1).
    ///
    /// Callers parse Markdown via `anvil_core::parse_prd` and pass [`ParsedPrdSyncMetadata`]
    /// so `anvil-store` never parses Markdown (`R012`).
    pub fn sync_prd_from_file(
        &self,
        prd_id: PrdId,
        source_file: impl AsRef<Path>,
        metadata: ParsedPrdSyncMetadata,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        let raw_bytes = read_bounded_prd_source_file(source_file.as_ref())?;
        self.sync_prd_bytes(prd_id, &raw_bytes, metadata, actor, now)
    }

    /// Atomically sync exact UTF-8 PRD source bytes into `<state_dir>/prds/<prd_id>.md`
    /// and persist `prd_parsed` (rev 1) or non-destructive `prd_revised` (rev N+1).
    pub fn sync_prd_bytes(
        &self,
        prd_id: PrdId,
        raw_bytes: &[u8],
        metadata: ParsedPrdSyncMetadata,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        let source = validate_prd_source_bytes(raw_bytes)?;
        let source_sha256 = sha256_hex(raw_bytes);
        if source_sha256 != metadata.source_sha256 {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PRD source changed since parsing",
            )));
        }
        let rich_reference_bindings = validate_sync_metadata(&metadata, source)?;
        let prds_dir = self.managed_prds_dir();
        let managed_path = self.managed_prd_path(&prd_id);
        let target_id = prd_id.as_str().to_owned();
        let actor_ref = actor.clone();

        self.run_locked_mutation(&actor_ref, "prd_synced", &target_id, now, |lock, conn| {
            ensure_managed_prds_dir(&prds_dir)?;
            let managed_exists = inspect_regular_file(&managed_path)?;

            let existing = match projection::load_prd(conn, &prd_id) {
                Ok(prd) => Some(prd),
                Err(StoreError::NotFound { kind: "PRD", .. }) => None,
                Err(err) => return Err(err),
            };

            match existing {
                None => {
                    let staged = stage_temp_file(&prds_dir, prd_id.as_str(), raw_bytes)?;
                    let payload = EventPayload::PrdParsed(PrdParsedData {
                        prd_id: prd_id.clone(),
                        title: metadata.title,
                        source_sha256,
                        material_sha256: metadata.material_sha256,
                        requirements: metadata.requirements,
                        rich_context: metadata.rich_context,
                        rich_reference_bindings,
                    });
                    let event = self.append_and_project_locked(lock, conn, actor, now, payload)?;
                    staged.commit_atomic(&managed_path, &prds_dir)?;
                    let prd = projection::load_prd(conn, &prd_id)?;
                    Ok(PrdSyncOutcome::Created {
                        event,
                        managed_path,
                        prd,
                    })
                }
                Some(current_prd) => {
                    if matches!(
                        current_prd.status,
                        PrdStatus::Superseded | PrdStatus::Archived
                    ) {
                        return Err(StoreError::Transition(
                            TransitionError::InvalidPrdTransition {
                                from: current_prd.status.to_string(),
                                to: PrdStatus::Draft.to_string(),
                            },
                        ));
                    }

                    let existing_active =
                        projection::list_prd_requirements(conn, Some(&prd_id), true)?;
                    let unchanged = current_prd.content_sha256 == source_sha256
                        && current_prd.material_sha256.as_deref()
                            == Some(metadata.material_sha256.as_str())
                        && current_prd.title == metadata.title
                        && active_requirements_equal(&existing_active, &metadata.requirements)
                        // An older parser may have ignored rich headings in these same bytes.
                        && projection::load_prd_rich_context(conn, current_prd.content_event_id.as_ref())?
                            == metadata.rich_context;

                    if unchanged {
                        let needs_file_sync = !managed_exists
                            || read_managed_file_sha256(&managed_path)? != source_sha256;
                        if needs_file_sync {
                            let staged = stage_temp_file(&prds_dir, prd_id.as_str(), raw_bytes)?;
                            staged.commit_atomic(&managed_path, &prds_dir)?;
                        }
                        self.append_audit_locked(
                            lock,
                            &AuditRecord {
                                timestamp: now,
                                kind: AuditKind::IdempotentNoOp,
                                actor,
                                action: "prd_synced".to_owned(),
                                target_id: prd_id.to_string(),
                                event_id: None,
                                reason: format!(
                                    "PRD {} source and metadata unchanged at revision {}",
                                    prd_id, current_prd.revision
                                ),
                            },
                        )?;
                        return Ok(PrdSyncOutcome::Unchanged {
                            managed_path,
                            prd: current_prd,
                        });
                    }

                    // Validate pure domain revision transition before touching disk or log.
                    let prd_entity = PrdEntity {
                        prd_id: current_prd.prd_id.clone(),
                        title: current_prd.title.clone(),
                        status: current_prd.status,
                        revision: current_prd.revision,
                        content_sha256: current_prd.content_sha256.clone(),
                        material_sha256: current_prd.material_sha256.clone(),
                        approved_revision: current_prd.approved_revision,
                        approved_content_sha256: current_prd.approved_content_sha256.clone(),
                        approved_material_sha256: current_prd.approved_material_sha256.clone(),
                        last_reviewed_by: None,
                        last_reviewed_at: None,
                        created_at: current_prd.created_at,
                        updated_at: current_prd.updated_at,
                    };
                    let revised_entity = revise_prd(
                        &prd_entity,
                        source_sha256.clone(),
                        Some(metadata.material_sha256.clone()),
                        now,
                    )?;
                    let previous_status = current_prd.status;

                    let staged = stage_temp_file(&prds_dir, prd_id.as_str(), raw_bytes)?;
                    let payload = EventPayload::PrdRevised(PrdRevisedData {
                        prd_id: prd_id.clone(),
                        title: metadata.title,
                        revision: revised_entity.revision,
                        source_sha256,
                        material_sha256: metadata.material_sha256,
                        requirements: metadata.requirements,
                        rich_context: metadata.rich_context,
                        rich_reference_bindings,
                    });
                    let event = self.append_and_project_locked(lock, conn, actor, now, payload)?;
                    staged.commit_atomic(&managed_path, &prds_dir)?;
                    let prd = projection::load_prd(conn, &prd_id)?;
                    Ok(PrdSyncOutcome::Revised {
                        event,
                        managed_path,
                        prd,
                        previous_status,
                    })
                }
            }
        })
    }

    /// Losslessly record a passing or failing evidence capture attempt with exact duration (`R007`).
    ///
    /// Never truncates historical attempts and does not overwrite submitted `task_evidence`
    /// bundles or alter task lifecycle state.
    pub fn record_evidence_attempt(
        &self,
        input: RecordEvidenceAttemptInput,
    ) -> Result<Event, StoreError> {
        let actor = input.actor.clone();
        let actor_ref = actor.clone();
        let target_id = input.task_id.as_str().to_owned();
        let now = input.now;

        self.run_locked_mutation(
            &actor_ref,
            "evidence_attempt_recorded",
            &target_id,
            now,
            |lock, conn| {
                let mut payloads = validate_and_build_attempt_payloads_locked(conn, vec![input])?;
                let payload = payloads.pop().ok_or_else(|| {
                    StoreError::Io(std::io::Error::other(
                        "record_evidence_attempt produced zero payloads",
                    ))
                })?;
                self.append_and_project_locked(lock, conn, actor, now, payload)
            },
        )
    }

    /// Losslessly record one or more evidence capture attempts in a single locked, fsynced batch (`R003`, `R007`).
    ///
    /// All attempts in a batch must share the same `actor` and `now` timestamp. Fails closed with
    /// zero partial writes if any attempt violates custody, validation, or uniqueness invariants.
    pub fn record_evidence_attempts_batch(
        &self,
        attempts: Vec<RecordEvidenceAttemptInput>,
    ) -> Result<Vec<Event>, StoreError> {
        let Some(first) = attempts.first() else {
            return Ok(Vec::new());
        };
        let batch_actor = first.actor.clone();
        let batch_now = first.now;
        let target_id = first.task_id.as_str().to_owned();
        for item in &attempts {
            if item.actor != batch_actor {
                return Err(StoreError::Transition(
                    TransitionError::ClaimInvariantFailed {
                        reason: format!(
                            "batched evidence attempts must share one actor (expected {batch_actor}, got {})",
                            item.actor
                        ),
                    },
                ));
            }
            if item.now != batch_now {
                return Err(StoreError::Transition(
                    TransitionError::ClaimInvariantFailed {
                        reason: "batched evidence attempts must share one timestamp".to_owned(),
                    },
                ));
            }
        }
        let actor_ref = batch_actor.clone();

        self.run_locked_mutation(
            &actor_ref,
            "evidence_attempt_recorded",
            &target_id,
            batch_now,
            |lock, conn| {
                let payloads = validate_and_build_attempt_payloads_locked(conn, attempts)?;
                self.append_and_project_batch_locked(lock, conn, batch_actor, batch_now, payloads)
            },
        )
    }

    /// List all recorded passing and failing evidence capture attempts for `(task_id, claim_id)`
    /// in exact ascending event sequence order with zero truncation.
    pub fn list_evidence_attempts(
        &self,
        task_id: &TaskId,
        claim_id: Option<&ClaimId>,
    ) -> Result<Vec<EvidenceAttemptView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_evidence_attempts(&conn, Some(task_id), claim_id)
    }

    /// List every recorded evidence capture attempt across the entire store in ascending `seq` order.
    pub fn list_all_evidence_attempts(&self) -> Result<Vec<EvidenceAttemptView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_evidence_attempts(&conn, None, None)
    }
}

/// Validate a batch of evidence capture attempts against live SQLite state (including intra-batch
/// `attempt_id` uniqueness) and build their canonical `EvidenceAttemptRecorded` event payloads.
pub(crate) fn validate_and_build_attempt_payloads_locked(
    conn: &Connection,
    attempts: Vec<RecordEvidenceAttemptInput>,
) -> Result<Vec<EventPayload>, StoreError> {
    let mut payloads = Vec::with_capacity(attempts.len());
    let mut seen_attempt_ids: BTreeSet<ProofId> = BTreeSet::new();
    let mut dup_stmt =
        conn.prepare_cached("SELECT 1 FROM evidence_attempts WHERE attempt_id = ?1")?;

    for input in attempts {
        validate_evidence_attempt_input(&input)?;
        if !seen_attempt_ids.insert(input.attempt_id.clone()) {
            return Err(StoreError::AlreadyExists {
                kind: "EvidenceAttempt",
                id: input.attempt_id.to_string(),
            });
        }
        let _ = projection::load_task(conn, &input.task_id)?;
        let claim = projection::load_claim(conn, &input.claim_id)?;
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
        if claim.status != ClaimStatus::Active {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!("claim {} is {}, not active", claim.claim_id, claim.status),
                },
            ));
        }
        crate::bundles::verify_member_claim_coordinator_guard(
            conn,
            &claim,
            &input.actor,
            input.now,
            false,
        )?;
        if input.now >= claim.lease_expires_at || input.now >= claim.max_expires_at {
            return Err(StoreError::ClaimExpired {
                claim_id: claim.claim_id.to_string(),
                expired_at: claim.lease_expires_at.to_rfc3339_z(),
            });
        }
        if claim.holder != input.actor {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!(
                        "actor {} cannot record evidence attempt for claim {} held by {}",
                        input.actor, claim.claim_id, claim.holder
                    ),
                },
            ));
        }
        let duplicate: Option<i64> = dup_stmt
            .query_row(params![input.attempt_id.as_str()], |r| r.get(0))
            .optional()?;
        if duplicate.is_some() {
            return Err(StoreError::AlreadyExists {
                kind: "EvidenceAttempt",
                id: input.attempt_id.to_string(),
            });
        }

        let normalized_working_dir = match input.working_dir_rel.as_deref() {
            None | Some(".") | Some("./") => None,
            Some(raw) => {
                let candidate = raw.strip_suffix('/').unwrap_or(raw);
                Some(normalize_conflict_path(candidate)?)
            }
        };

        payloads.push(EventPayload::EvidenceAttemptRecorded(
            EvidenceAttemptRecordedData {
                attempt_id: input.attempt_id,
                task_id: input.task_id,
                claim_id: input.claim_id,
                command: input.command,
                exit_code: input.exit_code,
                passed: input.passed,
                duration_ms: input.duration_ms,
                stdout_sha256: input.stdout_sha256,
                stderr_sha256: input.stderr_sha256,
                working_dir_rel: normalized_working_dir,
            },
        ));
    }

    Ok(payloads)
}

struct StagedTempFile {
    path: PathBuf,
    committed: bool,
}

impl StagedTempFile {
    fn commit_atomic(mut self, target_path: &Path, parent_dir: &Path) -> Result<(), StoreError> {
        let _ = inspect_regular_file(target_path)?;
        fs::rename(&self.path, target_path)?;
        self.committed = true;
        sync_dir(parent_dir)?;
        Ok(())
    }
}

impl Drop for StagedTempFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn ensure_managed_prds_dir(prds_dir: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(prds_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "managed PRD directory must be a real non-symlink directory: {}",
                        prds_dir.display()
                    ),
                )));
            }
            ensure_real_directory(prds_dir)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(prds_dir)?;
            if let Some(parent) = prds_dir.parent()
                && !parent.as_os_str().is_empty()
            {
                sync_dir(parent)?;
            }
            ensure_real_directory(prds_dir)
        }
        Err(e) => Err(StoreError::Io(e)),
    }
}

fn stage_temp_file(
    prds_dir: &Path,
    prd_id: &str,
    raw_bytes: &[u8],
) -> Result<StagedTempFile, StoreError> {
    let pid = std::process::id();
    for _ in 0..16 {
        let nonce = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = prds_dir.join(format!(".{prd_id}.md.tmp.{pid}.{nonce}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        match opts.open(&tmp_path) {
            Ok(mut file) => {
                let mut guard = StagedTempFile {
                    path: tmp_path,
                    committed: false,
                };
                if let Err(err) = write_and_sync(&mut file, raw_bytes) {
                    guard.committed = false;
                    return Err(err);
                }
                return Ok(guard);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(StoreError::Io(e)),
        }
    }
    Err(StoreError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to allocate unique temp filename for atomic PRD sync",
    )))
}

fn write_and_sync(file: &mut File, bytes: &[u8]) -> Result<(), StoreError> {
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_bounded_prd_source_file(path: &Path) -> Result<Vec<u8>, StoreError> {
    if path.as_os_str().is_empty() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PRD source file path cannot be empty",
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("PRD source path is not a regular file: {}", path.display()),
        )));
    }

    let limit = u64::try_from(MAX_PRD_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > MAX_PRD_BYTES {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("PRD source exceeds maximum allowed size ({MAX_PRD_BYTES} bytes)"),
        )));
    }
    Ok(buf)
}

fn read_managed_file_sha256(managed_path: &Path) -> Result<String, StoreError> {
    let (file, _) = open_regular_file(managed_path, RegularOpenMode::ReadOnly)?;
    let limit = u64::try_from(MAX_PRD_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > MAX_PRD_BYTES {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("managed PRD file exceeds maximum allowed size ({MAX_PRD_BYTES} bytes)"),
        )));
    }
    Ok(sha256_hex(&buf))
}

fn validate_prd_source_bytes(raw_bytes: &[u8]) -> Result<&str, StoreError> {
    if raw_bytes.is_empty() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PRD source content cannot be empty",
        )));
    }
    if raw_bytes.len() > MAX_PRD_BYTES {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("PRD source exceeds maximum allowed size ({MAX_PRD_BYTES} bytes)"),
        )));
    }
    std::str::from_utf8(raw_bytes).map_err(|_| {
        StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PRD source content must be valid UTF-8",
        ))
    })
}

fn validate_sync_metadata(
    meta: &ParsedPrdSyncMetadata,
    source: &str,
) -> Result<BTreeMap<String, String>, StoreError> {
    // The append path writes the event log before projecting SQLite. Reject
    // invalid rich metadata here as well as in the independent replay path.
    let bindings = meta
        .rich_context
        .validate_for_sync(
            meta.requirements
                .iter()
                .map(|req| req.requirement_id.as_str()),
            source,
        )
        .map_err(|reason| {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                reason,
            ))
        })?;
    let title = meta.title.trim();
    if title.is_empty() || title.len() > MAX_TITLE_BYTES || title.chars().any(char::is_control) {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PRD metadata title must be non-empty, <= MAX_TITLE_BYTES, and free of control chars",
        )));
    }
    if !is_valid_sha256_hex(&meta.material_sha256) {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PRD metadata material_sha256 must be 64 lowercase hex characters",
        )));
    }
    let mut seen = BTreeMap::new();
    for req in &meta.requirements {
        let id = req.requirement_id.trim();
        if id.is_empty()
            || id.len() > MAX_REQUIREMENT_ID_BYTES
            || id.chars().any(char::is_control)
            || id != req.requirement_id
        {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "invalid requirement_id {:?}",
                    redact_text(&req.requirement_id)
                ),
            )));
        }
        if req.text.trim().is_empty() || req.text.len() > MAX_REQUIREMENT_TEXT_BYTES {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "requirement {id} text must be non-empty and <= {MAX_REQUIREMENT_TEXT_BYTES} bytes"
                ),
            )));
        }
        if seen.insert(id, ()).is_some() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("duplicate requirement_id {id:?} in PRD metadata"),
            )));
        }
    }
    Ok(bindings)
}

fn validate_evidence_attempt_input(input: &RecordEvidenceAttemptInput) -> Result<(), StoreError> {
    if input.command.trim().is_empty()
        || input.command.contains('\0')
        || input.command.len() > MAX_COMMAND_BYTES
    {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "evidence attempt command must be non-empty, NUL-free, and within size bounds",
        )));
    }
    if i64::try_from(input.duration_ms).is_err() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "evidence attempt duration_ms exceeds i64::MAX",
        )));
    }
    if !is_valid_sha256_hex(&input.stdout_sha256) || !is_valid_sha256_hex(&input.stderr_sha256) {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "evidence attempt stdout_sha256 and stderr_sha256 must be 64 lowercase hex characters",
        )));
    }
    if input.passed && input.exit_code != 0 {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "evidence attempt cannot mark passed=true with non-zero exit_code {}",
                input.exit_code
            ),
        )));
    }
    Ok(())
}

fn active_requirements_equal(
    existing: &[PrdRequirementView],
    incoming: &[PrdRequirementRecord],
) -> bool {
    if existing.len() != incoming.len() {
        return false;
    }
    let existing_map: BTreeMap<&str, &str> = existing
        .iter()
        .map(|r| (r.requirement_id.as_str(), r.text.as_str()))
        .collect();
    incoming
        .iter()
        .all(|r| existing_map.get(r.requirement_id.as_str()) == Some(&r.text.as_str()))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Pinned Python Anvil SQLite `PRAGMA user_version` supported by the explicit importer (`T019`).
pub const PINNED_PYTHON_V28_SCHEMA_VERSION: u32 = 28;

const MAX_PYTHON_IMPORT_PRDS: usize = 256;
const MAX_PYTHON_IMPORT_TASKS: usize = 4_096;
const MAX_PYTHON_IMPORT_RECORDS: usize = 8_192;
const MAX_PYTHON_IMPORT_AUX_RECORDS: usize = 2_048;
const MAX_PYTHON_ARCHIVED_EXTRAS: usize = 256;
const MAX_PYTHON_UNKNOWN_VALUE_BYTES: usize = 16 * 1024;
const MAX_PYTHON_UNKNOWN_TOTAL_BYTES: usize = 512 * 1024;

const PINNED_PYTHON_V28_TABLES: &[&str] = &[
    "projects",
    "prds",
    "requirements",
    "features",
    "tasks",
    "execution_bundles",
    "execution_bundle_members",
    "bundle_review_verdicts",
    "bundle_claims",
    "claims",
    "claim_replay_lineages",
    "claim_progress_attestations",
    "evidence",
    "decisions",
    "reviews",
    "events",
    "sync_mappings",
    "conflict_groups",
];

const REQUIRED_PYTHON_V28_TABLES: &[&str] = &[
    "projects",
    "prds",
    "tasks",
    "claims",
    "bundle_claims",
    "execution_bundles",
    "evidence",
    "reviews",
    "events",
];

const PINNED_PYTHON_PROJECTS_COLS: &[&str] =
    &["id", "name", "description", "created_at", "updated_at"];

const PINNED_PYTHON_PRDS_COLS: &[&str] = &[
    "id",
    "project_id",
    "title",
    "status",
    "summary",
    "goals",
    "non_goals",
    "requirements",
    "acceptance_criteria",
    "risks",
    "open_questions",
    "assumptions",
    "last_reviewed_at",
    "last_reviewed_by",
    "target_version",
    "target_tag",
    "is_default",
    "revision",
    "source_bytes",
    "source_sha256",
    "material_sha256",
    "content_event_id",
    "lifecycle_revision",
    "lifecycle_source_sha256",
    "lifecycle_material_sha256",
    "lifecycle_content_event_id",
    "review_event_id",
    "source_size_bytes",
    "source_encoding",
    "source_revision",
    "provenance_state",
    "content_available",
    "created_at",
    "updated_at",
];

const PINNED_PYTHON_TASKS_COLS: &[&str] = &[
    "id",
    "feature_id",
    "prd_id",
    "title",
    "description",
    "status",
    "closure",
    "priority",
    "task_type",
    "dependencies",
    "conflict_groups",
    "scores",
    "acceptance_criteria",
    "implementation_notes",
    "verification",
    "likely_files",
    "claims",
    "parent_task_id",
    "revision",
    "created_at",
    "updated_at",
];

const PINNED_PYTHON_CLAIMS_COLS: &[&str] = &[
    "id",
    "task_id",
    "claimed_by",
    "claim_type",
    "status",
    "branch",
    "worktree_path",
    "git_metadata",
    "root_set",
    "session_id",
    "bundle_claim_id",
    "expected_files",
    "generation",
    "attestation_context",
    "created_at",
    "lease_expires_at",
    "last_heartbeat_at",
    "released_at",
    "release_reason",
];

const PINNED_PYTHON_EVIDENCE_COLS: &[&str] = &[
    "id",
    "task_id",
    "claim_id",
    "commands_run",
    "output_excerpt",
    "files_changed",
    "pr_url",
    "commit_sha",
    "screenshots",
    "known_limitations",
    "proofs",
    "category",
    "observed_files",
    "submitted_at",
    "submitted_by",
];

const PINNED_PYTHON_REVIEWS_COLS: &[&str] = &[
    "id",
    "target_kind",
    "target_id",
    "reviewed_by",
    "decision",
    "notes",
    "rejection_category",
    "rejection_reason_code",
    "claim_id",
    "review_attempt_id",
    "supporting_evidence_digest",
    "quality_findings",
    "matched_process_predicate",
    "counts_toward_accept_rate",
    "created_at",
];

/// Project metadata row read strictly read-only from a Python Anvil v28 `state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonProjectRecord {
    pub id: String,
    pub name: String,
    pub description: String,
    pub created_at: String,
    pub updated_at: String,
}

/// PRD row read strictly read-only from a Python Anvil v28 `state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonPrdRecord {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub status: String,
    pub summary: String,
    pub revision: i64,
    pub is_default: bool,
    pub source_bytes: Option<Vec<u8>>,
    pub source_sha256: Option<String>,
    pub material_sha256: Option<String>,
    pub source_encoding: Option<String>,
    pub provenance_state: String,
    pub content_available: bool,
    pub last_reviewed_at: Option<String>,
    pub last_reviewed_by: Option<String>,
    pub review_event_id: Option<String>,
    pub target_version: Option<String>,
    pub target_tag: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

/// Task row read strictly read-only from a Python Anvil v28 `state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonTaskRecord {
    pub id: String,
    pub feature_id: String,
    pub prd_id: String,
    pub title: String,
    pub description: String,
    pub status: String,
    pub closure_json: Option<String>,
    pub priority: String,
    pub task_type: String,
    pub dependencies_json: String,
    pub conflict_groups_json: String,
    pub scores_json: String,
    pub acceptance_criteria_json: String,
    pub implementation_notes_json: String,
    pub verification_json: String,
    pub likely_files_json: String,
    pub parent_task_id: Option<String>,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// Sanitized claim lease row read from a Python Anvil v28 `state.db` (omits session/worktree tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonClaimRecord {
    pub id: String,
    pub task_id: String,
    pub claimed_by: String,
    pub claim_type: String,
    pub status: String,
    pub generation: i64,
    pub bundle_claim_id: Option<String>,
    pub created_at: String,
    pub lease_expires_at: String,
    pub released_at: Option<String>,
    pub release_reason: Option<String>,
}

/// Sanitized bundle claim lease row read from a Python Anvil v28 `state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonBundleClaimRecord {
    pub id: String,
    pub bundle_id: String,
    pub prd_id: Option<String>,
    pub claimed_by: String,
    pub status: String,
    pub created_at: String,
    pub lease_expires_at: String,
    pub released_at: Option<String>,
    pub release_reason: Option<String>,
}

/// Foreign evidence record read from Python Anvil v28 `state.db` (retained as history only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonEvidenceRecord {
    pub id: String,
    pub task_id: String,
    pub claim_id: String,
    pub commands_run_json: String,
    pub files_changed_json: String,
    pub pr_url: Option<String>,
    pub commit_sha: Option<String>,
    pub proofs_json: String,
    pub category: String,
    pub submitted_at: String,
    pub submitted_by: String,
}

/// Foreign review record read from Python Anvil v28 `state.db` (retained as history only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonReviewRecord {
    pub id: String,
    pub target_kind: String,
    pub target_id: String,
    pub reviewed_by: String,
    pub decision: String,
    pub notes: Option<String>,
    pub rejection_category: Option<String>,
    pub rejection_reason_code: Option<String>,
    pub claim_id: Option<String>,
    pub supporting_evidence_digest: Option<String>,
    pub created_at: String,
}

/// Foreign architectural decision record read from Python Anvil v28 `state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonDecisionRecord {
    pub id: String,
    pub title: String,
    pub context: String,
    pub decision: String,
    pub consequences: String,
    pub created_at: String,
    pub related_tasks_json: String,
    pub related_features_json: String,
}

/// Foreign conflict group row read from Python Anvil v28 `state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonConflictGroupRecord {
    pub id: String,
    pub name: String,
    pub task_ids_json: String,
    pub reason: String,
}

/// Foreign sync mapping row read from Python Anvil v28 `state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonSyncMappingRecord {
    pub task_id: String,
    pub external_system: String,
    pub external_id: String,
    pub external_url: Option<String>,
    pub last_synced_at: String,
    pub sync_state: String,
    pub prd_id: Option<String>,
    pub entity_kind: String,
}

/// Extra column beyond the pinned Python v28 schema discovered via `PRAGMA table_info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonUnknownColumn {
    pub table: String,
    pub column: String,
}

/// Bounded extra value extracted from an unknown column for explicit non-secret archiving.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonUnknownColumnValue {
    pub table: String,
    pub column: String,
    pub row_id: String,
    pub value: String,
}

/// Complete read-only snapshot extracted from an isolated copy of a Python Anvil v28 `state.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonProjectSnapshot {
    pub schema_version: u32,
    pub project: Option<PythonProjectRecord>,
    pub prds: Vec<PythonPrdRecord>,
    pub tasks: Vec<PythonTaskRecord>,
    pub claims: Vec<PythonClaimRecord>,
    pub bundle_claims: Vec<PythonBundleClaimRecord>,
    pub evidence: Vec<PythonEvidenceRecord>,
    pub reviews: Vec<PythonReviewRecord>,
    pub decisions: Vec<PythonDecisionRecord>,
    pub conflict_groups: Vec<PythonConflictGroupRecord>,
    pub sync_mappings: Vec<PythonSyncMappingRecord>,
    pub foreign_event_count: u64,
    pub unknown_tables: Vec<String>,
    pub unknown_columns: Vec<PythonUnknownColumn>,
    pub unknown_column_values: Vec<PythonUnknownColumnValue>,
}

/// Read a pinned Python Anvil v28 `state.db` strictly read-only (`SQLITE_OPEN_READ_ONLY`,
/// `PRAGMA query_only = ON`) without mutating or migrating it.
///
/// Callers should pass an isolated scratch copy of the source `state.db` so zero `-shm`/`-wal`
/// sidecars are ever created inside the legacy source directory.
pub fn read_python_v28_snapshot_readonly(
    db_path: impl AsRef<Path>,
) -> Result<PythonProjectSnapshot, StoreError> {
    let db_path = db_path.as_ref();
    let meta = fs::symlink_metadata(db_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing symlink or non-regular Python state.db: {}",
                db_path.display()
            ),
        )));
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags)?;
    conn.pragma_update(None, "query_only", "ON")?;
    conn.pragma_update(None, "busy_timeout", 2_000i64)?;

    let user_version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    if user_version != PINNED_PYTHON_V28_SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchemaVersion {
            found: user_version,
            expected: PINNED_PYTHON_V28_SCHEMA_VERSION,
        });
    }

    let quick_check: String = conn.query_row("PRAGMA quick_check(1);", [], |row| row.get(0))?;
    if !quick_check.eq_ignore_ascii_case("ok") {
        return Err(StoreError::InvalidSchema(format!(
            "Python state.db failed integrity check: {}",
            redact_text(&quick_check)
        )));
    }

    let mut existing_tables: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        for row in rows {
            existing_tables.insert(row?);
        }
    }

    for required in REQUIRED_PYTHON_V28_TABLES {
        if !existing_tables.contains(*required) {
            return Err(StoreError::InvalidSchema(format!(
                "Python v{PINNED_PYTHON_V28_SCHEMA_VERSION} state.db is missing required table `{required}`"
            )));
        }
    }

    let pinned_set: BTreeSet<&str> = PINNED_PYTHON_V28_TABLES.iter().copied().collect();
    let unknown_tables: Vec<String> = existing_tables
        .iter()
        .filter(|name| !pinned_set.contains(name.as_str()))
        .cloned()
        .collect();

    let mut unknown_columns = Vec::new();
    let mut unknown_column_values = Vec::new();
    let mut unknown_values_total_bytes: usize = 0;
    for (table, expected_cols) in [
        ("projects", PINNED_PYTHON_PROJECTS_COLS),
        ("prds", PINNED_PYTHON_PRDS_COLS),
        ("tasks", PINNED_PYTHON_TASKS_COLS),
        ("claims", PINNED_PYTHON_CLAIMS_COLS),
        ("evidence", PINNED_PYTHON_EVIDENCE_COLS),
        ("reviews", PINNED_PYTHON_REVIEWS_COLS),
    ] {
        inspect_python_table_unknown_columns(
            &conn,
            table,
            expected_cols,
            &mut unknown_columns,
            &mut unknown_column_values,
            &mut unknown_values_total_bytes,
        )?;
    }

    let project = {
        let mut stmt = conn.prepare(
            "SELECT id, name, description, created_at, updated_at FROM projects ORDER BY id LIMIT 2",
        )?;
        let mut rows = stmt.query_map([], |row| {
            Ok(PythonProjectRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                created_at: row.get(3)?,
                updated_at: row.get(4)?,
            })
        })?;
        let first = match rows.next() {
            Some(r) => Some(r?),
            None => None,
        };
        if rows.next().is_some() {
            return Err(StoreError::InvalidSchema(
                "Python state.db contains multiple project rows; expected a single project"
                    .to_owned(),
            ));
        }
        first
    };

    let prds = {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_PRDS.saturating_add(1)).unwrap_or(257);
        let mut stmt = conn.prepare(
            "SELECT id, project_id, title, status, summary, revision, is_default, \
                    source_bytes, source_sha256, material_sha256, source_encoding, \
                    provenance_state, content_available, last_reviewed_at, last_reviewed_by, \
                    review_event_id, target_version, target_tag, created_at, updated_at \
             FROM prds ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            let is_default_i: i64 = row.get(6)?;
            let content_avail_i: i64 = row.get(12)?;
            Ok(PythonPrdRecord {
                id: row.get(0)?,
                project_id: row.get(1)?,
                title: row.get(2)?,
                status: row.get(3)?,
                summary: row.get(4)?,
                revision: row.get(5)?,
                is_default: is_default_i != 0,
                source_bytes: row.get(7)?,
                source_sha256: row.get(8)?,
                material_sha256: row.get(9)?,
                source_encoding: row.get(10)?,
                provenance_state: row.get(11)?,
                content_available: content_avail_i != 0,
                last_reviewed_at: row.get(13)?,
                last_reviewed_by: row.get(14)?,
                review_event_id: row.get(15)?,
                target_version: row.get(16)?,
                target_tag: row.get(17)?,
                created_at: row.get(18)?,
                updated_at: row.get(19)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let rec = r?;
            if let Some(ref b) = rec.source_bytes
                && b.len() > MAX_PRD_BYTES
            {
                return Err(StoreError::InvalidSchema(format!(
                    "Python PRD `{}` source_bytes exceeds maximum allowed size ({MAX_PRD_BYTES} bytes)",
                    redact_text(&rec.id)
                )));
            }
            out.push(rec);
            if out.len() > MAX_PYTHON_IMPORT_PRDS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_PRDS} PRDs"
                )));
            }
        }
        out
    };

    let tasks = {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_TASKS.saturating_add(1)).unwrap_or(4097);
        let mut stmt = conn.prepare(
            "SELECT id, feature_id, prd_id, title, description, status, closure, priority, \
                    task_type, dependencies, conflict_groups, scores, acceptance_criteria, \
                    implementation_notes, verification, likely_files, parent_task_id, revision, \
                    created_at, updated_at \
             FROM tasks ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(PythonTaskRecord {
                id: row.get(0)?,
                feature_id: row.get(1)?,
                prd_id: row.get(2)?,
                title: row.get(3)?,
                description: row.get(4)?,
                status: row.get(5)?,
                closure_json: row.get(6)?,
                priority: row.get(7)?,
                task_type: row.get(8)?,
                dependencies_json: row.get(9)?,
                conflict_groups_json: row.get(10)?,
                scores_json: row.get(11)?,
                acceptance_criteria_json: row.get(12)?,
                implementation_notes_json: row.get(13)?,
                verification_json: row.get(14)?,
                likely_files_json: row.get(15)?,
                parent_task_id: row.get(16)?,
                revision: row.get(17)?,
                created_at: row.get(18)?,
                updated_at: row.get(19)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if out.len() > MAX_PYTHON_IMPORT_TASKS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_TASKS} tasks"
                )));
            }
        }
        out
    };

    let claims = {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_RECORDS.saturating_add(1)).unwrap_or(8193);
        let mut stmt = conn.prepare(
            "SELECT id, task_id, claimed_by, claim_type, status, generation, bundle_claim_id, \
                    created_at, lease_expires_at, released_at, release_reason \
             FROM claims ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(PythonClaimRecord {
                id: row.get(0)?,
                task_id: row.get(1)?,
                claimed_by: row.get(2)?,
                claim_type: row.get(3)?,
                status: row.get(4)?,
                generation: row.get(5)?,
                bundle_claim_id: row.get(6)?,
                created_at: row.get(7)?,
                lease_expires_at: row.get(8)?,
                released_at: row.get(9)?,
                release_reason: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if out.len() > MAX_PYTHON_IMPORT_RECORDS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_RECORDS} claims"
                )));
            }
        }
        out
    };

    let bundle_claims = {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_AUX_RECORDS.saturating_add(1)).unwrap_or(2049);
        let mut stmt = conn.prepare(
            "SELECT bc.id, bc.bundle_id, eb.prd_id, bc.claimed_by, bc.status, \
                    bc.created_at, bc.lease_expires_at, bc.released_at, bc.release_reason \
             FROM bundle_claims bc \
             LEFT JOIN execution_bundles eb ON eb.id = bc.bundle_id \
             ORDER BY bc.id LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(PythonBundleClaimRecord {
                id: row.get(0)?,
                bundle_id: row.get(1)?,
                prd_id: row.get(2)?,
                claimed_by: row.get(3)?,
                status: row.get(4)?,
                created_at: row.get(5)?,
                lease_expires_at: row.get(6)?,
                released_at: row.get(7)?,
                release_reason: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if out.len() > MAX_PYTHON_IMPORT_AUX_RECORDS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_AUX_RECORDS} bundle_claims"
                )));
            }
        }
        out
    };

    let evidence = {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_RECORDS.saturating_add(1)).unwrap_or(8193);
        let mut stmt = conn.prepare(
            "SELECT id, task_id, claim_id, commands_run, files_changed, pr_url, commit_sha, \
                    proofs, category, submitted_at, submitted_by \
             FROM evidence ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(PythonEvidenceRecord {
                id: row.get(0)?,
                task_id: row.get(1)?,
                claim_id: row.get(2)?,
                commands_run_json: row.get(3)?,
                files_changed_json: row.get(4)?,
                pr_url: row.get(5)?,
                commit_sha: row.get(6)?,
                proofs_json: row.get(7)?,
                category: row.get(8)?,
                submitted_at: row.get(9)?,
                submitted_by: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if out.len() > MAX_PYTHON_IMPORT_RECORDS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_RECORDS} evidence rows"
                )));
            }
        }
        out
    };

    let reviews = {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_RECORDS.saturating_add(1)).unwrap_or(8193);
        let mut stmt = conn.prepare(
            "SELECT id, target_kind, target_id, reviewed_by, decision, notes, \
                    rejection_category, rejection_reason_code, claim_id, \
                    supporting_evidence_digest, created_at \
             FROM reviews ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(PythonReviewRecord {
                id: row.get(0)?,
                target_kind: row.get(1)?,
                target_id: row.get(2)?,
                reviewed_by: row.get(3)?,
                decision: row.get(4)?,
                notes: row.get(5)?,
                rejection_category: row.get(6)?,
                rejection_reason_code: row.get(7)?,
                claim_id: row.get(8)?,
                supporting_evidence_digest: row.get(9)?,
                created_at: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if out.len() > MAX_PYTHON_IMPORT_RECORDS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_RECORDS} review rows"
                )));
            }
        }
        out
    };

    let decisions = if existing_tables.contains("decisions") {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_AUX_RECORDS.saturating_add(1)).unwrap_or(2049);
        let mut stmt = conn.prepare(
            "SELECT id, title, context, decision, consequences, created_at, related_tasks, related_features \
             FROM decisions ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(PythonDecisionRecord {
                id: row.get(0)?,
                title: row.get(1)?,
                context: row.get(2)?,
                decision: row.get(3)?,
                consequences: row.get(4)?,
                created_at: row.get(5)?,
                related_tasks_json: row.get(6)?,
                related_features_json: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if out.len() > MAX_PYTHON_IMPORT_AUX_RECORDS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_AUX_RECORDS} decision rows"
                )));
            }
        }
        out
    } else {
        Vec::new()
    };

    let conflict_groups = if existing_tables.contains("conflict_groups") {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_AUX_RECORDS.saturating_add(1)).unwrap_or(2049);
        let mut stmt = conn.prepare(
            "SELECT id, name, task_ids, reason FROM conflict_groups ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(PythonConflictGroupRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                task_ids_json: row.get(2)?,
                reason: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if out.len() > MAX_PYTHON_IMPORT_AUX_RECORDS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_AUX_RECORDS} conflict_groups"
                )));
            }
        }
        out
    } else {
        Vec::new()
    };

    let sync_mappings = if existing_tables.contains("sync_mappings") {
        let limit = i64::try_from(MAX_PYTHON_IMPORT_RECORDS.saturating_add(1)).unwrap_or(8193);
        let mut stmt = conn.prepare(
            "SELECT task_id, external_system, external_id, external_url, last_synced_at, \
                    sync_state, prd_id, entity_kind \
             FROM sync_mappings ORDER BY task_id, external_system LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(PythonSyncMappingRecord {
                task_id: row.get(0)?,
                external_system: row.get(1)?,
                external_id: row.get(2)?,
                external_url: row.get(3)?,
                last_synced_at: row.get(4)?,
                sync_state: row.get(5)?,
                prd_id: row.get(6)?,
                entity_kind: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
            if out.len() > MAX_PYTHON_IMPORT_RECORDS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python state.db exceeds maximum of {MAX_PYTHON_IMPORT_RECORDS} sync_mappings"
                )));
            }
        }
        out
    } else {
        Vec::new()
    };

    let foreign_event_count_i64: i64 =
        conn.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
    let foreign_event_count = u64::try_from(foreign_event_count_i64).unwrap_or(0);

    Ok(PythonProjectSnapshot {
        schema_version: user_version,
        project,
        prds,
        tasks,
        claims,
        bundle_claims,
        evidence,
        reviews,
        decisions,
        conflict_groups,
        sync_mappings,
        foreign_event_count,
        unknown_tables,
        unknown_columns,
        unknown_column_values,
    })
}

fn is_safe_sql_ident(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn inspect_python_table_unknown_columns(
    conn: &Connection,
    table: &str,
    expected_cols: &[&str],
    unknown_columns: &mut Vec<PythonUnknownColumn>,
    unknown_column_values: &mut Vec<PythonUnknownColumnValue>,
    total_bytes: &mut usize,
) -> Result<(), StoreError> {
    let expected: BTreeSet<&str> = expected_cols.iter().copied().collect();
    let sql = format!("PRAGMA table_info({table});");
    let mut stmt = conn.prepare(&sql)?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;

    for col in cols {
        if expected.contains(col.as_str()) {
            continue;
        }
        if !is_safe_sql_ident(&col) {
            return Err(StoreError::InvalidSchema(format!(
                "Python table `{table}` contains uninspectable unknown column name `{}`",
                redact_text(&col)
            )));
        }
        unknown_columns.push(PythonUnknownColumn {
            table: table.to_owned(),
            column: col.clone(),
        });

        let remaining = MAX_PYTHON_ARCHIVED_EXTRAS.saturating_sub(unknown_column_values.len());
        let query_limit = i64::try_from(remaining.saturating_add(1)).unwrap_or(257);
        let max_val_bytes_i64 = i64::try_from(MAX_PYTHON_UNKNOWN_VALUE_BYTES).unwrap_or(16_384);
        let q = format!(
            "SELECT CAST(id AS TEXT), LENGTH(CAST(\"{col}\" AS BLOB)), \
                    CASE WHEN LENGTH(CAST(\"{col}\" AS BLOB)) <= ?1 THEN CAST(\"{col}\" AS TEXT) ELSE NULL END \
             FROM {table} WHERE \"{col}\" IS NOT NULL ORDER BY id LIMIT ?2"
        );
        let mut val_stmt = conn.prepare(&q)?;
        let rows = val_stmt.query_map(params![max_val_bytes_i64, query_limit], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        for r in rows {
            let (row_id, byte_len_i64, maybe_val) = r?;
            if unknown_column_values.len() >= MAX_PYTHON_ARCHIVED_EXTRAS {
                return Err(StoreError::InvalidSchema(format!(
                    "Python table `{table}` unknown column `{col}` exceeds bounded archive row cap ({MAX_PYTHON_ARCHIVED_EXTRAS})"
                )));
            }
            let byte_len = usize::try_from(byte_len_i64).unwrap_or(usize::MAX);
            if byte_len > MAX_PYTHON_UNKNOWN_VALUE_BYTES {
                return Err(StoreError::InvalidSchema(format!(
                    "Python table `{table}` unknown column `{col}` value exceeds maximum bounded size ({MAX_PYTHON_UNKNOWN_VALUE_BYTES} bytes)"
                )));
            }
            let value = maybe_val.unwrap_or_default();
            if value.len() > MAX_PYTHON_UNKNOWN_VALUE_BYTES
                || total_bytes.saturating_add(value.len()) > MAX_PYTHON_UNKNOWN_TOTAL_BYTES
            {
                return Err(StoreError::InvalidSchema(format!(
                    "Python table `{table}` unknown column `{col}` exceeds total archived byte budget ({MAX_PYTHON_UNKNOWN_TOTAL_BYTES} bytes)"
                )));
            }
            *total_bytes = total_bytes.saturating_add(value.len());
            unknown_column_values.push(PythonUnknownColumnValue {
                table: table.to_owned(),
                column: col.clone(),
                row_id,
                value,
            });
        }
    }
    Ok(())
}

/// Result of a zero-write read-only preview check for active, stale, or unverifiable source claims (`T020`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceClaimPreviewStatus {
    /// Zero active, stale, or unverifiable source claims detected for the inspected scope.
    Clear,
    /// One or more active task or bundle claims block importing this source/PRD.
    Blocked { blockers: Vec<ActiveClaimBlocker> },
    /// Claim state cannot be verified (for example, uncheckpointed WAL, stale claim, or corrupt log).
    Unverifiable { reason: String },
}

/// Inspect active claims in a native Rust `events.jsonl` strictly in memory (zero disk writes,
/// zero SQLite opens on disk, zero `-shm`/`-wal` creation).
pub fn inspect_rust_events_claims_in_memory(
    events_path: impl AsRef<Path>,
) -> SourceClaimPreviewStatus {
    let path = events_path.as_ref();
    let events = match read_and_verify_event_log(path) {
        Ok(evs) if !evs.is_empty() => evs,
        Ok(_) => {
            return SourceClaimPreviewStatus::Unverifiable {
                reason: "events.jsonl is empty; source claims cannot be verified".to_owned(),
            };
        }
        Err(err) => {
            return SourceClaimPreviewStatus::Unverifiable {
                reason: format!(
                    "events.jsonl failed verification: {}",
                    redact_text(&err.to_string())
                ),
            };
        }
    };

    let replay_res = (|| -> Result<crate::CanonicalStateSnapshot, StoreError> {
        let mut mem = Connection::open_in_memory()?;
        mem.pragma_update(None, "foreign_keys", "ON")?;
        mem.execute_batch(SCHEMA_V2_DDL)?;
        mem.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        {
            let tx = mem.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for (_line, ev) in &events {
                projection::apply_event_to_tx(&tx, ev)?;
            }
            tx.commit()?;
        }
        projection::build_canonical_snapshot(&mut mem)
    })();

    match replay_res {
        Ok(snapshot) => {
            let blockers = snapshot.active_claim_blockers(None);
            if blockers.is_empty() {
                SourceClaimPreviewStatus::Clear
            } else {
                SourceClaimPreviewStatus::Blocked { blockers }
            }
        }
        Err(err) => SourceClaimPreviewStatus::Unverifiable {
            reason: format!(
                "events.jsonl in-memory replay failed: {}",
                redact_text(&err.to_string())
            ),
        },
    }
}

/// Inspect active, stale, or unverifiable claims in a Python Anvil v28 `state.db` strictly
/// read-only via SQLite `immutable=1` URI (zero disk writes, zero `-shm`/`-wal`, zero OS locks).
///
/// Synthetic header-only test fixtures lacking `claims`/`tasks` tables return `Clear` in preview
/// (while `--stage` and `--apply` still fail closed on missing required tables).
pub fn inspect_python_v28_claims_immutable(
    db_path: impl AsRef<Path>,
    prd_filter: Option<&str>,
) -> SourceClaimPreviewStatus {
    let db_path = db_path.as_ref();
    let meta = match fs::symlink_metadata(db_path) {
        Ok(m) => m,
        Err(err) => {
            return SourceClaimPreviewStatus::Unverifiable {
                reason: format!("unable to stat Python state.db: {err}"),
            };
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return SourceClaimPreviewStatus::Unverifiable {
            reason: "refusing symlink or non-regular Python state.db".to_owned(),
        };
    }

    // Check `-wal` and `-shm` sidecars strictly read-only BEFORE opening `immutable=1`.
    for suffix in ["-wal", "-shm"] {
        let mut sidecar_os = db_path.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        let sidecar_path = PathBuf::from(sidecar_os);
        match fs::symlink_metadata(&sidecar_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!("unable to stat SQLite {suffix} sidecar: {err}"),
                };
            }
            Ok(sidecar_meta) => {
                if sidecar_meta.file_type().is_symlink() || !sidecar_meta.is_file() {
                    return SourceClaimPreviewStatus::Unverifiable {
                        reason: format!("refusing symlink or non-regular state.db{suffix} sidecar"),
                    };
                }
                if suffix == "-wal" && sidecar_meta.len() > 0 {
                    return SourceClaimPreviewStatus::Unverifiable {
                        reason: format!(
                            "source state.db has an uncheckpointed -wal sidecar ({} bytes); claims cannot be verified",
                            sidecar_meta.len()
                        ),
                    };
                }
            }
        }
    }

    let uri = build_sqlite_immutable_readonly_uri(db_path);
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = match Connection::open_with_flags(&uri, flags) {
        Ok(c) => c,
        Err(err) => {
            return SourceClaimPreviewStatus::Unverifiable {
                reason: format!("unable to inspect Python state.db read-only: {err}"),
            };
        }
    };
    let _ = conn.pragma_update(None, "query_only", "ON");

    let table_count: i64 = match conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
        [],
        |row| row.get(0),
    ) {
        Ok(c) => c,
        Err(err) => {
            return SourceClaimPreviewStatus::Unverifiable {
                reason: format!("unable to inspect Python sqlite_master table list: {err}"),
            };
        }
    };
    if table_count == 0 {
        return SourceClaimPreviewStatus::Clear;
    }

    let has_claims_table = match conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'claims'",
            [],
            |_| Ok(true),
        )
        .optional()
    {
        Ok(Some(true)) => true,
        Ok(_) => false,
        Err(err) => {
            return SourceClaimPreviewStatus::Unverifiable {
                reason: format!("unable to inspect Python sqlite_master for claims table: {err}"),
            };
        }
    };
    let has_tasks_table = match conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'tasks'",
            [],
            |_| Ok(true),
        )
        .optional()
    {
        Ok(Some(true)) => true,
        Ok(_) => false,
        Err(err) => {
            return SourceClaimPreviewStatus::Unverifiable {
                reason: format!("unable to inspect Python sqlite_master for tasks table: {err}"),
            };
        }
    };
    if !has_claims_table || !has_tasks_table {
        return SourceClaimPreviewStatus::Unverifiable {
            reason: "Python state.db has partial schema missing required `claims` or `tasks` table; claims cannot be verified".to_owned(),
        };
    }

    let matches_prd_scope = |raw_prd: Option<&str>| -> bool {
        let Some(flt) = prd_filter else {
            return true;
        };
        let Some(pid) = raw_prd else {
            return true;
        };
        if pid == flt {
            return true;
        }
        let prefixed = if pid.starts_with("PRD-") {
            pid.to_owned()
        } else {
            format!("PRD-{pid}")
        };
        prefixed == flt
    };

    let mut blockers: Vec<ActiveClaimBlocker> = Vec::new();
    let mut active_task_ids: BTreeSet<String> = BTreeSet::new();

    const CLAIMS_PREVIEW_CAP: usize = 4096;
    const BUNDLE_CLAIMS_PREVIEW_CAP: usize = 2048;
    const ACTIVE_TASKS_PREVIEW_CAP: usize = 256;

    {
        let mut stmt = match conn.prepare(
            "SELECT c.id, c.task_id, t.prd_id, c.claimed_by, c.status \
             FROM claims c LEFT JOIN tasks t ON t.id = c.task_id \
             ORDER BY c.id LIMIT 4097",
        ) {
            Ok(s) => s,
            Err(err) => {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!("unable to prepare Python claims preview query: {err}"),
                };
            }
        };
        let rows = match stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        }) {
            Ok(r) => r,
            Err(err) => {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!("unable to execute Python claims preview query: {err}"),
                };
            }
        };
        let mut seen_claims: usize = 0;
        for r in rows {
            seen_claims = seen_claims.saturating_add(1);
            if seen_claims > CLAIMS_PREVIEW_CAP {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!(
                        "Python claims table exceeds preview inspection cap of {CLAIMS_PREVIEW_CAP} rows"
                    ),
                };
            }
            let Ok((cid, tid, pid, holder, status)) = r else {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: "corrupt claims row in Python state.db".to_owned(),
                };
            };
            if !matches_prd_scope(pid.as_deref()) {
                continue;
            }
            let norm = status.trim().to_ascii_lowercase();
            if norm == "active" {
                active_task_ids.insert(tid.clone());
                blockers.push(ActiveClaimBlocker {
                    kind: ActiveClaimBlockerKind::TaskClaim,
                    claim_id: redact_text(&cid),
                    prd_id: pid.as_deref().and_then(|p| PrdId::new(p).ok()),
                    task_id: TaskId::new(&tid).ok(),
                    bundle_id: None,
                    holder: ActorId::new(&holder).ok(),
                    file_path: None,
                });
            } else if !matches!(
                norm.as_str(),
                "released" | "force_released" | "expired" | "completed"
            ) {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!(
                        "Python task claim `{}` has non-terminal or unrecognized status `{}`",
                        redact_text(&cid),
                        redact_text(&status)
                    ),
                };
            }
        }
    }

    let has_bundle_claims = match conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'bundle_claims'",
            [],
            |_| Ok(true),
        )
        .optional()
    {
        Ok(Some(true)) => true,
        Ok(_) => false,
        Err(err) => {
            return SourceClaimPreviewStatus::Unverifiable {
                reason: format!(
                    "unable to inspect Python sqlite_master for bundle_claims table: {err}"
                ),
            };
        }
    };
    if has_bundle_claims {
        let mut stmt = match conn.prepare(
            "SELECT bc.id, bc.bundle_id, eb.prd_id, bc.claimed_by, bc.status \
             FROM bundle_claims bc LEFT JOIN execution_bundles eb ON eb.id = bc.bundle_id \
             ORDER BY bc.id LIMIT 2049",
        ) {
            Ok(s) => s,
            Err(err) => {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!("unable to prepare Python bundle_claims preview query: {err}"),
                };
            }
        };
        let rows = match stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        }) {
            Ok(r) => r,
            Err(err) => {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!("unable to execute Python bundle_claims preview query: {err}"),
                };
            }
        };
        let mut seen_bundle_claims: usize = 0;
        for r in rows {
            seen_bundle_claims = seen_bundle_claims.saturating_add(1);
            if seen_bundle_claims > BUNDLE_CLAIMS_PREVIEW_CAP {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!(
                        "Python bundle_claims table exceeds preview inspection cap of {BUNDLE_CLAIMS_PREVIEW_CAP} rows"
                    ),
                };
            }
            let Ok((bcid, bid, pid, holder, status)) = r else {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: "corrupt bundle_claims row in Python state.db".to_owned(),
                };
            };
            if !matches_prd_scope(pid.as_deref()) {
                continue;
            }
            let norm = status.trim().to_ascii_lowercase();
            if norm == "active" {
                blockers.push(ActiveClaimBlocker {
                    kind: ActiveClaimBlockerKind::BundleClaim,
                    claim_id: redact_text(&bcid),
                    prd_id: pid.as_deref().and_then(|p| PrdId::new(p).ok()),
                    task_id: None,
                    bundle_id: Some(redact_text(&bid)),
                    holder: ActorId::new(&holder).ok(),
                    file_path: None,
                });
            } else if !matches!(
                norm.as_str(),
                "released" | "force_released" | "expired" | "completed"
            ) {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!(
                        "Python bundle claim `{}` has non-terminal or unrecognized status `{}`",
                        redact_text(&bcid),
                        redact_text(&status)
                    ),
                };
            }
        }
    }

    if !blockers.is_empty() {
        return SourceClaimPreviewStatus::Blocked { blockers };
    }

    {
        let mut stmt = match conn.prepare(
            "SELECT id, prd_id, status FROM tasks WHERE lower(status) IN ('claimed', 'in_progress') ORDER BY id LIMIT 257",
        ) {
            Ok(s) => s,
            Err(err) => {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!("unable to prepare Python active-tasks preview query: {err}"),
                };
            }
        };
        let rows = match stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        }) {
            Ok(r) => r,
            Err(err) => {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!("unable to execute Python active-tasks preview query: {err}"),
                };
            }
        };
        let mut seen_active_tasks: usize = 0;
        for r in rows {
            seen_active_tasks = seen_active_tasks.saturating_add(1);
            if seen_active_tasks > ACTIVE_TASKS_PREVIEW_CAP {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!(
                        "Python active tasks exceed preview inspection cap of {ACTIVE_TASKS_PREVIEW_CAP} rows"
                    ),
                };
            }
            let Ok((tid, pid, status)) = r else {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: "corrupt tasks row in Python state.db".to_owned(),
                };
            };
            if matches_prd_scope(Some(&pid)) && !active_task_ids.contains(&tid) {
                return SourceClaimPreviewStatus::Unverifiable {
                    reason: format!(
                        "Python task `{}` has status `{}` without a verifiable active claim row",
                        redact_text(&tid),
                        redact_text(&status)
                    ),
                };
            }
        }
    }

    SourceClaimPreviewStatus::Clear
}

fn build_sqlite_immutable_readonly_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut encoded = String::with_capacity(raw.len() + 32);
    encoded.push_str("file:");
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            '\\' => encoded.push('/'),
            other => encoded.push(other),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    encoded
}
