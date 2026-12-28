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
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{PrdConflictDetails, PrdConflictKind, StoreError};
use crate::projection;
use crate::schema::SCHEMA_VERSION;
use crate::snapshot::{
    EvidenceAttemptView, PrdRequirementStatus, PrdRequirementView, PrdRevisionView, PrdView,
    TaskView,
};
use crate::store::{
    AuditKind, AuditRecord, EVENTS_LOG_FILENAME, ExpectedPrdRevision, ReadOnlyStore,
    RegularOpenMode, STATE_DB_FILENAME, STATE_LOCK_FILENAME, Store, ensure_real_directory,
    inspect_regular_file, open_regular_file, open_store_db, sync_dir,
};

/// Subdirectory inside a state directory holding atomically synced managed PRD source files.
pub const MANAGED_PRDS_DIRNAME: &str = "prds";
/// Subdirectory inside a state directory holding immutable content-addressed verified copies
/// of submitted PRD Markdown bytes (`T007`).
pub const VERIFIED_PRD_SOURCES_DIRNAME: &str = "prd-sources";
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
const FRESH_STATE_HINT: &str =
    "To start fresh, choose a separate empty `.anvil-rs` directory outside `.anvil`.";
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
    reject_legacy_root(raw)?;
    let canonical = anvil_core::canonicalize_local_path(raw)?;
    reject_legacy_root(&canonical)?;
    if !canonical.is_dir() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("repository path is not a directory: {}", raw.display()),
        )));
    }

    if let Some(main_root) = resolve_linked_worktree_main_root(&canonical) {
        reject_legacy_root(&main_root)?;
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
    if path_has_legacy_dot_anvil_component(&gitdir_abs) {
        return None;
    }
    let canonical_gitdir = anvil_core::canonicalize_local_path(&gitdir_abs).ok()?;
    if path_has_legacy_dot_anvil_component(&canonical_gitdir) || !canonical_gitdir.is_dir() {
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
        if path_has_legacy_dot_anvil_component(&joined) {
            return None;
        }
        anvil_core::canonicalize_local_path(&joined).ok()?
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
    let main_root = anvil_core::canonicalize_local_path(common_git_dir.parent()?).ok()?;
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

/// The Python state namespace is reserved even on case-insensitive filesystems.
#[must_use]
pub fn path_has_legacy_dot_anvil_component(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(seg) => {
            seg.eq_ignore_ascii_case(std::ffi::OsStr::new(LEGACY_ANVIL_STATE_DIRNAME))
        }
        _ => false,
    })
}

/// macOS aliases these system directories to their counterparts under /private.
/// Other top-level symlinks have no special status when validating state paths.
#[must_use]
pub fn is_system_directory_alias(path: &Path) -> bool {
    cfg!(target_os = "macos")
        && matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
        && path.is_dir()
        && fs::canonicalize(path).is_ok_and(|target| {
            path.file_name()
                .is_some_and(|name| target == Path::new("/private").join(name))
        })
}

/// Accept only real directories or verified system aliases as *ancestors*.
/// The state or configuration target itself must never be a symlink.
#[must_use]
pub fn is_directory_ancestor(path: &Path, metadata: &fs::Metadata) -> bool {
    metadata.is_dir() || (metadata.is_symlink() && is_system_directory_alias(path))
}

fn reject_legacy_root(path: &Path) -> Result<(), StoreError> {
    if path_has_legacy_dot_anvil_component(path) {
        return Err(invalid_path_input(format!(
            "refusing legacy `.anvil` path. {FRESH_STATE_HINT}"
        )));
    }
    Ok(())
}

/// Guard each native store open, including state paths retained between web requests.
/// Do not read database contents here. Opening and replay have their own integrity checks.
pub(crate) fn validate_native_state_path(path: &Path) -> Result<(), StoreError> {
    validate_path_syntax(path, "state directory")?;
    reject_legacy_root(path)?;
    let absolute = std::path::absolute(path)?;
    reject_legacy_root(&absolute)?;
    validate_directory_target_no_symlinks(&absolute, "state directory")
}

/// Validate the local configuration directory before discovery, even for home or direct layouts.
pub fn local_rust_state_dir(canonical_root: &Path) -> Result<PathBuf, StoreError> {
    reject_legacy_root(canonical_root)?;
    let state_dir = canonical_root.join(ANVIL_STATE_DIRNAME);
    validate_directory_target_no_symlinks(&state_dir, "local state directory")?;
    Ok(state_dir)
}

/// Detect native state markers without following a symlink to another state directory.
#[must_use]
pub fn is_initialized_state_dir(dir: &Path) -> bool {
    !path_has_legacy_dot_anvil_component(dir)
        && fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir())
        && [EVENTS_LOG_FILENAME, STATE_DB_FILENAME]
            .iter()
            .any(|name| fs::symlink_metadata(dir.join(name)).is_ok_and(|meta| meta.is_file()))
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

fn validate_directory_target_no_symlinks(path: &Path, label: &str) -> Result<(), StoreError> {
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
                        if !is_directory_ancestor(ancestor, &meta) {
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
            if !is_filesystem_root(ancestor) {
                let meta = fs::symlink_metadata(ancestor)?;
                if !is_directory_ancestor(ancestor, &meta) {
                    return Err(invalid_path_input(format!(
                        "refusing symlink or non-directory ancestor for {label}: {}",
                        ancestor.display()
                    )));
                }
            }
            parent_cursor = ancestor.parent();
        }

        let canonical = anvil_core::canonicalize_local_path(&existing)?;
        if path_has_legacy_dot_anvil_component(&canonical) {
            return Err(invalid_path_input(format!(
                "refusing canonical legacy `.anvil` destination as {label}: {}. {FRESH_STATE_HINT}",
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

    let verified_entry = state_dir.join(VERIFIED_PRD_SOURCES_DIRNAME);
    match fs::symlink_metadata(&verified_entry) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(invalid_path_input(format!(
                    "refusing symlink or non-directory verified prd-sources path: {}",
                    verified_entry.display()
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
                    "refusing legacy or incompatible state database at {} (SQLite user_version={version}, expected Rust v{SCHEMA_VERSION}). {FRESH_STATE_HINT}",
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
                "refusing legacy database ({legacy_db}) in direct state directory {}. {FRESH_STATE_HINT}",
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
                "refusing oversized first line in event log at {}. {FRESH_STATE_HINT}",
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
        let first_non_empty = std::str::from_utf8(raw_line).map_err(|err| {
            invalid_path_input(format!(
                "refusing non-UTF-8 event log at {} ({err})",
                events_path.display()
            ))
        })?;
        if serde_json::from_str::<Event>(first_non_empty).is_err() {
            return Err(invalid_path_input(format!(
                "refusing legacy or invalid Rust event log at {}. {FRESH_STATE_HINT}",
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
        validate_directory_target_no_symlinks(explicit, ANVIL_RS_HOME_ENV)?;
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
    validate_directory_target_no_symlinks(&rust_home, "Rust home directory")?;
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
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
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
            "refusing legacy `.anvil` destination as direct Rust state_dir: {}. {FRESH_STATE_HINT}",
            path.display()
        )));
    }
    if path_has_dot_git_component(path) {
        return Err(invalid_path_input(format!(
            "refusing `.git` destination as direct Rust state_dir: {}",
            path.display()
        )));
    }
    validate_directory_target_no_symlinks(path, "state_dir")?;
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
            validate_directory_target_no_symlinks(rh, "rust_home")?;
            let ws_dir = rh.join("workspaces").join(&workspace_key);
            let st_dir = ws_dir.join(ANVIL_STATE_DIRNAME);
            validate_directory_target_no_symlinks(&st_dir, "home state directory")?;
            (ws_dir, st_dir)
        }
        StateLayout::Local => {
            let st_dir = local_rust_state_dir(&canonical_repo_root)?;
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
    fn load(conn: &Connection, prd_id: &PrdId) -> Result<Self, StoreError> {
        let prd = projection::load_prd(conn, prd_id)?;
        let revisions = projection::list_prd_revisions(conn, Some(prd_id))?;
        let all_requirements = projection::list_prd_requirements(conn, Some(prd_id), false)?;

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

        Ok(Self {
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

    /// Only manually created PRDs may lack a managed source. A parsed
    /// source must match both the material and the projected rich context.
    #[must_use]
    pub fn matches_managed_source(&self, source: Option<&ParsedPrd>) -> bool {
        match source {
            Some(parsed) => {
                self.current.material_sha256.as_ref() == Some(&parsed.material_sha256)
                    && self.current_rich_context(&parsed.source_sha256)
                        == Some(&parsed.rich_context)
            }
            None => self.current.material_sha256.is_none(),
        }
    }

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
    /// Optional prerequisite PRD IDs declared by this PRD revision (`R011`).
    pub prerequisites: Vec<PrdId>,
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
            prerequisites: parsed.prerequisites.clone(),
        }
    }
}

/// Expected current state of a PRD before a guarded create or source replacement (`T001`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrdWriteBase {
    /// Expect the PRD to not exist yet (create-only).
    Absent,
    /// Expect the PRD to exist at this exact `(revision, source_sha256)`.
    Revision(ExpectedPrdRevision),
}

impl PrdWriteBase {
    /// Construct a `Revision` base from an inspected [`PrdView`].
    #[must_use]
    pub fn from_prd(prd: &PrdView) -> Self {
        Self::Revision(ExpectedPrdRevision::from_prd(prd))
    }

    /// Construct a `Revision` base from an explicit revision number and source SHA-256.
    #[must_use]
    pub fn revision(expected_revision: u64, expected_source_sha256: impl Into<String>) -> Self {
        Self::Revision(ExpectedPrdRevision {
            expected_revision,
            expected_source_sha256: expected_source_sha256.into(),
        })
    }
}

/// Policy for handling a locally diverged editable managed PRD file `<state_dir>/prds/<prd_id>.md`
/// during a guarded PRD write (`T007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DivergentLocalPolicy {
    /// Refuse with [`StoreError::PrdConflict`] (`LocalSourceDiverged`) if the editable managed
    /// file exists and its SHA-256 differs from the current submitted `content_sha256`.
    #[default]
    RejectIfDiverged,
    /// Explicitly allow submitting or replacing a locally diverged editable managed file
    /// (still requires a valid [`PrdWriteBase`] and final input-bytes verification).
    AllowExplicitLocalSubmit,
}

/// Provenance of the verified submitted Markdown bytes returned by `read_verified_prd_source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedPrdSourceOrigin {
    /// Loaded from the immutable managed verified copy (`<state_dir>/prd-sources/<sha256>.md`).
    VerifiedCopy,
    /// Legacy fallback: no verified copy existed yet, and the editable managed file
    /// `<state_dir>/prds/<prd_id>.md` matched the recorded `content_sha256`.
    LegacyManagedFile,
}

/// Exact verified submitted Markdown bytes and base identity for a PRD (`T007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrdSource {
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Authoritative current PRD revision number.
    pub revision: u64,
    /// Authoritative current submitted Markdown SHA-256 digest (lowercase hex).
    pub source_sha256: String,
    /// Authoritative current material SHA-256 digest, if present.
    pub material_sha256: Option<String>,
    /// Authoritative current PRD lifecycle status.
    pub status: PrdStatus,
    /// Exact verified submitted Markdown bytes (validated UTF-8, matching `source_sha256`).
    pub bytes: Vec<u8>,
    /// Exact verified submitted Markdown UTF-8 text (identical to `bytes`).
    pub markdown: String,
    /// Where the verified bytes were loaded from (`VerifiedCopy` vs `LegacyManagedFile`).
    pub origin: VerifiedPrdSourceOrigin,
    /// Path to the user-editable managed file `<state_dir>/prds/<prd_id>.md`.
    pub editable_path: PathBuf,
    /// SHA-256 of the editable managed file if it currently exists as a readable regular file.
    pub editable_sha256: Option<String>,
    /// True when the editable managed file is missing or its SHA-256 differs from `source_sha256`.
    pub editable_diverged: bool,
}

impl VerifiedPrdSource {
    /// Construct an [`ExpectedPrdRevision`] base identity from this verified source.
    #[must_use]
    pub fn expected_base(&self) -> ExpectedPrdRevision {
        ExpectedPrdRevision {
            expected_revision: self.revision,
            expected_source_sha256: self.source_sha256.clone(),
        }
    }
}

/// Full approved PRD revision loaded strictly from the persisted approval snapshot
/// (`prds.approved_markdown`) and parsed deterministically (`T101`/`T002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedPrdRevision {
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Authoritative approved PRD revision number (`>= 1`).
    pub revision: u64,
    /// Exact lowercase SHA-256 hex digest of `markdown`.
    pub source_sha256: String,
    /// Optional title-invariant material SHA-256 captured when approved.
    pub material_sha256: Option<String>,
    /// Exact approved Markdown UTF-8 text stored in the approval snapshot.
    pub markdown: String,
    /// Parsed PRD derived deterministically from `markdown`.
    pub parsed: ParsedPrd,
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
        /// Non-fatal warnings (for example, referenced prerequisites not yet submitted).
        warnings: Vec<String>,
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
        /// Non-fatal warnings (for example, referenced prerequisites not yet submitted).
        warnings: Vec<String>,
    },
    /// Source content and metadata matched the current revision; recorded an idempotent
    /// no-op in `audit.jsonl` without demoting approval or writing to `events.jsonl`.
    Unchanged {
        /// Path to the managed PRD file (re-synced atomically if absent/drifted).
        managed_path: PathBuf,
        /// Current unchanged PRD view.
        prd: PrdView,
        /// Non-fatal warnings (for example, referenced prerequisites not yet submitted).
        warnings: Vec<String>,
    },
}

impl PrdSyncOutcome {
    /// Borrow non-fatal warnings produced during PRD sync (such as missing prerequisites).
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        match self {
            Self::Created { warnings, .. }
            | Self::Revised { warnings, .. }
            | Self::Unchanged { warnings, .. } => warnings,
        }
    }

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

fn list_tasks_for_existing_prd(
    conn: &Connection,
    prd_id: &PrdId,
) -> Result<Vec<TaskView>, StoreError> {
    projection::load_prd(conn, prd_id)?;
    projection::list_tasks_for_prd(conn, prd_id)
}

impl ReadOnlyStore {
    /// List all tasks partitioned under `prd_id`, ordered by `task_id`.
    pub fn list_tasks_for_prd(&self, prd_id: &PrdId) -> Result<Vec<TaskView>, StoreError> {
        list_tasks_for_existing_prd(&self.conn, prd_id)
    }

    /// Load the complete 4-tuple approval lineage and requirement history for `prd_id`.
    pub fn get_prd_lineage(&self, prd_id: &PrdId) -> Result<PrdLineageView, StoreError> {
        PrdLineageView::load(&self.conn, prd_id)
    }
}

impl Store {
    /// Return the managed PRD source directory (`<state_dir>/prds`).
    #[must_use]
    pub fn managed_prds_dir(&self) -> PathBuf {
        self.state_dir().join(MANAGED_PRDS_DIRNAME)
    }

    /// Return the immutable verified PRD source directory (`<state_dir>/prd-sources`).
    #[must_use]
    pub fn verified_prd_sources_dir(&self) -> PathBuf {
        self.state_dir().join(VERIFIED_PRD_SOURCES_DIRNAME)
    }

    /// Return the managed PRD Markdown path for `prd_id` (`<state_dir>/prds/<prd_id>.md`).
    #[must_use]
    pub fn managed_prd_path(&self, prd_id: &PrdId) -> PathBuf {
        self.managed_prds_dir()
            .join(format!("{}.md", prd_id.as_str()))
    }

    /// Return the exact verified submitted Markdown bytes and base identity for `prd_id`,
    /// independent of local edits to `<state_dir>/prds/<prd_id>.md` (`T007`).
    pub fn read_verified_prd_source(
        &self,
        prd_id: &PrdId,
    ) -> Result<VerifiedPrdSource, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        read_verified_prd_source_on_conn(self.state_dir(), &conn, prd_id)
    }

    /// Load and parse the stored approved PRD revision strictly from the persisted approval
    /// snapshot (`prds.approved_markdown`) — never from any editable file on disk (`T002`).
    pub fn load_approved_prd(&self, prd_id: &PrdId) -> Result<ApprovedPrdRevision, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        load_approved_prd_on_conn(&conn, prd_id)
    }

    /// Fetch a single PRD by ID.
    pub fn get_prd(&self, prd_id: &PrdId) -> Result<PrdView, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::load_prd(&conn, prd_id)
    }

    /// List all tasks partitioned under `prd_id`, ordered by `task_id`.
    pub fn list_tasks_for_prd(&self, prd_id: &PrdId) -> Result<Vec<TaskView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        list_tasks_for_existing_prd(&conn, prd_id)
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
        PrdLineageView::load(&conn, prd_id)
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
        self.sync_prd_bytes_inner(
            prd_id,
            PrdSyncInput::Bytes(&raw_bytes),
            metadata,
            None,
            DivergentLocalPolicy::AllowExplicitLocalSubmit,
            actor,
            now,
        )
    }

    /// Atomically sync a PRD from a file under the store lock, enforcing `expected_base`,
    /// `divergent_policy`, and an under-lock read and digest check that `source_file` still
    /// matches `metadata.source_sha256` (`T001`, `T007`).
    #[allow(clippy::too_many_arguments)]
    pub fn sync_prd_from_file_if_base(
        &self,
        prd_id: PrdId,
        source_file: impl AsRef<Path>,
        metadata: ParsedPrdSyncMetadata,
        expected_base: &PrdWriteBase,
        divergent_policy: DivergentLocalPolicy,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        self.sync_prd_bytes_inner(
            prd_id,
            PrdSyncInput::File(source_file.as_ref()),
            metadata,
            Some(expected_base),
            divergent_policy,
            actor,
            now,
        )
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
        self.sync_prd_bytes_inner(
            prd_id,
            PrdSyncInput::Bytes(raw_bytes),
            metadata,
            None,
            DivergentLocalPolicy::AllowExplicitLocalSubmit,
            actor,
            now,
        )
    }

    /// Atomically sync exact UTF-8 PRD source bytes under the store lock only when the
    /// current PRD state matches `expected_base` and the local editable file has not diverged
    /// (`T001`, `T007`).
    #[allow(clippy::too_many_arguments)]
    pub fn sync_prd_bytes_if_base(
        &self,
        prd_id: PrdId,
        raw_bytes: &[u8],
        metadata: ParsedPrdSyncMetadata,
        expected_base: &PrdWriteBase,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        self.sync_prd_bytes_inner(
            prd_id,
            PrdSyncInput::Bytes(raw_bytes),
            metadata,
            Some(expected_base),
            DivergentLocalPolicy::RejectIfDiverged,
            actor,
            now,
        )
    }

    /// Atomically sync exact UTF-8 PRD source bytes under the store lock with an explicit
    /// [`PrdWriteBase`] and [`DivergentLocalPolicy`] (`T001`, `T007`).
    #[allow(clippy::too_many_arguments)]
    pub fn sync_prd_bytes_if_base_with_policy(
        &self,
        prd_id: PrdId,
        raw_bytes: &[u8],
        metadata: ParsedPrdSyncMetadata,
        expected_base: &PrdWriteBase,
        divergent_policy: DivergentLocalPolicy,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        self.sync_prd_bytes_inner(
            prd_id,
            PrdSyncInput::Bytes(raw_bytes),
            metadata,
            Some(expected_base),
            divergent_policy,
            actor,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sync_prd_bytes_inner(
        &self,
        prd_id: PrdId,
        input: PrdSyncInput<'_>,
        metadata: ParsedPrdSyncMetadata,
        expected_base: Option<&PrdWriteBase>,
        divergent_policy: DivergentLocalPolicy,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        let prevalidated_bindings = match input {
            PrdSyncInput::Bytes(raw_bytes) => {
                let source = validate_prd_source_bytes(raw_bytes)?;
                let source_sha256 = sha256_hex(raw_bytes);
                if source_sha256 != metadata.source_sha256 {
                    return Err(StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "PRD source changed since parsing",
                    )));
                }
                Some(validate_sync_metadata(&metadata, source)?)
            }
            PrdSyncInput::File(_) => None,
        };
        let source_sha256 = metadata.source_sha256.clone();
        let prds_dir = self.managed_prds_dir();
        let verified_dir = self.verified_prd_sources_dir();
        let managed_path = self.managed_prd_path(&prd_id);
        let verified_path = verified_prd_source_path(&verified_dir, &source_sha256)?;
        let target_id = prd_id.as_str().to_owned();
        let actor_ref = actor.clone();

        self.run_locked_mutation(&actor_ref, "prd_synced", &target_id, now, |lock, conn| {
            // 1. Load current PRD state under lock; any non-NotFound read error fails closed
            // and never degrades into a create.
            let existing = match projection::load_prd(conn, &prd_id) {
                Ok(prd) => Some(prd),
                Err(StoreError::NotFound { kind: "PRD", .. }) => None,
                Err(err) => return Err(err),
            };

            // 2. Enforce expected base BEFORE touching any file, repairing files, or appending
            // any event (T001).
            if let Some(base) = expected_base {
                check_prd_write_base(&prd_id, base, existing.as_ref())?;
            }

            // 3. For file-backed guarded writes, read the selected input file once under the
            // lock and verify its digest still matches `metadata.source_sha256` (T007).
            let owned_file_bytes: Vec<u8>;
            let (raw_bytes, rich_reference_bindings) = match input {
                PrdSyncInput::Bytes(bytes) => {
                    let bindings = prevalidated_bindings.unwrap_or_default();
                    (bytes, bindings)
                }
                PrdSyncInput::File(source_path) => {
                    owned_file_bytes = read_bounded_prd_source_file(source_path)?;
                    let current_sha256 = sha256_hex(&owned_file_bytes);
                    if current_sha256 != source_sha256 {
                        let (expected_revision, expected_source_sha256) = match expected_base {
                            Some(PrdWriteBase::Revision(exp)) => (
                                Some(exp.expected_revision),
                                Some(exp.expected_source_sha256.clone()),
                            ),
                            _ => (None, None),
                        };
                        let source_label = source_path
                            .file_name()
                            .and_then(|name| name.to_str())
                            .unwrap_or("source file");
                        return Err(StoreError::PrdConflict(Box::new(PrdConflictDetails {
                            prd_id: prd_id.to_string(),
                            kind: PrdConflictKind::InputChangedSinceRead,
                            expected_revision,
                            expected_source_sha256,
                            actual_revision: existing.as_ref().map(|p| p.revision),
                            actual_source_sha256: existing
                                .as_ref()
                                .map(|p| p.content_sha256.clone()),
                            reason: format!(
                                "selected PRD input file `{source_label}` changed before commit (parsed {source_sha256}, current {current_sha256})"
                            ),
                        })));
                    }
                    let source = validate_prd_source_bytes(&owned_file_bytes)?;
                    let bindings = validate_sync_metadata(&metadata, source)?;
                    (owned_file_bytes.as_slice(), bindings)
                }
            };

            // 4. Inspect editable managed file ONLY when `RejectIfDiverged` needs it on an
            // existing PRD; treat oversized (`InvalidData`) local files as diverged (T007).
            let mut cached_editable_sha256: Option<Option<String>> = None;
            if let Some(ref current_prd) = existing
                && divergent_policy == DivergentLocalPolicy::RejectIfDiverged
            {
                let managed_exists = inspect_regular_file(&managed_path)?;
                if managed_exists {
                    let divergence_detail = match read_managed_file_sha256(&managed_path) {
                        Ok(local_sha) if local_sha == current_prd.content_sha256 => {
                            cached_editable_sha256 = Some(Some(local_sha));
                            None
                        }
                        Ok(local_sha) => Some(format!(
                            "editable PRD file {MANAGED_PRDS_DIRNAME}/{}.md diverged from submitted revision {} (submitted {}, local {}); submit or reconcile local edits explicitly before replacing",
                            prd_id.as_str(),
                            current_prd.revision,
                            current_prd.content_sha256,
                            local_sha
                        )),
                        Err(StoreError::Io(ref io_err))
                            if io_err.kind() == std::io::ErrorKind::InvalidData =>
                        {
                            Some(format!(
                                "editable PRD file {MANAGED_PRDS_DIRNAME}/{}.md diverged from submitted revision {} (local file exceeds size limit); submit or reconcile local edits explicitly before replacing",
                                prd_id.as_str(),
                                current_prd.revision
                            ))
                        }
                        Err(err) => return Err(err),
                    };
                    if let Some(reason) = divergence_detail {
                        let (expected_revision, expected_source_sha256) = match expected_base {
                            Some(PrdWriteBase::Revision(exp)) => (
                                Some(exp.expected_revision),
                                Some(exp.expected_source_sha256.clone()),
                            ),
                            _ => (None, None),
                        };
                        return Err(StoreError::PrdConflict(Box::new(PrdConflictDetails {
                            prd_id: prd_id.to_string(),
                            kind: PrdConflictKind::LocalSourceDiverged,
                            expected_revision,
                            expected_source_sha256,
                            actual_revision: Some(current_prd.revision),
                            actual_source_sha256: Some(current_prd.content_sha256.clone()),
                            reason,
                        })));
                    }
                } else {
                    cached_editable_sha256 = Some(None);
                }
            }

            // 5. Reject prerequisite self-dependencies and cross-PRD cycles BEFORE touching any
            // managed file, event log, or SQLite row (`R011`, `T108`).
            let warnings = if metadata.prerequisites.is_empty() {
                Vec::new()
            } else {
                let existing_prds = projection::list_prds(conn)?;
                validate_no_prd_prerequisite_cycle(
                    &prd_id,
                    &metadata.prerequisites,
                    &existing_prds,
                )?;
                missing_prerequisite_warnings(&prd_id, &metadata.prerequisites, &existing_prds)
            };

            ensure_managed_prds_dir(&prds_dir)?;
            ensure_managed_prds_dir(&verified_dir)?;

            match existing {
                None => {
                    let staged_verified =
                        stage_verified_copy_if_missing(&verified_dir, &verified_path, raw_bytes)?;
                    let staged = stage_temp_file(&prds_dir, prd_id.as_str(), raw_bytes)?;
                    let payload = EventPayload::PrdParsed(PrdParsedData {
                        prd_id: prd_id.clone(),
                        title: metadata.title,
                        source_sha256,
                        material_sha256: metadata.material_sha256,
                        requirements: metadata.requirements,
                        prerequisites: metadata.prerequisites,
                        rich_context: metadata.rich_context,
                        rich_reference_bindings,
                    });
                    let event = self.append_and_project_locked(lock, conn, actor, now, payload)?;
                    if let Some(staged_v) = staged_verified {
                        staged_v.commit_atomic(&verified_path, &verified_dir)?;
                    }
                    staged.commit_atomic(&managed_path, &prds_dir)?;
                    let prd = projection::load_prd(conn, &prd_id)?;
                    Ok(PrdSyncOutcome::Created {
                        event,
                        managed_path,
                        prd,
                        warnings,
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
                        && current_prd.prerequisites == metadata.prerequisites
                        && active_requirements_equal(&existing_active, &metadata.requirements)
                        // An older parser may have ignored rich headings in these same bytes.
                        && projection::load_prd_rich_context(conn, current_prd.content_event_id.as_ref())?
                            == metadata.rich_context;

                    if unchanged {
                        if let Some(staged_v) = stage_verified_copy_if_missing(
                            &verified_dir,
                            &verified_path,
                            raw_bytes,
                        )? {
                            staged_v.commit_atomic(&verified_path, &verified_dir)?;
                        }
                        let needs_file_sync = match cached_editable_sha256 {
                            Some(ref cached) => cached.as_deref() != Some(source_sha256.as_str()),
                            None => {
                                if !inspect_regular_file(&managed_path)? {
                                    true
                                } else {
                                    match read_managed_file_sha256(&managed_path) {
                                        Ok(sha) => sha != source_sha256,
                                        Err(StoreError::Io(ref io_err))
                                            if io_err.kind() == std::io::ErrorKind::InvalidData =>
                                        {
                                            true
                                        }
                                        Err(err) => return Err(err),
                                    }
                                }
                            }
                        };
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
                            warnings,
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

                    let staged_verified =
                        stage_verified_copy_if_missing(&verified_dir, &verified_path, raw_bytes)?;
                    let staged = stage_temp_file(&prds_dir, prd_id.as_str(), raw_bytes)?;
                    let payload = EventPayload::PrdRevised(PrdRevisedData {
                        prd_id: prd_id.clone(),
                        title: metadata.title,
                        revision: revised_entity.revision,
                        source_sha256,
                        material_sha256: metadata.material_sha256,
                        requirements: metadata.requirements,
                        prerequisites: metadata.prerequisites,
                        rich_context: metadata.rich_context,
                        rich_reference_bindings,
                    });
                    let event = self.append_and_project_locked(lock, conn, actor, now, payload)?;
                    if let Some(staged_v) = staged_verified {
                        staged_v.commit_atomic(&verified_path, &verified_dir)?;
                    }
                    staged.commit_atomic(&managed_path, &prds_dir)?;
                    let prd = projection::load_prd(conn, &prd_id)?;
                    Ok(PrdSyncOutcome::Revised {
                        event,
                        managed_path,
                        prd,
                        previous_status,
                        warnings,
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
                let mut payloads =
                    validate_and_build_attempt_payloads_locked(conn, vec![input], None)?;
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
        self.record_attempts(attempts, false, None)
    }

    /// Live diagnostics and interrupted submissions are subject to the same
    /// mutation-time deadline as successful completion.
    pub fn record_live_evidence_attempts(
        &self,
        attempts: Vec<RecordEvidenceAttemptInput>,
    ) -> Result<Vec<Event>, StoreError> {
        self.record_attempts(attempts, true, None)
    }

    /// Live diagnostics and interrupted submissions tagged with optional satellite host
    /// attribution (`host_id`, `os`, `arch`; `v0.7-central-hub:T003`, `R002`).
    pub fn record_live_evidence_attempts_with_host(
        &self,
        attempts: Vec<RecordEvidenceAttemptInput>,
        host: anvil_core::HostAttribution,
    ) -> Result<Vec<Event>, StoreError> {
        host.validate()?;
        self.record_attempts(attempts, true, Some(host))
    }

    fn record_attempts(
        &self,
        mut attempts: Vec<RecordEvidenceAttemptInput>,
        live: bool,
        host: Option<anvil_core::HostAttribution>,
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
                let batch_now = if live {
                    let locked_at = batch_now.max(Timestamp::now());
                    for attempt in &mut attempts {
                        attempt.now = locked_at;
                    }
                    locked_at
                } else {
                    batch_now
                };
                let payloads =
                    validate_and_build_attempt_payloads_locked(conn, attempts, host.as_ref())?;
                self.append_and_project_batch_locked(lock, conn, batch_actor, batch_now, payloads)
            },
        )
    }

    /// Record a single lossless evidence capture attempt tagged with validated satellite host
    /// attribution (`host_id`, `os`, `arch`; `v0.7-central-hub:T003`, `R002`, `R004`).
    pub fn record_evidence_attempt_with_host(
        &self,
        input: RecordEvidenceAttemptInput,
        host: anvil_core::HostAttribution,
    ) -> Result<Event, StoreError> {
        host.validate()?;
        let actor_ref = input.actor.clone();
        let batch_actor = input.actor.clone();
        let target_id = input.task_id.as_str().to_owned();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "evidence_attempt_recorded",
            &target_id,
            now,
            |lock, conn| {
                let payloads =
                    validate_and_build_attempt_payloads_locked(conn, vec![input], Some(&host))?;
                let mut events =
                    self.append_and_project_batch_locked(lock, conn, batch_actor, now, payloads)?;
                events.pop().ok_or_else(|| {
                    StoreError::Io(std::io::Error::other(
                        "record_evidence_attempt_with_host returned zero events",
                    ))
                })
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
    host: Option<&anvil_core::HostAttribution>,
) -> Result<Vec<EventPayload>, StoreError> {
    if let Some(attr) = host {
        attr.validate()?;
    }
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

        if let (Some(claim_host), Some(attempt_host)) = (
            claim.host_id.as_ref(),
            host.and_then(|attr| attr.host_id.as_ref()),
        ) && claim_host != attempt_host
        {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!(
                        "host {attempt_host} cannot record evidence attempt for claim {} bound to host {claim_host}",
                        claim.claim_id
                    ),
                },
            ));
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
                host_id: host.and_then(|attr| attr.host_id.clone()),
                os: host.and_then(|attr| attr.os.clone()),
                arch: host.and_then(|attr| attr.arch.clone()),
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
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate cleanup IO errors for uncommitted staged temp file"
            )]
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

pub(crate) fn read_managed_file_sha256(managed_path: &Path) -> Result<String, StoreError> {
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
    let text = std::str::from_utf8(raw_bytes).map_err(|err| {
        StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("PRD source content must be valid UTF-8 ({err})"),
        ))
    })?;
    let encoded_len = anvil_core::prd_json_encoded_len(text);
    if encoded_len > anvil_core::MAX_PRD_ENCODED_JSON_BYTES {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "PRD JSON-encoded size ({encoded_len} bytes) exceeds maximum allowed ceiling ({} bytes)",
                anvil_core::MAX_PRD_ENCODED_JSON_BYTES
            ),
        )));
    }
    Ok(text)
}

fn validate_no_prd_prerequisite_cycle(
    prd_id: &PrdId,
    candidate_prereqs: &[PrdId],
    existing_prds: &[PrdView],
) -> Result<(), StoreError> {
    if candidate_prereqs.is_empty() {
        return Ok(());
    }
    if candidate_prereqs.iter().any(|p| p == prd_id) {
        return Err(StoreError::PrdPrerequisiteCycle {
            prd_id: prd_id.to_string(),
            cycle: format!("{prd_id} -> {prd_id}"),
            cycle_nodes: vec![prd_id.clone(), prd_id.clone()],
        });
    }
    let adj: BTreeMap<&PrdId, &[PrdId]> = existing_prds
        .iter()
        .map(|p| (&p.prd_id, p.prerequisites.as_slice()))
        .collect();

    let mut visited: BTreeSet<&PrdId> = BTreeSet::new();
    let mut path = vec![prd_id.clone()];
    for prereq in candidate_prereqs {
        if find_cycle_path(prereq, prd_id, &adj, &mut visited, &mut path) {
            let cycle = path
                .iter()
                .map(PrdId::as_str)
                .collect::<Vec<_>>()
                .join(" -> ");
            return Err(StoreError::PrdPrerequisiteCycle {
                prd_id: prd_id.to_string(),
                cycle,
                cycle_nodes: path,
            });
        }
    }
    Ok(())
}

fn find_cycle_path<'a>(
    current: &'a PrdId,
    target: &PrdId,
    adj: &BTreeMap<&'a PrdId, &'a [PrdId]>,
    visited: &mut BTreeSet<&'a PrdId>,
    path: &mut Vec<PrdId>,
) -> bool {
    if current == target {
        path.push(target.clone());
        return true;
    }
    if !visited.insert(current) {
        return false;
    }
    path.push(current.clone());
    if let Some(neighbors) = adj.get(current) {
        for next in *neighbors {
            if find_cycle_path(next, target, adj, visited, path) {
                return true;
            }
        }
    }
    path.pop();
    false
}

fn missing_prerequisite_warnings(
    prd_id: &PrdId,
    candidate_prereqs: &[PrdId],
    existing_prds: &[PrdView],
) -> Vec<String> {
    let submitted: BTreeSet<&PrdId> = existing_prds.iter().map(|p| &p.prd_id).collect();
    candidate_prereqs
        .iter()
        .filter(|prereq| !submitted.contains(prereq))
        .map(|prereq| {
            format!(
                "Prerequisite PRD {prereq} has not been submitted yet; {prd_id} will remain blocked until {prereq} is parsed and completed."
            )
        })
        .collect()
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
    let mut seen_prereqs = BTreeSet::new();
    for prereq in &meta.prerequisites {
        if !seen_prereqs.insert(prereq) {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("duplicate prerequisite PRD ID {prereq} in PRD metadata"),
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

enum PrdSyncInput<'a> {
    Bytes(&'a [u8]),
    File(&'a Path),
}

pub(crate) fn check_prd_write_base(
    prd_id: &PrdId,
    expected: &PrdWriteBase,
    existing: Option<&PrdView>,
) -> Result<(), StoreError> {
    match (expected, existing) {
        (PrdWriteBase::Absent, None) => Ok(()),
        (PrdWriteBase::Absent, Some(current)) => {
            Err(StoreError::PrdConflict(Box::new(PrdConflictDetails {
                prd_id: prd_id.to_string(),
                kind: PrdConflictKind::AlreadyExists,
                expected_revision: None,
                expected_source_sha256: None,
                actual_revision: Some(current.revision),
                actual_source_sha256: Some(current.content_sha256.clone()),
                reason: format!(
                    "PRD {} already exists at revision {} (digest {})",
                    prd_id, current.revision, current.content_sha256
                ),
            })))
        }
        (PrdWriteBase::Revision(exp), None) => {
            Err(StoreError::PrdConflict(Box::new(PrdConflictDetails {
                prd_id: prd_id.to_string(),
                kind: PrdConflictKind::Missing,
                expected_revision: Some(exp.expected_revision),
                expected_source_sha256: Some(exp.expected_source_sha256.clone()),
                actual_revision: None,
                actual_source_sha256: None,
                reason: format!(
                    "PRD {} does not exist (expected revision {} with digest {})",
                    prd_id, exp.expected_revision, exp.expected_source_sha256
                ),
            })))
        }
        (PrdWriteBase::Revision(exp), Some(current)) => {
            if current.revision != exp.expected_revision {
                return Err(StoreError::PrdConflict(Box::new(PrdConflictDetails {
                    prd_id: prd_id.to_string(),
                    kind: PrdConflictKind::RevisionMismatch,
                    expected_revision: Some(exp.expected_revision),
                    expected_source_sha256: Some(exp.expected_source_sha256.clone()),
                    actual_revision: Some(current.revision),
                    actual_source_sha256: Some(current.content_sha256.clone()),
                    reason: format!(
                        "PRD {} revision changed (expected revision {}, current revision {})",
                        prd_id, exp.expected_revision, current.revision
                    ),
                })));
            }
            if current.content_sha256 != exp.expected_source_sha256 {
                return Err(StoreError::PrdConflict(Box::new(PrdConflictDetails {
                    prd_id: prd_id.to_string(),
                    kind: PrdConflictKind::DigestMismatch,
                    expected_revision: Some(exp.expected_revision),
                    expected_source_sha256: Some(exp.expected_source_sha256.clone()),
                    actual_revision: Some(current.revision),
                    actual_source_sha256: Some(current.content_sha256.clone()),
                    reason: format!(
                        "PRD {} source digest mismatch at revision {} (expected {}, current {})",
                        prd_id,
                        current.revision,
                        exp.expected_source_sha256,
                        current.content_sha256
                    ),
                })));
            }
            Ok(())
        }
    }
}

fn verified_prd_source_path(
    verified_dir: &Path,
    source_sha256: &str,
) -> Result<PathBuf, StoreError> {
    if !is_valid_sha256_hex(source_sha256) {
        return Err(invalid_path_input(format!(
            "invalid PRD source_sha256 digest: {source_sha256}"
        )));
    }
    Ok(verified_dir.join(format!("{source_sha256}.md")))
}

fn stage_verified_copy_if_missing(
    verified_dir: &Path,
    verified_path: &Path,
    raw_bytes: &[u8],
) -> Result<Option<StagedTempFile>, StoreError> {
    if inspect_regular_file(verified_path)? {
        let existing_bytes = read_bounded_prd_source_file(verified_path)?;
        if existing_bytes.as_slice() == raw_bytes {
            return Ok(None);
        }
    }
    let stem = verified_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("verified");
    Ok(Some(stage_temp_file(verified_dir, stem, raw_bytes)?))
}

pub(crate) fn read_verified_prd_source_on_conn(
    state_dir: &Path,
    conn: &Connection,
    prd_id: &PrdId,
) -> Result<VerifiedPrdSource, StoreError> {
    let prd = projection::load_prd(conn, prd_id)?;
    let verified_dir = state_dir.join(VERIFIED_PRD_SOURCES_DIRNAME);
    let verified_path = verified_prd_source_path(&verified_dir, &prd.content_sha256)?;
    let editable_path = state_dir
        .join(MANAGED_PRDS_DIRNAME)
        .join(format!("{}.md", prd_id.as_str()));

    // Validate verified_dir is not a symlink if it exists.
    match fs::symlink_metadata(&verified_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(invalid_path_input(format!(
                "refusing symlink or non-directory verified {VERIFIED_PRD_SOURCES_DIRNAME} path"
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(StoreError::Io(err)),
    }

    // 1. Attempt to load exact submitted bytes from the immutable verified copy.
    let mut verified_copy_bytes: Option<(Vec<u8>, String)> = None;
    if inspect_regular_file(&verified_path)? {
        let candidate_bytes = read_bounded_prd_source_file(&verified_path)?;
        if sha256_hex(&candidate_bytes) == prd.content_sha256
            && let Ok(markdown) = std::str::from_utf8(&candidate_bytes)
        {
            verified_copy_bytes = Some((candidate_bytes.clone(), markdown.to_owned()));
        }
    }

    // 2. If the immutable verified copy succeeded, inspect the editable file best-effort so
    // local corruption, oversizing, symlinks, or unreadable edits never break verified reads
    // (T007 independence guarantee).
    if let Some((bytes, markdown)) = verified_copy_bytes {
        let editable_sha256 = match inspect_regular_file(&editable_path) {
            Ok(true) => read_bounded_prd_source_file(&editable_path)
                .ok()
                .map(|buf| sha256_hex(&buf)),
            _ => None,
        };
        let editable_diverged = editable_sha256.as_deref() != Some(prd.content_sha256.as_str());
        return Ok(VerifiedPrdSource {
            prd_id: prd.prd_id,
            revision: prd.revision,
            source_sha256: prd.content_sha256,
            material_sha256: prd.material_sha256,
            status: prd.status,
            bytes,
            markdown,
            origin: VerifiedPrdSourceOrigin::VerifiedCopy,
            editable_path,
            editable_sha256,
            editable_diverged,
        });
    }

    // 3. Legacy fallback: if no verified copy exists yet, accept the editable managed file
    // ONLY when its exact bytes hash to the recorded `content_sha256`.
    let verified_rel = format!("{VERIFIED_PRD_SOURCES_DIRNAME}/{}.md", prd.content_sha256);
    let editable_rel = format!("{MANAGED_PRDS_DIRNAME}/{}.md", prd_id.as_str());
    let editable_bytes: Option<Vec<u8>> = if inspect_regular_file(&editable_path)? {
        match read_bounded_prd_source_file(&editable_path) {
            Ok(bytes) => Some(bytes),
            Err(StoreError::Io(ref io_err)) if io_err.kind() == std::io::ErrorKind::InvalidData => {
                return Err(StoreError::PrdSourceUnavailable {
                    prd_id: prd.prd_id.to_string(),
                    revision: prd.revision,
                    expected_source_sha256: prd.content_sha256,
                    reason: format!(
                        "no verified copy at {verified_rel} and editable managed file {editable_rel} exceeds size limit"
                    ),
                });
            }
            Err(err) => return Err(err),
        }
    } else {
        None
    };
    let editable_sha256 = editable_bytes.as_deref().map(sha256_hex);

    if let Some(bytes) = editable_bytes
        && editable_sha256.as_deref() == Some(prd.content_sha256.as_str())
    {
        let markdown = validate_prd_source_bytes(&bytes)?.to_owned();
        return Ok(VerifiedPrdSource {
            prd_id: prd.prd_id,
            revision: prd.revision,
            source_sha256: prd.content_sha256,
            material_sha256: prd.material_sha256,
            status: prd.status,
            bytes,
            markdown,
            origin: VerifiedPrdSourceOrigin::LegacyManagedFile,
            editable_path,
            editable_sha256,
            editable_diverged: false,
        });
    }

    let reason = match editable_sha256 {
        None => format!(
            "no verified copy at {verified_rel} and editable managed file {editable_rel} is missing"
        ),
        Some(local_sha) => format!(
            "no verified copy at {verified_rel} and editable managed file {editable_rel} digest {local_sha} does not match recorded {}",
            prd.content_sha256
        ),
    };
    Err(StoreError::PrdSourceUnavailable {
        prd_id: prd.prd_id.to_string(),
        revision: prd.revision,
        expected_source_sha256: prd.content_sha256,
        reason,
    })
}

/// Load the exact verified submitted Markdown strictly from `<state_dir>/prd-sources/<sha>.md`
/// for recording in an approval event (`T002`). Never reads `<state_dir>/prds/<prd_id>.md`.
pub(crate) fn read_strict_verified_prd_copy_for_approval(
    state_dir: &Path,
    prd: &PrdView,
) -> Result<String, StoreError> {
    let verified_dir = state_dir.join(VERIFIED_PRD_SOURCES_DIRNAME);
    let verified_path = verified_prd_source_path(&verified_dir, &prd.content_sha256)?;
    let verified_rel = format!("{VERIFIED_PRD_SOURCES_DIRNAME}/{}.md", prd.content_sha256);

    match fs::symlink_metadata(&verified_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(invalid_path_input(format!(
                "refusing symlink or non-directory verified {VERIFIED_PRD_SOURCES_DIRNAME} path"
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::PrdSourceUnavailable {
                prd_id: prd.prd_id.to_string(),
                revision: prd.revision,
                expected_source_sha256: prd.content_sha256.clone(),
                reason: format!(
                    "verified copy {verified_rel} is missing; cannot record approved Markdown from editable file"
                ),
            });
        }
        Err(err) => return Err(StoreError::Io(err)),
    }

    if !inspect_regular_file(&verified_path)? {
        return Err(StoreError::PrdSourceUnavailable {
            prd_id: prd.prd_id.to_string(),
            revision: prd.revision,
            expected_source_sha256: prd.content_sha256.clone(),
            reason: format!(
                "verified copy {verified_rel} is missing; cannot record approved Markdown from editable file"
            ),
        });
    }

    let candidate_bytes =
        read_bounded_prd_source_file(&verified_path).map_err(|err| match err {
            StoreError::Io(io_err) if io_err.kind() == std::io::ErrorKind::InvalidData => {
                StoreError::PrdSourceUnavailable {
                    prd_id: prd.prd_id.to_string(),
                    revision: prd.revision,
                    expected_source_sha256: prd.content_sha256.clone(),
                    reason: format!("verified copy {verified_rel} exceeds size limit"),
                }
            }
            other => other,
        })?;
    let actual_sha = sha256_hex(&candidate_bytes);
    if actual_sha != prd.content_sha256 {
        return Err(StoreError::PrdSourceUnavailable {
            prd_id: prd.prd_id.to_string(),
            revision: prd.revision,
            expected_source_sha256: prd.content_sha256.clone(),
            reason: format!(
                "verified copy {verified_rel} digest {actual_sha} does not match recorded {}",
                prd.content_sha256
            ),
        });
    }
    let markdown =
        std::str::from_utf8(&candidate_bytes).map_err(|err| StoreError::PrdSourceUnavailable {
            prd_id: prd.prd_id.to_string(),
            revision: prd.revision,
            expected_source_sha256: prd.content_sha256.clone(),
            reason: format!("verified copy {verified_rel} is not valid UTF-8 ({err})"),
        })?;
    Ok(markdown.to_owned())
}

/// Canonical loader returning the stored approved PRD revision parsed strictly from
/// `prds.approved_markdown` (never from any file on disk, and never returning an empty plan
/// on missing/corrupt/unparseable bytes) (`T101`/`T002`).
pub(crate) fn load_approved_prd_on_conn(
    conn: &Connection,
    prd_id: &PrdId,
) -> Result<ApprovedPrdRevision, StoreError> {
    let prd = projection::load_prd(conn, prd_id)?;
    let (Some(approved_rev), Some(approved_sha)) =
        (prd.approved_revision, prd.approved_content_sha256)
    else {
        return Err(StoreError::PrdSourceUnavailable {
            prd_id: prd.prd_id.to_string(),
            revision: prd.revision,
            expected_source_sha256: prd.content_sha256,
            reason: "PRD has no approved revision".to_owned(),
        });
    };

    let Some(markdown) = prd.approved_markdown else {
        return Err(StoreError::PrdSourceUnavailable {
            prd_id: prd.prd_id.to_string(),
            revision: approved_rev,
            expected_source_sha256: approved_sha,
            reason: "approved Markdown is missing from the historical approval record; re-approve a verified revision without substituting a draft".to_owned(),
        });
    };

    let actual_sha = sha256_hex(markdown.as_bytes());
    if actual_sha != approved_sha {
        return Err(StoreError::PrdSourceUnavailable {
            prd_id: prd.prd_id.to_string(),
            revision: approved_rev,
            expected_source_sha256: approved_sha,
            reason: format!(
                "stored approved Markdown digest {actual_sha} does not match approved digest (corrupt projection)"
            ),
        });
    }

    let parsed =
        anvil_core::parse_prd(&markdown).map_err(|err| StoreError::PrdSourceUnavailable {
            prd_id: prd.prd_id.to_string(),
            revision: approved_rev,
            expected_source_sha256: approved_sha.clone(),
            reason: format!(
                "stored approved Markdown could not be parsed: {}",
                err.summary()
            ),
        })?;

    Ok(ApprovedPrdRevision {
        prd_id: prd.prd_id,
        revision: approved_rev,
        source_sha256: approved_sha,
        material_sha256: prd.approved_material_sha256,
        markdown,
        parsed,
    })
}
