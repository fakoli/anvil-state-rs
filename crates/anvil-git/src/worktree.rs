//! Auto-`--worktree` claiming, `.worktrees/` dirty-check ignore, non-destructive orphan
//! worktree reconciliation, timeout-wrapped `git` worktree mutations, and non-mutating
//! `merge-check` base-freshness probes (`R019`, `OQ001`, `T015.2`).
//!
//! Safety invariants:
//! - Read-only probes (`plan_claim_isolation`, `check_shared_tree_clean`,
//!   `inspect_orphan_worktrees`, `merge_check`) execute 100% natively via `gix` without
//!   mutating working trees or spawning `git` subprocesses.
//! - Mutating worktree operations (`git worktree add`, `git worktree remove`) execute
//!   through a timeout-wrapped subprocess runner with scrubbed `GIT_*` environment variables,
//!   `--` argument separators, bounded non-deadlocking pipe readers, and hard timeout kill.
//! - Unattended `git worktree remove --force` is permanently prohibited: dirty or unmerged
//!   worktrees require an explicit target-bound [`OperatorForceConfirmation`], while
//!   `linked_harness`, active-claim, locked, and unreadable worktrees are never removed.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::{
    ActorId, TaskId, WorktreeKind, canonicalize_local_path, contains_secret_literal,
    is_windows_unc_path, redact_text, strip_windows_verbatim_drive_prefix,
};
use gix::remote::Direction;
use serde::{Deserialize, Serialize};

use crate::{
    ANVIL_MANAGED_WORKTREE_MARKER, GitError, GitRepo, StatusOptions, WorkingTreeStatus,
    reject_state_components,
};

/// Canonical branch prefix for Anvil-managed task worktrees (`agent/<task>-<slug>`).
pub const WORKTREE_BRANCH_PREFIX: &str = "agent/";

/// Default wall-clock timeout in seconds for mutating `git` worktree subprocesses.
pub const DEFAULT_GIT_TIMEOUT_SECS: u64 = 30;

/// Hard upper wall-clock timeout ceiling in seconds for mutating `git` subprocesses.
pub const MAX_GIT_TIMEOUT_SECS: u64 = 300;

/// Maximum captured stdout/stderr bytes per stream from a `git` subprocess (`256 KiB`).
pub const MAX_GIT_OUTPUT_BYTES: usize = 256 * 1024;

/// Maximum length in ASCII bytes for the slug suffix in `agent/<task>-<slug>`.
pub const MAX_SLUG_BYTES: usize = 40;

const MAX_CONFIRMATION_REASON_BYTES: usize = 512;
const MAX_GITDIR_POINTER_BYTES: usize = 4 * 1024;
const MAX_DIAGNOSTIC_TEXT_BYTES: usize = 512;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const CLAIM_FETCH_TIMEOUT_SECS: u64 = 10;
const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(250);
#[cfg(unix)]
const PGID_REAP_GRACE: Duration = Duration::from_millis(250);

/// Complete set of redirecting/config-injection `GIT_*` environment variables scrubbed
/// before invoking any mutating `git` subprocess (mirrors `anvil-core` `GIT_REDIRECTING_ENV`).
const GIT_SCRUBBED_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_QUARANTINE_PATH",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_LITERAL_PATHSPECS",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_TEMPLATE_DIR",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_PAGER",
    "GIT_DIFF_OPTS",
];

/// Subprocess execution configuration for timeout-wrapped `git` worktree mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCommandConfig {
    /// Executable path or name (defaults to `"git"`).
    pub git_bin: PathBuf,
    /// Hard wall-clock timeout in seconds (`1..=MAX_GIT_TIMEOUT_SECS`).
    pub timeout_secs: u64,
}

impl Default for GitCommandConfig {
    fn default() -> Self {
        Self {
            git_bin: PathBuf::from("git"),
            timeout_secs: DEFAULT_GIT_TIMEOUT_SECS,
        }
    }
}

impl GitCommandConfig {
    /// Validate timeout bounds before spawning a subprocess.
    pub fn validate(&self) -> Result<(), GitError> {
        if self.git_bin.as_os_str().is_empty() {
            return Err(GitError::InvalidInput("git_bin cannot be empty".to_owned()));
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_GIT_TIMEOUT_SECS {
            return Err(GitError::InvalidInput(format!(
                "git timeout_secs ({}) must be within 1..={MAX_GIT_TIMEOUT_SECS}",
                self.timeout_secs
            )));
        }
        Ok(())
    }
}

/// The reason a claim starts at a local branch instead of a freshly fetched commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimBaseFallback {
    NoRemote,
    FetchTimedOut,
    FetchFailed,
}

impl std::fmt::Display for ClaimBaseFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoRemote => "no unambiguous remote",
            Self::FetchTimedOut => "fetch timed out",
            Self::FetchFailed => "fetch failed",
        })
    }
}

/// The default branch and exact commit resolved for a new or resumed claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimBase {
    pub branch: String,
    pub base_sha: String,
    pub fallback_reason: Option<ClaimBaseFallback>,
}

/// Requested worktree isolation strategy for claiming a task (`OQ001`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimIsolationMode {
    /// Isolate every claim, including the first. Keep a clean enclosing tool worktree.
    #[default]
    Auto,
    /// Explicitly request worktree isolation (still reuses an existing `linked_harness`
    /// worktree cleanly without creating redundant nested worktrees).
    Worktree,
    /// Require reuse of a clean, already isolated tool worktree.
    SharedTree,
}

/// Concrete isolation action selected by [`plan_claim_isolation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationAction {
    /// Create a fresh Anvil-managed worktree beside the primary checkout.
    CreateAnvilWorktree,
    /// Reuse the enclosing harness-created linked worktree without nesting.
    ReuseLinkedHarness,
    /// Resume a verified Anvil-managed checkout for this same task.
    ReuseAnvilWorktree,
}

/// Inputs to the pure read-only [`plan_claim_isolation`] decision function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimIsolationInput {
    /// Target task identifier.
    pub task_id: TaskId,
    /// Human task title used to derive the `agent/<task>-<slug>` branch name.
    pub task_title: String,
    /// Requested isolation mode (`Auto`, `Worktree`, or `SharedTree`).
    pub mode: ClaimIsolationMode,
    /// Optional explicit destination directory when creating an Anvil worktree.
    pub custom_worktree_path: Option<PathBuf>,
}

/// Deterministic plan describing how a task claim should isolate its working tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimIsolationPlan {
    /// Action to execute.
    pub action: IsolationAction,
    /// Whether automatic isolation selected a new worktree.
    pub auto_enabled_worktree: bool,
    /// Detected `WorktreeKind` of the caller's current checkout.
    pub detected_worktree_kind: WorktreeKind,
    /// Resulting `WorktreeKind` once the plan is executed.
    pub target_worktree_kind: WorktreeKind,
    /// Target working-tree root directory.
    pub target_path: PathBuf,
    /// Target branch name (`agent/<task>-<slug>` when creating, or current branch if attached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Human-readable rationale for the decision.
    pub reason: String,
}

/// Checkout identity recorded by a previous Git claim for this task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorClaimWorktree {
    pub branch: String,
    pub worktree_root: PathBuf,
    pub repository_id: String,
}

/// Request to prepare (or validate/reuse) a working tree for a task claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimWorktreeRequest {
    /// Isolation planning inputs.
    pub isolation: ClaimIsolationInput,
    /// Optional assertion that a caller-selected revision matches the resolved default.
    pub base_ref: Option<String>,
    /// Optional internal start-commit OID override for `CreateAnvilWorktree` (used when a
    /// dependent task starts from a single unlanded prerequisite's checked commit, `R020`).
    pub start_commit: Option<String>,
    /// Set only for a previous managed claim of this task.
    pub previous: Option<PriorClaimWorktree>,
    /// Timeout and binary settings for mutating `git` subprocess calls.
    pub git_config: GitCommandConfig,
}

impl ClaimWorktreeRequest {
    /// Construct a fresh claim request rooted at the project default.
    #[must_use]
    pub fn new(isolation: ClaimIsolationInput) -> Self {
        Self {
            isolation,
            base_ref: None,
            start_commit: None,
            previous: None,
            git_config: GitCommandConfig::default(),
        }
    }
}

/// Outcome of [`prepare_claim_worktree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedClaimWorktree {
    /// Executed isolation action.
    pub action: IsolationAction,
    /// `true` if a new Anvil-managed worktree was created on disk.
    pub created: bool,
    /// Whether automatic isolation selected a new worktree.
    pub auto_enabled_worktree: bool,
    /// Resulting checkout's classified [`WorktreeKind`].
    pub worktree_kind: WorktreeKind,
    /// Canonical working-tree root for the claim.
    pub worktree_root: PathBuf,
    /// Shared canonical repository root across primary and all linked worktrees.
    pub canonical_repo_root: PathBuf,
    /// Shared canonical repository identifier.
    pub repository_id: String,
    /// Branch checked out in the prepared working tree (`None` if detached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Task whose marker was verified or created.
    pub task_id: TaskId,
    /// Actual checkout commit at claim start.
    pub start_sha: String,
    /// Resolved default tip at claim time.
    pub base_sha: String,
    /// Why the local default was used instead of the remote tip.
    pub fallback_reason: Option<ClaimBaseFallback>,
    /// Commits reachable from the task branch but not the resolved default.
    pub commits_ahead: usize,
    /// Unique uncommitted paths preserved during a resume.
    pub dirty_paths: Vec<String>,
    /// Human-readable decision explanation.
    pub reason: String,
}

/// Reason why a linked worktree cannot be removed automatically without explicit operator action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalBlockReason {
    /// Worktree is harness-owned (`linked_harness`), never owned by Anvil.
    NotAnvilManaged,
    /// Worktree is bound to an active Anvil claim.
    ActiveClaimPresent,
    /// Worktree is locked (`<git_dir>/locked` exists).
    WorktreeLocked,
    /// Worktree contains staged, unstaged, or untracked modifications.
    DirtyWorkingTree,
    /// Worktree `HEAD` contains commits not yet merged into `base_ref`.
    UnmergedCommits,
    /// Worktree is the caller's own current checkout directory (refused to prevent self-deletion).
    CurrentCheckout,
    /// Worktree checkout directory is missing on disk (prunable admin entry).
    MissingCheckout,
    /// Worktree exists on disk, but `gix` could not safely inspect its status or `HEAD`.
    UnreadableState,
}

impl RemovalBlockReason {
    /// Returns `true` for hard ownership/lock/integrity protections that CANNOT be overridden
    /// even with [`OperatorForceConfirmation`].
    #[must_use]
    pub const fn is_hard_protection(self) -> bool {
        matches!(
            self,
            Self::NotAnvilManaged
                | Self::ActiveClaimPresent
                | Self::WorktreeLocked
                | Self::CurrentCheckout
                | Self::MissingCheckout
                | Self::UnreadableState
        )
    }
}

/// Structured classification of container/mount-induced Git repository problems (`v0.4 T013`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitMountDiagnosticKind {
    /// Git rejected repository access due to UID/GID ownership mismatch (`dubious ownership`).
    OwnershipMismatch,
    /// Checkout `.git` file contains an absolute `gitdir:` pointer whose target is unreachable
    /// (typical when a host-created linked worktree is bind-mounted into a container).
    UnreachableHostWorktreePointer,
    /// Repository `.git` file pointer is malformed, symlinked, or unreadable.
    InvalidGitPointer,
}

impl GitMountDiagnosticKind {
    /// Stable machine-readable diagnostic error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::OwnershipMismatch => "git_ownership_error",
            Self::UnreachableHostWorktreePointer => "git_worktree_pointer_unreachable",
            Self::InvalidGitPointer => "git_pointer_invalid",
        }
    }
}

/// Actionable, redacted, path-safe diagnostic returned for Git mount or worktree pointer issues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitMountDiagnostic {
    /// Machine-readable diagnostic classification.
    pub kind: GitMountDiagnosticKind,
    /// Stable snake_case diagnostic code (`git_ownership_error`, `git_worktree_pointer_unreachable`,
    /// `git_pointer_invalid`).
    pub code: String,
    /// Redacted, path-free summary safe for API/CLI/log output.
    pub summary: String,
    /// Actionable remediation guidance (never advises mutating host Git trust globally).
    pub guidance: String,
}

impl GitMountDiagnostic {
    /// Build a redacted ownership-mismatch diagnostic (`dubious ownership`).
    #[must_use]
    pub fn ownership_mismatch() -> Self {
        let kind = GitMountDiagnosticKind::OwnershipMismatch;
        Self {
            kind,
            code: kind.code().to_owned(),
            summary: "Git refused repository access due to a directory ownership mismatch (dubious ownership).".to_owned(),
            guidance: "Run the container with a UID/GID matching the mounted repository owner or configure an explicit scoped safe.directory entry inside container runtime config; do not alter host Git trust globally.".to_owned(),
        }
    }

    /// Build a redacted unreachable host-absolute `.git` worktree pointer diagnostic.
    #[must_use]
    pub fn unreachable_host_worktree_pointer() -> Self {
        let kind = GitMountDiagnosticKind::UnreachableHostWorktreePointer;
        Self {
            kind,
            code: kind.code().to_owned(),
            summary: "Linked Git worktree pointer references an unreachable host-absolute path."
                .to_owned(),
            guidance: "Mount the primary repository (including its `.git` directory) at a matching path or mount a primary checkout / relative worktree path; do not rewrite host `.git` pointers blindly.".to_owned(),
        }
    }

    /// Build a redacted malformed/symlinked `.git` pointer diagnostic.
    #[must_use]
    pub fn invalid_git_pointer(detail: &str) -> Self {
        let kind = GitMountDiagnosticKind::InvalidGitPointer;
        Self {
            kind,
            code: kind.code().to_owned(),
            summary: redact_git_diagnostic_text(detail, &[]),
            guidance: "Ensure the mounted repository has a valid non-symlink `.git` directory or readable `gitdir:` file.".to_owned(),
        }
    }

    /// Format a single bounded reason string containing the machine-readable code, summary, and guidance.
    #[must_use]
    pub fn format_reason(&self) -> String {
        format!("[{}] {} {}", self.code, self.summary, self.guidance)
    }
}

/// Returns `true` when `raw` looks like a host-absolute POSIX, Windows drive, or UNC path.
fn is_host_absolute_git_path(raw: &str) -> bool {
    if raw.starts_with('/') || raw.starts_with("\\\\") {
        return true;
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Returns `true` when `raw` is an absolute path for a different OS family (e.g., Windows `C:\...`
/// or UNC `\\...` inspected on Unix, or POSIX `/...` inspected on Windows).
fn is_foreign_os_absolute_path(raw: &str) -> bool {
    #[cfg(unix)]
    {
        let bytes = raw.as_bytes();
        raw.starts_with("\\\\")
            || (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/'))
    }
    #[cfg(windows)]
    {
        raw.starts_with('/') && !raw.starts_with("//")
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = raw;
        false
    }
}

fn read_small_regular_file_nofollow(path: &Path, max_bytes: usize) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("Git metadata pointer is unreadable ({}).", err.kind()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("Git metadata pointer is a symlink or non-regular file.".to_owned());
    }
    let file = OpenOptions::new().read(true).open(path).map_err(|err| {
        format!(
            "Git metadata pointer could not be opened safely ({}).",
            err.kind()
        )
    })?;
    let opened_meta = file.metadata().map_err(|err| {
        format!(
            "Git metadata pointer metadata could not be read ({}).",
            err.kind()
        )
    })?;
    if !opened_meta.is_file() {
        return Err("Git metadata pointer is not a regular file.".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (opened_meta.dev(), opened_meta.ino()) {
            return Err("Git metadata pointer changed while opening.".to_owned());
        }
    }
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| format!("Git metadata pointer could not be read ({}).", err.kind()))?;
    if bytes.len() > max_bytes {
        return Err("Git metadata pointer exceeds safe size limit.".to_owned());
    }
    String::from_utf8(bytes).map_err(|err| {
        format!(
            "Git metadata pointer is not valid UTF-8 ({}).",
            err.utf8_error()
        )
    })
}

/// Inspect `<repo_root>/.git` read-only (zero subprocesses, zero mutations) to diagnose
/// container/mount pointer problems such as unreachable host-absolute `.git` worktree pointers
/// or symlinked/malformed `.git` files without leaking raw host paths (`v0.4 T013`).
#[must_use]
pub fn inspect_git_mount_health(repo_root: &Path) -> Option<GitMountDiagnostic> {
    let dot_git = repo_root.join(".git");
    let meta = match fs::symlink_metadata(&dot_git) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return None,
        Err(_) => {
            return Some(GitMountDiagnostic::invalid_git_pointer(
                "Repository `.git` entry could not be inspected.",
            ));
        }
    };

    if meta.file_type().is_symlink() {
        return Some(GitMountDiagnostic::invalid_git_pointer(
            "Repository `.git` entry is a symlink rather than a directory or regular pointer file.",
        ));
    }
    if meta.is_dir() {
        return None;
    }
    if !meta.is_file() {
        return Some(GitMountDiagnostic::invalid_git_pointer(
            "Repository `.git` entry is neither a directory nor a regular pointer file.",
        ));
    }

    let raw_content = match read_small_regular_file_nofollow(&dot_git, MAX_GITDIR_POINTER_BYTES) {
        Ok(text) => text,
        Err(reason) => return Some(GitMountDiagnostic::invalid_git_pointer(&reason)),
    };
    let Some(first_line) = raw_content.lines().next() else {
        return Some(GitMountDiagnostic::invalid_git_pointer(
            "Repository `.git` pointer file is empty.",
        ));
    };
    let Some(raw_target) = first_line.trim().strip_prefix("gitdir:") else {
        return Some(GitMountDiagnostic::invalid_git_pointer(
            "Repository `.git` pointer file is missing a valid `gitdir:` header.",
        ));
    };
    let target_str = raw_target.trim();
    if target_str.is_empty() || target_str.chars().any(char::is_control) {
        return Some(GitMountDiagnostic::invalid_git_pointer(
            "Repository `.git` pointer file contains an empty or invalid `gitdir:` target.",
        ));
    }

    if is_foreign_os_absolute_path(target_str) {
        return Some(GitMountDiagnostic::unreachable_host_worktree_pointer());
    }

    let is_host_abs = is_host_absolute_git_path(target_str);
    let resolved_gitdir = if is_host_abs {
        PathBuf::from(target_str)
    } else {
        repo_root.join(target_str)
    };

    match fs::symlink_metadata(&resolved_gitdir) {
        Ok(target_meta) if target_meta.is_dir() && !target_meta.file_type().is_symlink() => {}
        Ok(_) => {
            return Some(GitMountDiagnostic::invalid_git_pointer(
                "Repository `.git` `gitdir:` target is a symlink or not a directory.",
            ));
        }
        Err(_) if is_host_abs => {
            return Some(GitMountDiagnostic::unreachable_host_worktree_pointer());
        }
        Err(_) => {
            return Some(GitMountDiagnostic::invalid_git_pointer(
                "Repository `.git` relative `gitdir:` target does not exist.",
            ));
        }
    }

    // Also inspect `<gitdir>/commondir` for unreachable host-absolute common-dir pointers.
    let commondir_file = resolved_gitdir.join("commondir");
    if let Ok(cm_meta) = fs::symlink_metadata(&commondir_file)
        && !cm_meta.file_type().is_symlink()
        && cm_meta.is_file()
        && let Ok(cm_text) =
            read_small_regular_file_nofollow(&commondir_file, MAX_GITDIR_POINTER_BYTES)
        && let Some(cm_target) = cm_text.lines().next().map(str::trim)
        && !cm_target.is_empty()
    {
        if is_foreign_os_absolute_path(cm_target) {
            return Some(GitMountDiagnostic::unreachable_host_worktree_pointer());
        }
        if is_host_absolute_git_path(cm_target)
            && !fs::symlink_metadata(Path::new(cm_target))
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            return Some(GitMountDiagnostic::unreachable_host_worktree_pointer());
        }
    }

    None
}

/// Classify raw `git` stderr into a structured, redacted, path-free [`GitMountDiagnostic`]
/// when the failure stems from Git ownership checks (`dubious ownership`) or an unreachable
/// linked worktree pointer (`v0.4 T013`).
#[must_use]
pub fn classify_git_stderr_diagnostic(stderr: &str) -> Option<GitMountDiagnostic> {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("dubious ownership")
        || (lower.contains("safe.directory") && lower.contains("owned by"))
    {
        return Some(GitMountDiagnostic::ownership_mismatch());
    }
    if lower.contains("not a git repository:")
        && (lower.contains(".git/worktrees/")
            || lower.contains(".git\\worktrees\\")
            || lower.contains("gitdir:"))
    {
        return Some(GitMountDiagnostic::unreachable_host_worktree_pointer());
    }
    None
}

fn is_path_token_byte(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'\'' | b'"' | b'`' | b')' | b']' | b'>' | b',' | b';')
}

/// Linear-time scrubber removing secrets, explicit forbidden paths, and host-absolute filesystem
/// paths (Unix host prefixes, Windows drive paths, UNC paths) from Git diagnostic messages.
#[must_use]
pub fn redact_git_diagnostic_text(raw: &str, forbidden_paths: &[&Path]) -> String {
    let mut text = redact_text(raw);

    let mut needles: Vec<String> = Vec::new();
    for path in forbidden_paths {
        let s = path.to_string_lossy().into_owned();
        if !s.is_empty() {
            needles.push(s);
        }
        if let Ok(canon) = fs::canonicalize(path) {
            let cs = canon.to_string_lossy().into_owned();
            if !cs.is_empty() {
                needles.push(cs);
            }
            let normalized = strip_windows_verbatim_drive_prefix(&canon)
                .to_string_lossy()
                .into_owned();
            if !normalized.is_empty() {
                needles.push(normalized);
            }
        }
    }
    needles.sort_by_key(|s| std::cmp::Reverse(s.len()));
    needles.dedup();
    for needle in &needles {
        text = text.replace(needle.as_str(), "[REDACTED_PATH]");
    }

    const UNIX_HOST_PREFIXES: &[&str] = &[
        "/home/",
        "/Users/",
        "/private/",
        "/var/",
        "/tmp/",
        "/mnt/",
        "/Volumes/",
        "/workspaces/",
        "/data/",
        "/opt/",
        "/srv/",
        "/root/",
    ];

    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &text[i..];
        let matched_unix = UNIX_HOST_PREFIXES
            .iter()
            .any(|prefix| rest.starts_with(prefix));
        let matched_win_drive = bytes.len().saturating_sub(i) >= 3
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/');
        let matched_unc = rest.starts_with("\\\\")
            && bytes.len().saturating_sub(i) >= 3
            && is_path_token_byte(bytes[i + 2]);

        if matched_unix || matched_win_drive || matched_unc {
            out.push_str("[REDACTED_PATH]");
            while i < bytes.len() && is_path_token_byte(bytes[i]) {
                i += 1;
            }
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if out.len() <= MAX_DIAGNOSTIC_TEXT_BYTES {
        return out;
    }
    let mut end = MAX_DIAGNOSTIC_TEXT_BYTES;
    while end > 0 && !out.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &out[..end])
}

/// Diagnose mount-induced Git problems for `repo_root` strictly read-only without modifying
/// repository files or global Git trust (`v0.4 T013`, `v0.6 T007`):
/// 1. Checks `<repo_root>/.git` for unreachable host-absolute worktree pointers or invalid pointers.
/// 2. If a `.git` entry exists, probes `git rev-parse --git-dir` via `git_config` to surface
///    directory ownership errors (`dubious ownership`) as a redacted [`GitMountDiagnostic`].
///
/// Unlike [`diagnose_git_mount`], this fallible variant returns `Err(...)` explicitly when the
/// configured Git binary cannot be launched, times out, or fails input validation so callers can
/// distinguish fixture/launch failures from a healthy mount.
pub fn try_diagnose_git_mount(
    repo_root: &Path,
    git_config: &GitCommandConfig,
) -> Result<Option<GitMountDiagnostic>, GitError> {
    if let Some(diag) = inspect_git_mount_health(repo_root) {
        return Ok(Some(diag));
    }
    if fs::symlink_metadata(repo_root.join(".git")).is_err() {
        return Ok(None);
    }
    let args = vec!["rev-parse".to_owned(), "--git-dir".to_owned()];
    match run_git_with_timeout(repo_root, &args, git_config) {
        Ok(_) => Ok(None),
        Err(GitError::MountDiagnostic(diag)) => Ok(Some(*diag)),
        Err(GitError::GitCommandFailed { exit_code, .. }) if exit_code >= 0 => Ok(None),
        Err(err) => Err(err),
    }
}

/// Diagnose mount-induced Git problems for `repo_root` strictly read-only without modifying
/// repository files or global Git trust (`v0.4 T013`):
/// 1. Checks `<repo_root>/.git` for unreachable host-absolute worktree pointers or invalid pointers.
/// 2. If a `.git` entry exists, probes `git rev-parse --git-dir` via `git_config` to surface
///    directory ownership errors (`dubious ownership`) as a redacted [`GitMountDiagnostic`].
#[must_use]
pub fn diagnose_git_mount(
    repo_root: &Path,
    git_config: &GitCommandConfig,
) -> Option<GitMountDiagnostic> {
    try_diagnose_git_mount(repo_root, git_config).ok().flatten()
}

/// Read-only inspection report for a single registered linked worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanWorktreeStatus {
    /// Administrative worktree name under `<git_common_dir>/worktrees/<name>`.
    pub name: String,
    /// Canonical (when present) working-tree root path.
    pub worktree_root: PathBuf,
    /// Canonical private git directory.
    pub git_dir: PathBuf,
    /// Classified worktree ownership (`linked_harness` or `anvil_managed`).
    pub worktree_kind: WorktreeKind,
    /// `true` if `worktree_root` currently exists on disk.
    pub exists_on_disk: bool,
    /// `true` if `<git_dir>/locked` exists.
    pub is_locked: bool,
    /// `true` if `gix` reports this entry as prunable.
    pub is_prunable: bool,
    /// `true` if this worktree matches an active claim path.
    pub is_active_claim: bool,
    /// Observed dirty state (`None` if missing or unreadable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_dirty: Option<bool>,
    /// Sorted dirty paths observed inside the worktree.
    #[serde(default)]
    pub dirty_paths: Vec<String>,
    /// Observed `HEAD` commit SHA (`None` if unborn, missing, or unreadable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// Observed `HEAD` branch name, if attached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_branch: Option<String>,
    /// Whether `head_sha` is an ancestor of `base_ref` (`None` if unborn/missing/unreadable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_merged_into_base: Option<bool>,
    /// Sorted reasons preventing automatic non-force removal.
    #[serde(default)]
    pub block_reasons: Vec<RemovalBlockReason>,
    /// `true` iff `block_reasons.is_empty()` (safe for unattended non-force removal).
    pub safe_to_remove: bool,
    /// Optional redacted mount diagnostic when this worktree pointer is unreachable or invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_diagnostic: Option<GitMountDiagnostic>,
}

/// Explicit, target-bound operator confirmation required before invoking `git worktree remove --force`
/// on a dirty or unmerged Anvil-managed worktree (`R019`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorForceConfirmation {
    /// Operator actor explicitly authorizing destructive removal.
    pub operator: ActorId,
    /// Exact administrative name of the single worktree authorized for `--force` removal.
    pub confirmed_worktree_name: String,
    /// Non-empty, secret-free audit rationale.
    pub reason: String,
}

impl OperatorForceConfirmation {
    /// Validate confirmation fields and verify exact binding to `target_worktree_name`.
    pub fn validate_for(&self, target_worktree_name: &str) -> Result<(), GitError> {
        if self.confirmed_worktree_name.trim() != target_worktree_name {
            return Err(GitError::InvalidInput(format!(
                "operator force confirmation targets {:?}, not {:?}",
                self.confirmed_worktree_name, target_worktree_name
            )));
        }
        if self.reason.chars().any(|c| c.is_control()) {
            return Err(GitError::InvalidInput(
                "operator force confirmation reason cannot contain control characters".to_owned(),
            ));
        }
        let trimmed = self.reason.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_CONFIRMATION_REASON_BYTES {
            return Err(GitError::InvalidInput(format!(
                "operator force confirmation reason length must be 1..={MAX_CONFIRMATION_REASON_BYTES}"
            )));
        }
        if contains_secret_literal(trimmed) {
            return Err(GitError::InvalidInput(
                "operator force confirmation reason cannot contain secret literals".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Record of a successfully removed orphan worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovedWorktree {
    /// Administrative worktree name.
    pub name: String,
    /// Removed checkout path.
    pub worktree_root: PathBuf,
    /// `true` iff `--force` was used under explicit [`OperatorForceConfirmation`].
    pub used_force: bool,
}

/// Summary of an unattended non-destructive [`reconcile_orphan_worktrees`] pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanReconciliationReport {
    /// Clean, merged, unlocked Anvil-managed orphans removed cleanly without `--force`.
    pub removed: Vec<RemovedWorktree>,
    /// Protected worktrees intentionally left untouched (with explicit `block_reasons`).
    pub skipped_protected: Vec<OrphanWorktreeStatus>,
}

/// Classification of a non-mutating `merge-check` base-freshness probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeCheckStatus {
    /// `base_ref` is an ancestor of `head_ref` (`behind_base == 0`).
    UpToDate,
    /// `head_ref` is already an ancestor of `base_ref` (`ahead_of_base == 0`, `behind_base > 0`).
    AlreadyMerged,
    /// `base_ref` advanced past `merge_base` while `head_ref` also has unmerged commits.
    BehindBase,
    /// `head_ref` and `base_ref` share no common ancestor (orphan/disjoint histories).
    NoCommonHistory,
}

/// Structured output of the non-mutating [`merge_check`] base-freshness probe (`R019`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckReport {
    /// Inspected head revision spec (defaults to `"HEAD"`).
    pub head_ref: String,
    /// Target base revision spec (for example, `"main"` or `"origin/main"`).
    pub base_ref: String,
    /// Resolved 40-char lowercase hex commit SHA of `head_ref`.
    pub head_sha: String,
    /// Resolved 40-char lowercase hex commit SHA of `base_ref`.
    pub base_sha: String,
    /// Best common ancestor SHA (`None` when histories are disjoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_base_sha: Option<String>,
    /// Commits reachable from `head_sha` but not `base_sha`.
    pub ahead_of_base: usize,
    /// Commits reachable from `base_sha` but not `head_sha`.
    pub behind_base: usize,
    /// `true` iff `base_sha` is an ancestor of (or equal to) `head_sha`.
    pub base_is_ancestor_of_head: bool,
    /// `true` iff `head_sha` is an ancestor of (or equal to) `base_sha`.
    pub head_is_ancestor_of_base: bool,
    /// Whether the checkout has uncommitted changes. Only the primary checkout ignores `.worktrees/`.
    pub worktree_is_dirty: bool,
    /// Sorted paths with uncommitted changes.
    #[serde(default)]
    pub dirty_paths: Vec<String>,
    /// High-level freshness classification.
    pub status: MergeCheckStatus,
    /// `true` iff `base_is_ancestor_of_head && !worktree_is_dirty`.
    pub fresh: bool,
}

/// Convert a free-form task title into a deterministic lowercase ASCII Git-safe slug
/// capped at [`MAX_SLUG_BYTES`].
#[must_use]
pub fn slugify_title(title: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in title.chars() {
        if out.len() >= MAX_SLUG_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "task".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Format the canonical `agent/<task>-<slug>` branch name for a task worktree (`R019`).
#[must_use]
pub fn format_agent_branch_name(task_id: &TaskId, title: &str) -> String {
    // Claim metadata permits at most 128 bytes. Keep the complete task
    // identifier (at most 113 ASCII bytes) and shorten only its title.
    let mut branch = format!("{}{}", task_branch_prefix(task_id), slugify_title(title));
    branch.truncate(128);
    branch.trim_end_matches('-').to_owned()
}

fn task_branch_prefix(task: &TaskId) -> String {
    // A slug never contains "--". Without this boundary, billing:T001
    // titled "T002 fix" would collide with billing-t001:T002 titled "fix".
    let separator = if task.prd_prefix().is_some() {
        "--"
    } else {
        "-"
    };
    format!("{WORKTREE_BRANCH_PREFIX}{}{separator}", task_segment(task))
}

/// Match the complete task portion, even when a PRD name looks like a task.
#[must_use]
pub fn matches_task_branch(task: &TaskId, branch: &str) -> bool {
    branch
        .strip_prefix(&task_branch_prefix(task))
        .is_some_and(|slug| !slug.is_empty() && slugify_title(slug) == slug)
}

/// Format the canonical administrative worktree directory name (`wt-<task>`).
#[must_use]
pub fn format_worktree_dir_name(task_id: &TaskId) -> String {
    format!("wt-{}", task_segment(task_id))
}

fn ends_with_u_hex(s: &str) -> bool {
    let Some((_, suffix)) = s.rsplit_once(".u") else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn task_segment(task_id: &TaskId) -> String {
    let Some((prefix, bare)) = task_id.as_str().split_once(':') else {
        return task_id.as_str().to_ascii_lowercase();
    };
    // A validated PRD prefix has up to 64 ASCII letters, digits, '-', '_', or '.'.
    // Preserve the original capitalization even on case-insensitive filesystems
    // without changing ordinary lowercase names (`v0.5-cutover:T001` -> `v0.5-cutover-t001`).
    // Because dotted slugs may end with `.u<hex>`, escape lowercase collisions with `.u0`
    // so `Foo:T001` (`foo.u4-t001`) and `foo.u4:T001` (`foo.u4.u0-t001`) remain strictly injective.
    let uppercase = prefix.bytes().fold(0u64, |bits, byte| {
        (bits << 1) | u64::from(byte.is_ascii_uppercase())
    });
    let mut segment = prefix.to_ascii_lowercase();
    if uppercase != 0 {
        segment.push_str(&format!(".u{uppercase:x}"));
    } else if ends_with_u_hex(&segment) {
        segment.push_str(".u0");
    }
    format!("{segment}-{}", bare.to_ascii_lowercase())
}

/// Check that the shared working tree is clean while ignoring `.worktrees/` (`OQ001`, `R019`).
///
/// Untracked files and nested linked worktrees under `.worktrees/` never trigger
/// [`GitError::DirtySharedTree`].
pub fn check_shared_tree_clean(repo: &GitRepo) -> Result<WorkingTreeStatus, GitError> {
    require_clean_checkout(repo, StatusOptions::shared_tree_default())
}

fn require_clean_checkout(
    repo: &GitRepo,
    options: StatusOptions,
) -> Result<WorkingTreeStatus, GitError> {
    let status = repo.status(&options)?;
    if status.is_dirty {
        return Err(GitError::DirtySharedTree {
            repo_root: repo.worktree_root().to_path_buf(),
            dirty_paths: status.all_paths(),
            truncated: status.truncated,
        });
    }
    Ok(status)
}

/// Plan a fresh claim. A previous managed checkout requires recorded custody
/// and is handled separately in [`prepare_claim_worktree`].
pub fn plan_claim_isolation(
    repo: &GitRepo,
    input: &ClaimIsolationInput,
) -> Result<ClaimIsolationPlan, GitError> {
    let detected = repo.worktree_kind();
    let head = repo.head_info()?;
    if head.is_unborn {
        return Err(GitError::UnbornHead {
            repo_root: repo.worktree_root().to_owned(),
        });
    }
    if detected == WorktreeKind::LinkedHarness {
        if input.custom_worktree_path.is_some() {
            return Err(GitError::InvalidInput(
                "already in a tool worktree. Retry without --worktree-path".to_owned(),
            ));
        }
        return Ok(ClaimIsolationPlan {
            action: IsolationAction::ReuseLinkedHarness,
            auto_enabled_worktree: false,
            detected_worktree_kind: detected,
            target_worktree_kind: detected,
            target_path: repo.worktree_root().to_owned(),
            branch: head.branch,
            reason: "keeping the tool worktree and its branch".to_owned(),
        });
    }
    if input.mode == ClaimIsolationMode::SharedTree {
        return Err(GitError::InvalidInput(
            "a claim requires its own worktree. Retry without --shared-tree".to_owned(),
        ));
    }
    let root = repo.canonical_repo_root();
    let mut parent = root
        .file_name()
        .ok_or_else(|| {
            GitError::InvalidInput(
                "cannot create a sibling worktree at the filesystem root".to_owned(),
            )
        })?
        .to_owned();
    parent.push(".anvil-rs-worktrees");
    let siblings = root.with_file_name(parent);
    let target_path = match input.custom_worktree_path.as_deref() {
        Some(custom) => anchor_worktree_target_path(custom, &siblings)?,
        None => siblings.join(format_worktree_dir_name(&input.task_id)),
    };
    Ok(ClaimIsolationPlan {
        action: IsolationAction::CreateAnvilWorktree,
        auto_enabled_worktree: input.mode == ClaimIsolationMode::Auto,
        detected_worktree_kind: detected,
        target_worktree_kind: WorktreeKind::AnvilManaged,
        target_path,
        branch: Some(format_agent_branch_name(&input.task_id, &input.task_title)),
        reason: "isolating the task in a new worktree from the default branch".to_owned(),
    })
}

fn claim_base_sources(repo: &GitRepo) -> Result<(Option<String>, Option<String>), GitError> {
    let remotes = repo.repo.remote_names();
    let branch = local_default_branch(repo, &remotes)?;
    // A configured upstream takes precedence over the checkout's tracking branch,
    // push defaults and an origin fork. Never pass a raw branch.*.remote to Git.
    let upstream = branch
        .as_deref()
        .and_then(|branch| repo.repo.branch_remote_name(branch, Direction::Fetch));
    let remote = match &upstream {
        Some(name) => name.as_symbol(),
        None if remotes.len() == 1 => remotes
            .first()
            .and_then(|name| std::str::from_utf8(name).ok()),
        None => None,
    };
    let remote = remote
        .filter(|name| {
            gix::remote::name::validated(*name).is_ok()
                && repo.repo.try_find_remote(*name).is_some_and(|result| {
                    result.is_ok_and(|remote| remote.url(Direction::Fetch).is_some())
                })
        })
        .map(str::to_owned);
    Ok((branch, remote))
}

/// Check what can be established offline. Only preparation contacts a remote.
fn check_claim_base_available(repo: &GitRepo, assertion: Option<&str>) -> Result<(), GitError> {
    let (branch, remote) = claim_base_sources(repo)?;
    if remote.is_none() {
        let base = local_claim_base(repo, None, branch.as_deref(), ClaimBaseFallback::NoRemote)?;
        check_requested_base(repo, assertion, &base)?;
    }
    Ok(())
}

/// Resolve the project's default branch independently of the caller's checkout.
/// Discovery and fetch share one ten-second budget. Fetch the objects without
/// updating local branches or sharing a mutable FETCH_HEAD with concurrent claims.
pub fn resolve_claim_base(
    repo: &GitRepo,
    config: &GitCommandConfig,
) -> Result<ClaimBase, GitError> {
    config.validate()?;
    let (branch, remote) = claim_base_sources(repo)?;
    let local = |advertised, reason| local_claim_base(repo, advertised, branch.as_deref(), reason);
    let Some(remote) = remote.as_deref() else {
        return local(None, ClaimBaseFallback::NoRemote);
    };
    let mut config = config.clone();
    config.timeout_secs = config.timeout_secs.min(CLAIM_FETCH_TIMEOUT_SECS);
    let deadline = Instant::now() + Duration::from_secs(config.timeout_secs);
    let run = |args: &[&str]| {
        let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        run_git_until(repo.canonical_repo_root(), &args, &config, deadline)
    };

    // origin/HEAD may be stale if the server changed its default since the clone.
    let advertised = run(&["ls-remote", "--symref", "--", remote, "HEAD"])
        .and_then(|(output, _)| parse_remote_head(&output));
    let (branch, base_sha) = match advertised {
        Ok(head) => head,
        Err(error) => return local(None, fetch_fallback(error)),
    };

    // Fetch by the advertised ID, not a mutable ref. Ignore configured ref mappings
    // (even mirror mappings), tag following and pruning to protect existing local refs.
    let fetched = run(&[
        "fetch",
        "--no-write-fetch-head",
        "--refmap=",
        "--no-tags",
        "--no-prune",
        "--no-recurse-submodules",
        "--no-auto-maintenance",
        "--",
        remote,
        &base_sha,
    ])
    .and_then(|_| repo.rev_parse_commit(&base_sha));
    match fetched {
        Ok(base_sha) => Ok(ClaimBase {
            branch,
            base_sha,
            fallback_reason: None,
        }),
        Err(error) => local(Some(&branch), fetch_fallback(error)),
    }
}

fn parse_remote_head(output: &[u8]) -> Result<(String, String), GitError> {
    let invalid_head = || GitError::InvalidInput("remote has no default branch".to_owned());
    let output = std::str::from_utf8(output).map_err(|err| {
        GitError::InvalidInput(format!(
            "remote has no default branch (non-UTF-8 ls-remote output: {err})"
        ))
    })?;
    let mut head = output
        .lines()
        .filter_map(|line| line.strip_suffix("\tHEAD"));
    let branch = head
        .next()
        .and_then(|line| line.strip_prefix("ref: refs/heads/"))
        .ok_or_else(invalid_head)?;
    claim_branch_ref(branch).ok_or_else(invalid_head)?;
    let sha = head.next().ok_or_else(invalid_head)?;
    validate_commit_sha_hex(sha)?;
    Ok((branch.to_owned(), sha.to_owned()))
}

fn fetch_fallback(error: GitError) -> ClaimBaseFallback {
    match error {
        GitError::GitCommandTimedOut { .. } => ClaimBaseFallback::FetchTimedOut,
        _ => ClaimBaseFallback::FetchFailed,
    }
}

fn claim_branch_ref(branch: &str) -> Option<String> {
    validate_branch_name_syntax(branch).ok()?;
    let full_name = format!("refs/heads/{branch}");
    gix::validate::reference::branch_name(full_name.as_str().into()).ok()?;
    Some(full_name)
}

fn find_local_claim_branch<'repo>(
    repo: &'repo GitRepo,
    branch: &str,
) -> Result<Option<gix::Reference<'repo>>, GitError> {
    // Ignore malformed hints, but propagate errors reading a valid reference.
    let Some(full_name) = claim_branch_ref(branch) else {
        return Ok(None);
    };
    repo.repo
        .try_find_reference(full_name.as_str())
        .map_err(|error| GitError::Gix(redact_text(&error.to_string())))
}

fn local_default_branch(
    repo: &GitRepo,
    remotes: &gix::remote::Names,
) -> Result<Option<String>, GitError> {
    let git_error = |error: gix::Error| GitError::Gix(redact_text(&error.to_string()));
    // Cached symbolic HEADs describe the project more reliably than a user's
    // init.defaultBranch. Only use their names, never the cached commit.
    let mut defaults = BTreeSet::new();
    for remote in remotes {
        let Ok(remote) = std::str::from_utf8(remote) else {
            continue;
        };
        if gix::remote::name::validated(remote).is_err() {
            continue;
        }
        let prefix = format!("refs/remotes/{remote}/");
        if let Some(branch) = repo
            .repo
            .try_find_reference(format!("{prefix}HEAD").as_str())
            .map_err(git_error)?
            .as_ref()
            .and_then(|head| head.inner().target.try_name())
            .and_then(|name| std::str::from_utf8(name.as_bstr()).ok())
            .and_then(|name| name.strip_prefix(&prefix))
            && find_local_claim_branch(repo, branch)?.is_some()
        {
            defaults.insert(branch.to_owned());
        }
    }
    if defaults.len() == 1 {
        return Ok(defaults.pop_first());
    }
    let configured = repo.repo.config_snapshot().string("init.defaultBranch");
    let candidates = [
        configured
            .as_ref()
            .and_then(|name| std::str::from_utf8(name).ok()),
        Some("main"),
        Some("master"),
    ];
    for name in candidates.into_iter().flatten() {
        if find_local_claim_branch(repo, name)?.is_some() {
            return Ok(Some(name.to_owned()));
        }
    }

    // A local-only repository may have been initialized with any branch name.
    // In a clone, a lone local branch can instead be a feature tracking a fork.
    if remotes.is_empty() {
        let managed = registered_task_branches(repo)?;
        let references = repo.repo.references().map_err(git_error)?;
        let mut candidate = None;
        for branch in references.local_branches().map_err(git_error)? {
            let branch = branch.map_err(git_error)?;
            let name = std::str::from_utf8(branch.name().shorten()).map_err(|err| {
                GitError::InvalidInput(format!("non-UTF-8 local branch name: {err}"))
            })?;
            if !managed.contains(name) && candidate.replace(name.to_owned()).is_some() {
                return Ok(None);
            }
        }
        return Ok(candidate);
    }
    Ok(None)
}

// A local-only repository with one default branch must still have one
// identifiable default after the first claim. A prefix alone is not proof.
fn registered_task_branches(repo: &GitRepo) -> Result<BTreeSet<String>, GitError> {
    let mut branches = BTreeSet::new();
    for entry in repo.list_linked_worktrees()? {
        if !entry.exists_on_disk || entry.worktree_kind != WorktreeKind::AnvilManaged {
            continue;
        }
        let marker_path = entry.git_dir.join(ANVIL_MANAGED_WORKTREE_MARKER);
        let Ok(marker) = read_small_regular_file_nofollow(&marker_path, 512) else {
            continue;
        };
        let mut lines = marker.lines();
        let (Some("anvil-managed-worktree:v2"), Some(task), Some(branch)) =
            (lines.next(), lines.next(), lines.next())
        else {
            continue;
        };
        let Ok(task) = TaskId::new(task) else {
            continue;
        };
        if marker != managed_marker(&task, branch) || !matches_marked_task_branch(&task, branch) {
            continue;
        }
        // Only verified checkouts can be excluded from default resolution.
        // A broken checkout leaves any surviving branch in the candidate set.
        if let Ok(checkout) = GitRepo::discover(&entry.worktree_root)
            && checkout.worktree_root() == entry.worktree_root
            && checkout.git_dir() == entry.git_dir
            && checkout.git_common_dir() == repo.git_common_dir()
            && verified_branch_tip(&checkout, branch).is_ok()
        {
            branches.insert(branch.to_owned());
        }
    }
    Ok(branches)
}

fn legacy_branch_prefix(task: &TaskId) -> String {
    let segment = task.as_str().to_ascii_lowercase().replace(':', "-");
    format!("{WORKTREE_BRANCH_PREFIX}{segment}-")
}

fn matches_marked_task_branch(task: &TaskId, branch: &str) -> bool {
    // Only an exact task marker can disambiguate a legacy alias.
    matches_task_branch(task, branch)
        || (task.prd_prefix().is_some()
            && branch
                .strip_prefix(&legacy_branch_prefix(task))
                .is_some_and(|slug| !slug.is_empty() && slugify_title(slug) == slug))
}

/// Earlier qualified branch names can also describe a different task.
/// Require explicit selection instead of silently inspecting an unrelated HEAD.
pub fn has_legacy_task_branch(repo: &GitRepo, task: &TaskId) -> Result<bool, GitError> {
    if task.prd_prefix().is_none() {
        return Ok(false);
    }
    let prefix = legacy_branch_prefix(task);
    let git_error = |error: gix::Error| GitError::Gix(redact_text(&error.to_string()));
    let references = repo.repo.references().map_err(git_error)?;
    for branch in references.local_branches().map_err(git_error)? {
        let branch = branch.map_err(git_error)?;
        if let Ok(name) = std::str::from_utf8(branch.name().shorten())
            && let Some(slug) = name.strip_prefix(&prefix)
            && slugify_title(slug) == slug
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn local_branch_commit(repo: &GitRepo, branch: &str) -> Result<Option<String>, GitError> {
    let Some(mut reference) = find_local_claim_branch(repo, branch)? else {
        return Ok(None);
    };
    let commit = reference
        .peel_to_commit()
        .map_err(|error| GitError::Gix(redact_text(&error.to_string())))?;
    Ok(Some(commit.id.to_string()))
}

fn local_claim_base(
    repo: &GitRepo,
    advertised_branch: Option<&str>,
    local_branch: Option<&str>,
    reason: ClaimBaseFallback,
) -> Result<ClaimBase, GitError> {
    // A renamed remote default may not exist locally yet.
    for branch in advertised_branch.into_iter().chain(local_branch) {
        let Some(base_sha) = local_branch_commit(repo, branch)? else {
            continue;
        };
        return Ok(ClaimBase {
            branch: branch.to_owned(),
            base_sha,
            fallback_reason: Some(reason),
        });
    }
    Err(GitError::InvalidInput(
        "cannot determine the local default branch".to_owned(),
    ))
}

/// Check local claim prerequisites without fetching, creating or moving a checkout.
/// A stale or occupied destination disqualifies only that task. Report other I/O failures.
pub fn available_claim_checkout(
    repo: &GitRepo,
    request: &ClaimWorktreeRequest,
) -> Result<Option<ClaimIsolationPlan>, GitError> {
    match inspect_claim_checkout(repo, request) {
        Ok((plan, existing)) => {
            if let Some(managed) = &existing
                && managed.status(&StatusOptions::default())?.truncated
            {
                return Ok(None);
            }
            // HEAD and relative revisions are local to the checkout being resumed.
            check_claim_base_available(
                existing.as_ref().unwrap_or(repo),
                request.base_ref.as_deref(),
            )?;
            Ok(Some(plan))
        }
        Err(error @ (GitError::InvalidInput(_) | GitError::WorktreeAlreadyExists { .. }))
            if request.isolation.mode == ClaimIsolationMode::SharedTree
                || request.isolation.custom_worktree_path.is_some() =>
        {
            Err(error)
        }
        Err(
            GitError::DirtySharedTree { .. }
            | GitError::BranchAlreadyExists { .. }
            | GitError::WorktreeAlreadyExists { .. }
            | GitError::UnbornHead { .. }
            | GitError::InvalidInput(_),
        ) => Ok(None),
        Err(GitError::NotARepository { .. }) if request.previous.is_some() => Ok(None),
        Err(error) => Err(error),
    }
}

// Claim repeats this inspection even when the task came from an offer.
fn inspect_claim_checkout(
    repo: &GitRepo,
    request: &ClaimWorktreeRequest,
) -> Result<(ClaimIsolationPlan, Option<GitRepo>), GitError> {
    request.git_config.validate()?;
    claim_path(repo.canonical_repo_root())?;
    if let Some(target) = &request.isolation.custom_worktree_path {
        claim_path(target)?;
    }
    if let Some(diagnostic) = inspect_git_mount_health(repo.worktree_root()) {
        return Err(GitError::MountDiagnostic(Box::new(diagnostic)));
    }
    let mut plan = plan_claim_isolation(repo, &request.isolation)?;
    if let Some(previous) = &request.previous {
        if request.isolation.mode == ClaimIsolationMode::SharedTree
            || (request.isolation.custom_worktree_path.is_some()
                && plan.target_path != previous.worktree_root)
        {
            return Err(GitError::InvalidInput(
                "this task already has a worktree. Retry without a worktree override".to_owned(),
            ));
        }
        let existing = verified_managed_checkout(repo, previous, &request.isolation.task_id)?;
        plan.action = IsolationAction::ReuseAnvilWorktree;
        plan.target_path.clone_from(&previous.worktree_root);
        plan.branch = Some(previous.branch.clone());
        plan.target_worktree_kind = WorktreeKind::AnvilManaged;
        plan.auto_enabled_worktree = false;
        return Ok((plan, Some(existing)));
    }
    if plan.action == IsolationAction::ReuseLinkedHarness {
        verify_linked_checkout(repo, repo, &plan.target_path)?;
        require_clean_checkout(repo, StatusOptions::default())?;
        let branch = plan.branch.as_deref().ok_or_else(|| {
            GitError::InvalidInput(
                "the worktree has no branch. Switch to its branch and retry the claim".to_owned(),
            )
        })?;
        verified_branch_tip(repo, branch)?;
        return Ok((plan, None));
    }

    let branch = plan.branch.as_deref().ok_or_else(|| {
        GitError::InvalidInput("missing branch name for worktree creation".to_owned())
    })?;
    validate_branch_for_creation(repo, branch)?;
    plan.target_path = fresh_claim_target(repo, &plan.target_path)?;
    Ok((plan, None))
}

fn fresh_claim_target(repo: &GitRepo, path: &Path) -> Result<PathBuf, GitError> {
    let target = validate_target_path_for_creation(
        path,
        repo.canonical_repo_root(),
        repo.git_dir(),
        repo.git_common_dir(),
    )?;
    claim_path(&target)?;
    if repo
        .list_linked_worktrees()?
        .iter()
        .any(|entry| target.starts_with(&entry.worktree_root))
    {
        return Err(GitError::InvalidInput(
            "choose a destination outside existing worktrees".to_owned(),
        ));
    }
    Ok(target)
}

/// Prepare an isolated checkout for a new claim, or resume the same task's
/// registered worktree. Never infer custody from a matching path or branch.
pub fn prepare_claim_worktree(
    repo: &GitRepo,
    request: &ClaimWorktreeRequest,
) -> Result<PreparedClaimWorktree, GitError> {
    let (plan, existing) = inspect_claim_checkout(repo, request)?;
    if plan.action != IsolationAction::CreateAnvilWorktree {
        return prepare_existing_checkout(existing.as_ref().unwrap_or(repo), request, plan.action);
    }
    let branch = plan.branch.ok_or_else(|| {
        GitError::InvalidInput("missing branch name for worktree creation".to_owned())
    })?;
    let base = requested_claim_base(repo, request)?;
    let resolved_start_sha = match request
        .start_commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(spec) => repo.rev_parse_commit(spec)?,
        None => base.base_sha.clone(),
    };
    // A fetch may take seconds. Recheck the destination before creating parents.
    let target = fresh_claim_target(repo, &plan.target_path)?;
    let path = claim_path(&target)?;
    ensure_worktree_parent_dir(&target)?;

    let args = [
        "worktree".to_owned(),
        "add".to_owned(),
        "-b".to_owned(),
        branch.clone(),
        "--".to_owned(),
        path.to_owned(),
        resolved_start_sha.clone(),
    ];
    run_git_with_timeout(repo.canonical_repo_root(), &args, &request.git_config)?;

    // Do not remove an unverified checkout or branch. A hook or concurrent
    // Git process could already have written there or changed its identity.
    let created = GitRepo::discover(&target)?;
    verify_linked_checkout(repo, &created, &target)?;
    let start_sha = verified_branch_tip(&created, &branch)?;
    if start_sha != resolved_start_sha {
        return Err(GitError::InvalidInput(
            "the new branch moved during setup. Inspect the checkout before retrying".to_owned(),
        ));
    }
    verify_pristine_checkout(&created, &request.git_config)?;
    write_anvil_managed_marker(created.git_dir(), &request.isolation.task_id, &branch)?;
    Ok(PreparedClaimWorktree {
        task_id: request.isolation.task_id.clone(),
        action: plan.action,
        created: true,
        auto_enabled_worktree: plan.auto_enabled_worktree,
        worktree_kind: WorktreeKind::AnvilManaged,
        worktree_root: target,
        canonical_repo_root: repo.canonical_repo_root().to_owned(),
        repository_id: repo.repository_id().to_owned(),
        branch: Some(branch),
        start_sha,
        base_sha: base.base_sha,
        fallback_reason: base.fallback_reason,
        commits_ahead: 0,
        dirty_paths: Vec::new(),
        reason: plan.reason,
    })
}

/// Git can discard ignored files even on a non-force removal. List all
/// untracked paths without exclusions, in addition to tracked changes.
fn verify_pristine_checkout(repo: &GitRepo, config: &GitCommandConfig) -> Result<(), GitError> {
    let args = [
        "ls-files".to_owned(),
        "--others".to_owned(),
        "-z".to_owned(),
    ];
    if repo.status(&StatusOptions::default())?.is_dirty
        || !run_git_with_timeout(repo.worktree_root(), &args, config)?
            .0
            .is_empty()
    {
        return Err(GitError::InvalidInput(
            "the new worktree contains local changes. Inspect it before retrying".to_owned(),
        ));
    }
    Ok(())
}

fn requested_claim_base(
    repo: &GitRepo,
    request: &ClaimWorktreeRequest,
) -> Result<ClaimBase, GitError> {
    let base = resolve_claim_base(repo, &request.git_config)?;
    check_requested_base(repo, request.base_ref.as_deref(), &base)?;
    Ok(base)
}

fn check_requested_base(
    repo: &GitRepo,
    assertion: Option<&str>,
    base: &ClaimBase,
) -> Result<(), GitError> {
    if let Some(spec) = assertion
        && repo.rev_parse_commit(spec)? != base.base_sha
    {
        return Err(GitError::InvalidInput(
            "the requested base differs from the project default. Retry without --base-ref"
                .to_owned(),
        ));
    }
    Ok(())
}

fn claim_path(path: &Path) -> Result<&str, GitError> {
    reject_state_components(path)?;
    if is_windows_unc_path(path) {
        return Err(GitError::InvalidInput(
            "worktree path must be on a local drive, not a network UNC share".to_owned(),
        ));
    }
    path.to_str()
        .filter(|text| text.trim() == *text && !text.chars().any(char::is_control))
        .ok_or_else(|| {
            GitError::InvalidInput(
                "worktree path must be UTF-8 without control characters".to_owned(),
            )
        })
}

fn custody_error() -> GitError {
    GitError::InvalidInput(
        "unsafe worktree reuse. Check git worktree list and restore the original checkout and branch before retrying".to_owned(),
    )
}

fn custody_error_with_cause(cause: impl std::fmt::Display) -> GitError {
    GitError::InvalidInput(format!(
        "unsafe worktree reuse ({}). Check git worktree list and restore the original checkout and branch before retrying",
        redact_text(&cause.to_string())
    ))
}

fn verify_linked_checkout(repo: &GitRepo, linked: &GitRepo, path: &Path) -> Result<(), GitError> {
    claim_path(path)?;
    if let Some(diagnostic) = inspect_git_mount_health(path) {
        return Err(GitError::MountDiagnostic(Box::new(diagnostic)));
    }
    if linked.worktree_root() != path
        || linked.git_common_dir() != repo.git_common_dir()
        || !linked.identity().is_linked_worktree
    {
        return Err(custody_error());
    }
    // Registration is keyed by the private Git directory, which can differ
    // from the checkout name. Check this single entry again after a fetch.
    let id = linked
        .git_dir()
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(custody_error)?;
    let registration = repo
        .repo
        .worktree_proxy_by_id(id)
        .map_err(custody_error_with_cause)?
        .ok_or_else(custody_error)?;
    let registered_path = registration.base().map_err(custody_error_with_cause)?;
    reject_state_components(&registered_path)?;
    if registration.is_locked()
        || registration.is_prunable()
        || canonicalize_local_path(registration.git_dir())? != linked.git_dir()
        || canonicalize_local_path(&registered_path)? != path
        || !path.is_dir()
    {
        return Err(custody_error());
    }
    Ok(())
}

fn verified_branch_tip(repo: &GitRepo, branch: &str) -> Result<String, GitError> {
    let head = repo.head_info()?;
    let reference = find_local_claim_branch(repo, branch)?.ok_or_else(custody_error)?;
    let tip = reference.try_id().ok_or_else(custody_error)?.to_string();
    if head.branch.as_deref() != Some(branch) || head.commit_sha.as_ref() != Some(&tip) {
        return Err(custody_error());
    }
    Ok(tip)
}

fn managed_marker(task: &TaskId, branch: &str) -> String {
    format!("anvil-managed-worktree:v2\n{task}\n{branch}\n")
}

fn verified_managed_checkout(
    repo: &GitRepo,
    previous: &PriorClaimWorktree,
    task: &TaskId,
) -> Result<GitRepo, GitError> {
    verified_claim_checkout(repo, previous, task, WorktreeKind::AnvilManaged)
}

/// Verify a recorded checkout for inspection. A tool checkout never
/// establishes Anvil ownership or authorizes a managed resume.
pub fn verified_claim_checkout(
    repo: &GitRepo,
    previous: &PriorClaimWorktree,
    task: &TaskId,
    kind: WorktreeKind,
) -> Result<GitRepo, GitError> {
    let path = &previous.worktree_root;
    claim_path(path)?;
    if previous.repository_id != repo.repository_id()
        || !path.is_absolute()
        || canonicalize_local_path(path).as_ref().ok() != Some(path)
    {
        return Err(custody_error());
    }
    let linked = GitRepo::discover(path)?;
    verify_linked_checkout(repo, &linked, path)?;
    if linked.worktree_kind() != kind {
        return Err(custody_error());
    }
    if kind == WorktreeKind::AnvilManaged {
        let marker = linked.git_dir().join(ANVIL_MANAGED_WORKTREE_MARKER);
        if !matches_marked_task_branch(task, &previous.branch)
            || read_small_regular_file_nofollow(&marker, 512).map_err(custody_error_with_cause)?
                != managed_marker(task, &previous.branch)
        {
            return Err(custody_error());
        }
    }
    verified_branch_tip(&linked, &previous.branch)?;
    Ok(linked)
}

fn prepare_existing_checkout(
    repo: &GitRepo,
    request: &ClaimWorktreeRequest,
    action: IsolationAction,
) -> Result<PreparedClaimWorktree, GitError> {
    let managed = action == IsolationAction::ReuseAnvilWorktree;
    let branch = repo.head_info()?.branch.ok_or_else(|| {
        GitError::InvalidInput(
            "the worktree has no branch. Switch to its branch and retry the claim".to_owned(),
        )
    })?;
    let mut start_sha = verified_branch_tip(repo, &branch)?;
    let base = requested_claim_base(repo, request)?;
    let (commits_ahead, _) = repo.ahead_behind_counts(&start_sha, &base.base_sha)?;
    // Discovery and fetch can take ten seconds. Reopen and validate the
    // checkout, branch and status after that window, before any fast-forward.
    let current = if let Some(previous) = &request.previous {
        verified_managed_checkout(repo, previous, &request.isolation.task_id)?
    } else {
        let linked = GitRepo::discover(repo.worktree_root())?;
        verify_linked_checkout(repo, &linked, repo.worktree_root())?;
        linked
    };
    if current.git_dir() != repo.git_dir() || verified_branch_tip(&current, &branch)? != start_sha {
        return Err(custody_error());
    }
    let status = if managed {
        current.status(&StatusOptions::default())?
    } else {
        require_clean_checkout(&current, StatusOptions::default())?
    };
    let dirty_paths = status.all_paths();
    if status.truncated {
        return Err(GitError::StatusFailed {
            reason: "too many uncommitted paths. Inspect git status before retrying".to_owned(),
        });
    }
    if managed && !status.is_dirty && commits_ahead == 0 && start_sha != base.base_sha {
        // Only a true fast-forward is allowed. Git must also refuse to
        // overwrite ignored local files even if they were absent from status.
        let args = [
            "merge".to_owned(),
            "--ff-only".to_owned(),
            "--no-autostash".to_owned(),
            "--no-overwrite-ignore".to_owned(),
            "--".to_owned(),
            base.base_sha.clone(),
        ];
        if verified_branch_tip(&current, &branch)? != start_sha {
            return Err(custody_error());
        }
        run_git_with_timeout(repo.worktree_root(), &args, &request.git_config)?;
        start_sha = verified_branch_tip(&current, &branch)?;
        if start_sha != base.base_sha {
            return Err(custody_error());
        }
        require_clean_checkout(
            &GitRepo::discover(repo.worktree_root())?,
            StatusOptions::default(),
        )?;
    }
    Ok(PreparedClaimWorktree {
        task_id: request.isolation.task_id.clone(),
        action,
        created: false,
        auto_enabled_worktree: false,
        worktree_kind: repo.worktree_kind(),
        worktree_root: repo.worktree_root().to_owned(),
        canonical_repo_root: repo.canonical_repo_root().to_owned(),
        repository_id: repo.repository_id().to_owned(),
        branch: Some(branch),
        start_sha,
        base_sha: base.base_sha,
        fallback_reason: base.fallback_reason,
        commits_ahead,
        dirty_paths,
        reason: if managed {
            "resuming this task's existing worktree"
        } else {
            "keeping the tool worktree and its branch"
        }
        .to_owned(),
    })
}

/// Safely roll back an Anvil-managed worktree and branch that were freshly created by
/// [`prepare_claim_worktree`] when subsequent claim acquisition fails (`R005`, `R019`).
///
/// Safety invariants:
/// - No-op when `prepared.created` is `false` (never touches pre-existing shared trees,
///   `linked_harness` worktrees, or reused worktrees).
/// - Uses non-force [`remove_orphan_worktree`] (`git worktree remove -- <path>`) so dirty,
///   locked, unmerged, or non-Anvil-managed worktrees are never destructively deleted.
/// - Atomically deletes `refs/heads/<branch>` via `git update-ref -d <ref> <base_sha>`
///   compare-and-delete ONLY if the branch still points at `prepared.base_sha`.
pub fn rollback_created_claim_worktree(
    repo: &GitRepo,
    prepared: &PreparedClaimWorktree,
    git_config: &GitCommandConfig,
) -> Result<(), GitError> {
    if !prepared.created {
        return Ok(());
    }
    if prepared.worktree_kind != WorktreeKind::AnvilManaged {
        return Err(GitError::InvalidInput(format!(
            "refusing to roll back non-anvil_managed worktree kind {}",
            prepared.worktree_kind
        )));
    }
    git_config.validate()?;
    validate_commit_sha_hex(&prepared.base_sha)?;

    let previous = PriorClaimWorktree {
        branch: prepared.branch.clone().ok_or_else(custody_error)?,
        worktree_root: prepared.worktree_root.clone(),
        repository_id: prepared.repository_id.clone(),
    };
    let linked = verified_managed_checkout(repo, &previous, &prepared.task_id)?;
    if prepared.start_sha != prepared.base_sha
        || verified_branch_tip(&linked, &previous.branch)? != prepared.base_sha
    {
        return Err(GitError::DestructiveRemovalRefused {
            name: previous.branch,
            worktree_root: previous.worktree_root,
            reasons: vec![RemovalBlockReason::UnmergedCommits],
        });
    }
    verify_pristine_checkout(&linked, git_config)?;
    remove_orphan_worktree(
        repo,
        claim_path(&prepared.worktree_root)?,
        &[],
        &prepared.base_sha,
        None,
        git_config,
    )?;
    let args = [
        "update-ref".to_owned(),
        "--no-deref".to_owned(),
        "-d".to_owned(),
        format!("refs/heads/{}", previous.branch),
        prepared.base_sha.clone(),
    ];
    run_git_with_timeout(repo.canonical_repo_root(), &args, git_config)?;
    Ok(())
}

/// Inspect all registered linked worktrees strictly read-only via `gix` and classify which
/// orphans are safe for non-force removal vs protected by active claims, harness ownership,
/// locks, dirty files, or unmerged commits (`R019`).
pub fn inspect_orphan_worktrees(
    repo: &GitRepo,
    active_worktree_paths: &[PathBuf],
    base_ref: &str,
) -> Result<Vec<OrphanWorktreeStatus>, GitError> {
    let base_sha = repo.rev_parse_commit(base_ref)?;
    let active_canonical: BTreeSet<PathBuf> = active_worktree_paths
        .iter()
        .map(|p| canonicalize_local_path(p).unwrap_or_else(|_| p.clone()))
        .collect();

    let linked = repo.list_linked_worktrees()?;
    let mut reports = Vec::with_capacity(linked.len());

    for wt in linked {
        let is_active_claim = active_canonical.contains(&wt.worktree_root);
        let mut reasons: BTreeSet<RemovalBlockReason> = BTreeSet::new();

        if wt.worktree_kind != WorktreeKind::AnvilManaged {
            reasons.insert(RemovalBlockReason::NotAnvilManaged);
        }
        if is_active_claim {
            reasons.insert(RemovalBlockReason::ActiveClaimPresent);
        }
        if wt.is_locked {
            reasons.insert(RemovalBlockReason::WorktreeLocked);
        }
        if wt.worktree_root == repo.worktree_root() {
            reasons.insert(RemovalBlockReason::CurrentCheckout);
        }

        let mut is_dirty = None;
        let mut dirty_paths = Vec::new();
        let mut head_sha = None;
        let mut head_branch = None;
        let mut is_merged_into_base = None;
        let mut mount_diagnostic = None;

        if !wt.exists_on_disk {
            reasons.insert(RemovalBlockReason::MissingCheckout);
            if is_host_absolute_git_path(&wt.worktree_root.to_string_lossy()) {
                mount_diagnostic = Some(GitMountDiagnostic::unreachable_host_worktree_pointer());
            }
        } else {
            mount_diagnostic = inspect_git_mount_health(&wt.worktree_root);
            match GitRepo::discover(&wt.worktree_root) {
                Ok(wt_repo) => {
                    match wt_repo.status(&StatusOptions::default()) {
                        Ok(st) => {
                            is_dirty = Some(st.is_dirty);
                            if st.is_dirty {
                                dirty_paths = st.all_paths();
                                reasons.insert(RemovalBlockReason::DirtyWorkingTree);
                            }
                        }
                        Err(_) => {
                            reasons.insert(RemovalBlockReason::UnreadableState);
                        }
                    }
                    match wt_repo.head_info() {
                        Ok(head) => {
                            head_branch = head.branch;
                            head_sha = head.commit_sha.clone();
                            if let Some(ref sha) = head.commit_sha {
                                match repo.is_ancestor(sha, &base_sha) {
                                    Ok(merged) => {
                                        is_merged_into_base = Some(merged);
                                        if !merged {
                                            reasons.insert(RemovalBlockReason::UnmergedCommits);
                                        }
                                    }
                                    Err(_) => {
                                        reasons.insert(RemovalBlockReason::UnreadableState);
                                    }
                                }
                            } else {
                                // Unborn HEAD has zero commits of its own.
                                is_merged_into_base = Some(true);
                            }
                        }
                        Err(_) => {
                            reasons.insert(RemovalBlockReason::UnreadableState);
                        }
                    }
                }
                Err(GitError::MountDiagnostic(diag)) => {
                    mount_diagnostic = Some(*diag);
                    reasons.insert(RemovalBlockReason::UnreadableState);
                }
                Err(_) => {
                    reasons.insert(RemovalBlockReason::UnreadableState);
                }
            }
        }

        let block_reasons: Vec<RemovalBlockReason> = reasons.into_iter().collect();
        let safe_to_remove = block_reasons.is_empty();
        reports.push(OrphanWorktreeStatus {
            name: wt.name,
            worktree_root: wt.worktree_root,
            git_dir: wt.git_dir,
            worktree_kind: wt.worktree_kind,
            exists_on_disk: wt.exists_on_disk,
            is_locked: wt.is_locked,
            is_prunable: wt.is_prunable,
            is_active_claim,
            is_dirty,
            dirty_paths,
            head_sha,
            head_branch,
            is_merged_into_base,
            block_reasons,
            safe_to_remove,
            mount_diagnostic,
        });
    }

    Ok(reports)
}

/// Remove a single orphan worktree with fail-closed protection against destructive data loss.
///
/// - Clean, merged, unlocked Anvil-managed orphans with no active claim are removed cleanly
///   via non-force `git worktree remove -- <path>`.
/// - Dirty or unmerged Anvil-managed orphans FAIL CLOSED with
///   [`GitError::DestructiveRemovalRefused`] unless an explicit target-bound
///   [`OperatorForceConfirmation`] is provided.
/// - Harness-owned (`linked_harness`), active-claim, locked, missing, or unreadable worktrees
///   are ALWAYS refused even if an operator confirmation is supplied.
pub fn remove_orphan_worktree(
    repo: &GitRepo,
    target_name_or_path: &str,
    active_worktree_paths: &[PathBuf],
    base_ref: &str,
    operator_confirmation: Option<&OperatorForceConfirmation>,
    git_config: &GitCommandConfig,
) -> Result<RemovedWorktree, GitError> {
    git_config.validate()?;
    let trimmed = target_name_or_path.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(GitError::InvalidInput(
            "target worktree identifier cannot be empty or contain control characters".to_owned(),
        ));
    }

    let statuses = inspect_orphan_worktrees(repo, active_worktree_paths, base_ref)?;
    let target_path = Path::new(trimmed);
    let target_canonical = canonicalize_local_path(target_path).ok().or_else(|| {
        if !target_path.is_absolute() && !target_path.has_root() {
            canonicalize_local_path(repo.canonical_repo_root().join(target_path)).ok()
        } else {
            None
        }
    });
    let status = statuses
        .into_iter()
        .find(|s| {
            s.name == trimmed
                || s.worktree_root.as_os_str() == trimmed
                || target_canonical
                    .as_deref()
                    .is_some_and(|p| p == s.worktree_root.as_path())
        })
        .ok_or_else(|| {
            GitError::InvalidInput(format!("registered linked worktree not found: {trimmed:?}"))
        })?;

    if let Some(conf) = operator_confirmation {
        conf.validate_for(&status.name)?;
    }

    // Hard protections can never be overridden by `--force`.
    if status.block_reasons.iter().any(|r| r.is_hard_protection()) {
        return Err(GitError::DestructiveRemovalRefused {
            name: status.name,
            worktree_root: status.worktree_root,
            reasons: status.block_reasons,
        });
    }

    let used_force = if status.safe_to_remove {
        false
    } else if operator_confirmation.is_some() {
        true
    } else {
        return Err(GitError::DestructiveRemovalRefused {
            name: status.name,
            worktree_root: status.worktree_root,
            reasons: status.block_reasons,
        });
    };

    let wt_str = status
        .worktree_root
        .to_str()
        .ok_or_else(|| {
            GitError::InvalidInput(format!(
                "worktree path is not valid UTF-8: {}",
                status.worktree_root.display()
            ))
        })?
        .to_owned();

    let mut args = vec!["worktree".to_owned(), "remove".to_owned()];
    if used_force {
        args.push("--force".to_owned());
    }
    args.push("--".to_owned());
    args.push(wt_str);

    run_git_with_timeout(repo.canonical_repo_root(), &args, git_config)?;
    Ok(RemovedWorktree {
        name: status.name,
        worktree_root: status.worktree_root,
        used_force,
    })
}

/// Unattended, strictly non-destructive orphan worktree reconciliation (`R019`).
///
/// Removes ONLY clean, merged, unlocked Anvil-managed orphan worktrees using non-force
/// `git worktree remove` (NEVER invokes `--force`). Dirty, unmerged, active, locked, missing,
/// and `linked_harness` worktrees are preserved untouched and reported in `skipped_protected`.
pub fn reconcile_orphan_worktrees(
    repo: &GitRepo,
    active_worktree_paths: &[PathBuf],
    base_ref: &str,
    git_config: &GitCommandConfig,
) -> Result<OrphanReconciliationReport, GitError> {
    git_config.validate()?;
    let statuses = inspect_orphan_worktrees(repo, active_worktree_paths, base_ref)?;

    let mut removed = Vec::new();
    let mut skipped_protected = Vec::new();

    for status in statuses {
        if !status.safe_to_remove {
            skipped_protected.push(status);
            continue;
        }
        let outcome = remove_orphan_worktree(
            repo,
            &status.name,
            active_worktree_paths,
            base_ref,
            None,
            git_config,
        )?;
        removed.push(outcome);
    }

    Ok(OrphanReconciliationReport {
        removed,
        skipped_protected,
    })
}

/// Return the full ref of the default used when claiming offline. Never fetch
/// during a merge check or silently compare a task checkout with itself.
pub fn merge_check_base(repo: &GitRepo) -> Result<String, GitError> {
    if let Some(branch) = local_default_branch(repo, &repo.repo.remote_names())? {
        return Ok(format!("refs/heads/{branch}"));
    }
    for candidate in ["refs/remotes/origin/main", "refs/remotes/origin/master"] {
        if repo.rev_parse_commit(candidate).is_ok() {
            return Ok(candidate.to_owned());
        }
    }
    Err(GitError::InvalidInput(
        "cannot identify the integration branch. Specify the revision with --base".to_owned(),
    ))
}

// A short task branch can share a name with a tag. For both ends of the
// comparison prefer the branch, preserving explicit refs and revision syntax.
fn merge_revision(repo: &GitRepo, spec: &str) -> Result<String, GitError> {
    let spec = crate::validate_revision_spec(spec)?;
    if spec != "HEAD"
        && !spec.starts_with("refs/")
        && let Some(commit) = local_branch_commit(repo, spec)?
    {
        return Ok(commit);
    }
    repo.rev_parse_commit(spec)
}

/// Non-mutating base-freshness probe (`merge-check`, `R019`).
///
/// Executes 100% natively via read-only `gix` plumbing without touching `.git/index`,
/// refs, or the working tree, reporting exact `ahead_of_base` / `behind_base` counts,
/// `merge_base_sha`, ancestry booleans and working-tree cleanliness. Only the
/// primary checkout ignores the shared `.worktrees/` directory.
pub fn merge_check(
    repo: &GitRepo,
    base_ref: &str,
    head_ref: Option<&str>,
) -> Result<MergeCheckReport, GitError> {
    let head_spec = head_ref.unwrap_or("HEAD").trim().to_owned();
    let base_spec = base_ref.trim().to_owned();

    let head_sha = merge_revision(repo, &head_spec)?;
    let base_sha = merge_revision(repo, &base_spec)?;

    let merge_base_sha = match repo.merge_base(&head_sha, &base_sha) {
        Ok(sha) => Some(sha),
        Err(GitError::NoMergeBase { .. }) => None,
        Err(err) => return Err(err),
    };

    let (ahead_of_base, behind_base, base_is_ancestor_of_head, head_is_ancestor_of_base, status) =
        if merge_base_sha.is_some() {
            let (ahead, behind) = repo.ahead_behind_counts(&head_sha, &base_sha)?;
            let base_anc = repo.is_ancestor(&base_sha, &head_sha)?;
            let head_anc = repo.is_ancestor(&head_sha, &base_sha)?;
            let status = if base_anc {
                MergeCheckStatus::UpToDate
            } else if head_anc {
                MergeCheckStatus::AlreadyMerged
            } else {
                MergeCheckStatus::BehindBase
            };
            (ahead, behind, base_anc, head_anc, status)
        } else {
            (0, 0, false, false, MergeCheckStatus::NoCommonHistory)
        };

    let options = if repo.worktree_kind() == WorktreeKind::Primary {
        StatusOptions::shared_tree_default()
    } else {
        StatusOptions::default()
    };
    let wt_status = repo.status(&options)?;
    let worktree_is_dirty = wt_status.is_dirty;
    let dirty_paths = wt_status.all_paths();
    let fresh = base_is_ancestor_of_head && !worktree_is_dirty;

    Ok(MergeCheckReport {
        head_ref: head_spec,
        base_ref: base_spec,
        head_sha,
        base_sha,
        merge_base_sha,
        ahead_of_base,
        behind_base,
        base_is_ancestor_of_head,
        head_is_ancestor_of_base,
        worktree_is_dirty,
        dirty_paths,
        status,
        fresh,
    })
}

fn validate_branch_name_syntax(branch: &str) -> Result<(), GitError> {
    if branch.is_empty()
        || branch.starts_with('-')
        || branch.contains("..")
        || branch.contains("@{")
        || branch.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(GitError::InvalidInput(format!(
            "unsafe branch name for worktree operation: {branch:?}"
        )));
    }
    Ok(())
}

fn validate_commit_sha_hex(sha: &str) -> Result<(), GitError> {
    if sha.len() != 40 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(GitError::InvalidInput(format!(
            "invalid commit SHA for worktree rollback: {sha:?}"
        )));
    }
    Ok(())
}

fn validate_branch_for_creation(repo: &GitRepo, branch: &str) -> Result<(), GitError> {
    validate_branch_name_syntax(branch)?;
    // Git refuses both an existing parent ref and a directory of child refs.
    // Query the ref store so packed refs have the same semantics as loose ones.
    let occupied = || GitError::BranchAlreadyExists {
        branch: branch.to_owned(),
    };
    for prefix in branch
        .match_indices('/')
        .map(|(i, _)| &branch[..i])
        .chain([branch])
    {
        if find_local_claim_branch(repo, prefix)?.is_some() {
            return Err(occupied());
        }
    }
    let git_error = |error: gix::Error| GitError::Gix(redact_text(&error.to_string()));
    let children = format!("refs/heads/{branch}/");
    let refs = repo.repo.references().map_err(git_error)?;
    if refs
        .prefixed(children.as_str())
        .map_err(git_error)?
        .next()
        .transpose()
        .map_err(git_error)?
        .is_some()
    {
        return Err(occupied());
    }
    Ok(())
}

fn anchor_worktree_target_path(custom: &Path, siblings: &Path) -> Result<PathBuf, GitError> {
    let normalized = strip_windows_verbatim_drive_prefix(custom);
    if normalized.file_name().is_none()
        || normalized
            .components()
            .any(|part| matches!(part, Component::ParentDir))
        || (!normalized.is_absolute()
            && (normalized.has_root()
                || matches!(normalized.components().next(), Some(Component::Prefix(_)))))
    {
        return Err(GitError::InvalidInput(
            "choose a worktree directory without parent traversal".to_owned(),
        ));
    }
    let target: PathBuf = normalized
        .components()
        .filter(|part| !matches!(part, Component::CurDir))
        .collect();
    // macOS aliases these exact roots. Only map a verified system alias.
    #[cfg(target_os = "macos")]
    for alias in ["/tmp", "/var", "/etc"] {
        if let Ok(relative) = target.strip_prefix(alias) {
            let physical = Path::new("/private").join(alias.trim_start_matches('/'));
            if fs::canonicalize(alias)? == physical {
                return Ok(physical.join(relative));
            }
        }
    }
    Ok(siblings.join(target))
}

fn validate_target_path_for_creation(
    target_path: &Path,
    canonical_repo_root: &Path,
    git_dir: &Path,
    git_common_dir: &Path,
) -> Result<PathBuf, GitError> {
    claim_path(target_path)?;
    let protected = |target: &Path| {
        target.starts_with(canonical_repo_root)
            || target.starts_with(git_dir)
            || target.starts_with(git_common_dir)
    };
    if !target_path.is_absolute()
        || protected(target_path)
        || target_path.components().any(|part| {
            matches!(part, Component::ParentDir) || part.as_os_str().eq_ignore_ascii_case(".git")
        })
    {
        return Err(GitError::InvalidInput(
            "choose a worktree path outside the project and Git metadata".to_owned(),
        ));
    }
    // Walk every existing component. Checking only the nearest parent would
    // accept an alias such as sibling/link/existing-dir/new-worktree.
    let mut cursor = PathBuf::new();
    for component in target_path.components() {
        cursor.push(component);
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        match fs::symlink_metadata(&cursor) {
            Ok(_) if cursor == target_path => break,
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(GitError::InvalidInput(
                    "worktree parents must be directories without symlinks".to_owned(),
                ));
            }
            Ok(_) => match fs::symlink_metadata(cursor.join(".git")) {
                Ok(_) => {
                    return Err(GitError::InvalidInput(
                        "choose a destination outside existing checkouts".to_owned(),
                    ));
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            },
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // Resolve the existing parent before creating anything; `canonicalize_local_path`
                // normalizes drive case and strips local Windows verbatim prefixes.
                let ancestor = cursor.parent().ok_or_else(|| {
                    GitError::InvalidInput(
                        "worktree target must have an existing ancestor".to_owned(),
                    )
                })?;
                let tail = target_path
                    .strip_prefix(ancestor)
                    .map_err(custody_error_with_cause)?;
                let resolved = canonicalize_local_path(ancestor)?.join(tail);
                claim_path(&resolved)?;
                if protected(&resolved) {
                    return Err(GitError::InvalidInput(
                        "choose a worktree path outside the project and Git metadata".to_owned(),
                    ));
                }
                return Ok(resolved);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(GitError::WorktreeAlreadyExists {
        path: target_path.to_owned(),
    })
}

fn ensure_worktree_parent_dir(target: &Path) -> Result<(), GitError> {
    let parent = target
        .parent()
        .ok_or_else(|| GitError::InvalidInput("worktree target must have a parent".to_owned()))?;
    fs::create_dir_all(parent)?;
    if canonicalize_local_path(parent)? != parent {
        return Err(GitError::InvalidInput(
            "worktree parent changed during preparation".to_owned(),
        ));
    }
    Ok(())
}

fn write_anvil_managed_marker(git_dir: &Path, task: &TaskId, branch: &str) -> Result<(), GitError> {
    let marker_path = git_dir.join(ANVIL_MANAGED_WORKTREE_MARKER);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&marker_path)?;
    file.write_all(managed_marker(task, branch).as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn build_git_command(
    repo_root: &Path,
    args: &[String],
    config: &GitCommandConfig,
    env_keys: impl IntoIterator<Item = OsString>,
) -> Command {
    let mut cmd = Command::new(&config.git_bin);
    cmd.arg("-C")
        .arg(repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0");

    for var in GIT_SCRUBBED_ENV {
        cmd.env_remove(var);
    }
    for key in env_keys {
        if let Some(name) = key.to_str()
            && (name.starts_with("GIT_CONFIG_KEY_") || name.starts_with("GIT_CONFIG_VALUE_"))
        {
            cmd.env_remove(&key);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    cmd
}

fn run_git_with_timeout(
    repo_root: &Path,
    args: &[String],
    config: &GitCommandConfig,
) -> Result<(Vec<u8>, Vec<u8>), GitError> {
    config.validate()?;
    let deadline = Instant::now() + Duration::from_secs(config.timeout_secs);
    run_git_until(repo_root, args, config, deadline)
}

fn run_git_until(
    repo_root: &Path,
    args: &[String],
    config: &GitCommandConfig,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<u8>), GitError> {
    if Instant::now() >= deadline {
        return Err(GitError::GitCommandTimedOut {
            args: args.to_vec(),
            timeout_secs: config.timeout_secs,
        });
    }
    let env_keys: Vec<OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    let mut cmd = build_git_command(repo_root, args, config, env_keys);

    let mut child = cmd.spawn().map_err(|err| GitError::GitCommandFailed {
        args: args.to_vec(),
        exit_code: -1,
        stderr: redact_text(&format!(
            "failed to spawn {}: {err}",
            config.git_bin.display()
        )),
    })?;
    let pgid = child.id();

    let stdout_rx = spawn_bounded_reader(child.stdout.take(), MAX_GIT_OUTPUT_BYTES);
    let stderr_rx = spawn_bounded_reader(child.stderr.take(), MAX_GIT_OUTPUT_BYTES);

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_process_tree(&mut child, pgid);
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort reap of timed-out git child before returning GitCommandTimedOut"
                    )]
                    let _ = child.wait();
                    wait_for_process_group_exit(pgid);
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort stdout drain on timed-out git child before returning GitCommandTimedOut"
                    )]
                    let _ = stdout_rx.recv_timeout(PIPE_DRAIN_GRACE);
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort stderr drain on timed-out git child before returning GitCommandTimedOut"
                    )]
                    let _ = stderr_rx.recv_timeout(PIPE_DRAIN_GRACE);
                    return Err(GitError::GitCommandTimedOut {
                        args: args.to_vec(),
                        timeout_secs: config.timeout_secs,
                    });
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(POLL_INTERVAL));
            }
            Err(err) => {
                terminate_process_tree(&mut child, pgid);
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort reap after kill while returning original try_wait IO error"
                )]
                let _ = child.wait();
                wait_for_process_group_exit(pgid);
                return Err(err.into());
            }
        }
    };

    let stdout = stdout_rx.recv_timeout(PIPE_DRAIN_GRACE).unwrap_or_default();
    let stderr = stderr_rx.recv_timeout(PIPE_DRAIN_GRACE).unwrap_or_default();

    if !status.success() {
        let exit_code = status.code().unwrap_or(-1);
        let raw_stderr = String::from_utf8_lossy(&stderr);
        if let Some(diag) = classify_git_stderr_diagnostic(raw_stderr.trim()) {
            return Err(GitError::MountDiagnostic(Box::new(diag)));
        }
        let stderr_text = redact_git_diagnostic_text(raw_stderr.trim(), &[repo_root]);
        return Err(GitError::GitCommandFailed {
            args: args.to_vec(),
            exit_code,
            stderr: stderr_text,
        });
    }

    Ok((stdout, stderr))
}

fn terminate_process_tree(child: &mut Child, pgid: u32) {
    // Signal the entire process group BEFORE `child.wait()` reaps the leader so `pgid`
    // is guaranteed unrecycled by the OS.
    terminate_process_group(pgid);
    #[allow(
        clippy::let_underscore_must_use,
        reason = "git child may already have exited after process-group SIGKILL"
    )]
    let _ = child.kill();
}

#[cfg(unix)]
fn resolve_kill_binary() -> &'static str {
    if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else if Path::new("/usr/bin/kill").is_file() {
        "/usr/bin/kill"
    } else {
        "kill"
    }
}

#[cfg(unix)]
fn signal_process_group(pgid: u32, signal: &str) -> Option<bool> {
    // Never signal PGID 0 (caller's own process group) or PGID 1 (`-1` signals all user processes).
    if pgid <= 1 || i32::try_from(pgid).is_err() {
        return None;
    }
    let target = format!("-{pgid}");
    let status = Command::new(resolve_kill_binary())
        .args(["-s", signal, "--", &target])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    Some(status.success())
}

fn terminate_process_group(pgid: u32) {
    #[cfg(unix)]
    {
        let _ = signal_process_group(pgid, "KILL");
    }
    #[cfg(windows)]
    {
        if pgid != 0 {
            let pid_str = pgid.to_string();
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort Windows process-tree kill; git child may already have exited"
            )]
            let _ = Command::new("taskkill")
                .args(["/PID", &pid_str, "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pgid;
    }
}

/// Poll read-only `kill -0` briefly after timeout termination so PID 1 / subreaper has time
/// to reap `SIGKILL`'d zombie grandchildren before returning. Never sends extra kill signals.
fn wait_for_process_group_exit(pgid: u32) {
    #[cfg(unix)]
    {
        let Some(reap_deadline) = Instant::now().checked_add(PGID_REAP_GRACE) else {
            return;
        };
        loop {
            match signal_process_group(pgid, "0") {
                Some(false) | None => break,
                Some(true) => {
                    if Instant::now() >= reap_deadline {
                        break;
                    }
                    let remaining = reap_deadline.saturating_duration_since(Instant::now());
                    thread::sleep(remaining.min(POLL_INTERVAL));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    stream: Option<R>,
    max_bytes: usize,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(mut reader) = stream {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining = max_bytes.saturating_sub(out.len());
                        if remaining > 0 {
                            out.extend_from_slice(&buf[..n.min(remaining)]);
                        }
                    }
                }
            }
        }
        #[allow(
            clippy::let_underscore_must_use,
            reason = "receiver may already be dropped after timeout pipe drain grace window"
        )]
        let _ = tx.send(out);
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_base_rejects_malformed_remote_branch_names() {
        for branch in [
            "bad.lock",
            "bad//branch",
            "bad:branch",
            "bad/",
            "bad~1",
            "bad^",
            "bad*",
            "bad?",
            "bad[",
            "bad\\name",
            ".hidden",
            "HEAD",
            "-flag",
        ] {
            let output = format!("ref: refs/heads/{branch}\tHEAD\n{}\tHEAD\n", "1".repeat(40));
            assert!(parse_remote_head(output.as_bytes()).is_err(), "{branch}");
        }
    }

    #[test]
    fn worktree_validate_target_path_rejects_relative_paths_directly() {
        let root = std::env::temp_dir().join("anvil-unit-repo");
        let git_dir = root.join(".git");
        let err =
            validate_target_path_for_creation(Path::new(".git/evil"), &root, &git_dir, &git_dir);
        assert!(matches!(err, Err(GitError::InvalidInput(_))));
    }

    #[test]
    fn worktree_build_git_command_scrubs_all_redirecting_and_indexed_config_env() {
        let cfg = GitCommandConfig::default();
        let extra = vec![
            OsString::from("GIT_CONFIG_KEY_0"),
            OsString::from("GIT_CONFIG_VALUE_0"),
            OsString::from("GIT_CONFIG_KEY_1"),
            OsString::from("GIT_CONFIG_VALUE_1"),
            OsString::from("PATH"),
        ];
        let repo_root = std::env::temp_dir().join("anvil-unit-repo");
        let cmd = build_git_command(&repo_root, &["status".to_owned()], &cfg, extra);
        let envs: std::collections::BTreeMap<&std::ffi::OsStr, Option<&std::ffi::OsStr>> =
            cmd.get_envs().collect();

        assert_eq!(
            envs.get(std::ffi::OsStr::new("GIT_TERMINAL_PROMPT")),
            Some(&Some(std::ffi::OsStr::new("0")))
        );
        for var in GIT_SCRUBBED_ENV {
            assert_eq!(
                envs.get(std::ffi::OsStr::new(var)),
                Some(&None),
                "expected {var} to be explicitly scrubbed"
            );
        }
        for indexed in [
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_KEY_1",
            "GIT_CONFIG_VALUE_1",
        ] {
            assert_eq!(
                envs.get(std::ffi::OsStr::new(indexed)),
                Some(&None),
                "expected {indexed} to be explicitly scrubbed"
            );
        }
        assert!(
            !envs.contains_key(std::ffi::OsStr::new("PATH")),
            "PATH should remain inherited, not scrubbed"
        );
    }
}
