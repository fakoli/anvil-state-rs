//! Hybrid `gix` read-only Git plumbing and linked-worktree classification (`R019`, `OQ001`, `T015.1`).
//!
//! Design invariants:
//! - **Pure read-only `gix` plumbing:** Repository discovery, `git-common-dir`, `git-dir`,
//!   `rev-parse`, `merge-base`, `is-ancestor`, working-tree/index `status`, and linked-worktree
//!   enumeration execute natively via `gix` without spawning mutating `git` subprocesses or
//!   rewriting `.git/index`.
//! - **Isolated `gix` MSRV boundary:** `gix` is strictly confined to `crates/anvil-git`
//!   (`rust-version = "1.95"`) with `default-features = false` and zero network/HTTP/mutation
//!   features, keeping `anvil-core`, `anvil-store`, `anvil-protocol`, and `anvil-mcp` at MSRV
//!   `1.89` with zero `serde_json/preserve_order` activation.
//! - **Accurate `WorktreeKind` classification (`OQ001`):** Classifies every checkout as
//!   `primary`, `linked_harness`, or `anvil_managed` while sharing one deterministic canonical
//!   repository identity (`canonical_repo_root`, `git_common_dir`, `repository_id`) across the
//!   primary checkout and all linked worktrees.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anvil_core::{WorktreeKind, canonicalize_local_path, domain_separated_sha256, redact_text};
use gix::bstr::ByteSlice;
use gix::diff::index::Change as TreeIndexChange;
use gix::dir::entry::Status as DirwalkEntryStatus;
use gix::repository::Kind as RepoKind;
use gix::status::index_worktree::Item as IndexWorktreeItem;
use gix::status::plumbing::index_as_worktree::{Change as WorktreeChange, EntryStatus};
use gix::status::{Item as StatusItem, UntrackedFiles};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod hub_identity;
pub mod landed;
pub mod snapshot;
pub mod worktree;

pub use hub_identity::{
    DOMAIN_HUB_PROJECT_ID, HubProjectIdentity, HubProjectIdentitySource, MAX_REMOTE_URL_BYTES,
    derive_hub_project_key, normalize_git_remote_url, resolve_hub_project_identity,
    resolve_hub_project_identity_from_remote,
};

pub use landed::{
    DEFAULT_MAX_LANDING_SCAN_COMMITS, LandingCheckRequest, LandingStatus,
    MERGED_WITH_UNCHECKED_COMMITS_LABEL, detect_task_landing,
};
pub use snapshot::{
    CommitTreeSnapshot, FolderTreeSnapshot, snapshot_clean_checkout, snapshot_working_folder,
};

pub use worktree::{
    ClaimBase, ClaimBaseFallback, ClaimIsolationInput, ClaimIsolationMode, ClaimIsolationPlan,
    ClaimWorktreeRequest, DEFAULT_GIT_TIMEOUT_SECS, GitCommandConfig, GitMountDiagnostic,
    GitMountDiagnosticKind, IsolationAction, MAX_GIT_OUTPUT_BYTES, MAX_GIT_TIMEOUT_SECS,
    MAX_SLUG_BYTES, MergeCheckReport, MergeCheckStatus, OperatorForceConfirmation,
    OrphanReconciliationReport, OrphanWorktreeStatus, PreparedClaimWorktree, PriorClaimWorktree,
    RemovalBlockReason, RemovedWorktree, WORKTREE_BRANCH_PREFIX, check_shared_tree_clean,
    classify_git_stderr_diagnostic, diagnose_git_mount, format_agent_branch_name,
    format_worktree_dir_name, has_legacy_task_branch, inspect_git_mount_health,
    inspect_orphan_worktrees, matches_task_branch, merge_check, merge_check_base,
    plan_claim_isolation, prepare_claim_worktree, reconcile_orphan_worktrees,
    redact_git_diagnostic_text, remove_orphan_worktree, resolve_claim_base,
    rollback_created_claim_worktree, slugify_title, try_diagnose_git_mount,
    verified_claim_checkout,
};

/// Domain prefix for deterministic canonical Git repository identifiers.
pub const DOMAIN_REPOSITORY_ID: &str = "anvil.v2.repository_id\0";

/// Marker file placed inside a linked worktree's private git directory (`<git_dir>/anvil-managed`)
/// to unambiguously identify Anvil-managed worktrees regardless of checkout path.
pub const ANVIL_MANAGED_WORKTREE_MARKER: &str = "anvil-managed";

/// Directory name used for in-repository Anvil-managed worktrees (`.worktrees/`).
pub const ANVIL_WORKTREES_DIRNAME: &str = ".worktrees";

/// Default upper bound on returned status entries to prevent unbounded memory growth.
pub const DEFAULT_MAX_STATUS_ENTRIES: usize = 10_000;

/// Maximum allowed UTF-8 byte length for a Git revision specification (`rev_parse` / `merge_base`).
pub const MAX_REVISION_SPEC_BYTES: usize = 512;

/// Well-known harness worktree parent directory segments used to avoid misclassifying
/// harness-created linked worktrees as Anvil-managed.
const HARNESS_WORKTREE_PARENT_DIRS: &[&str] = &[".claude", ".codex", ".cursor", ".agy", ".pi"];

/// Errors returned by read-only `anvil-git` operations.
#[derive(Debug, Error)]
pub enum GitError {
    /// Path is empty, contains invalid control characters, or fails input validation.
    #[error("invalid git input: {0}")]
    InvalidInput(String),

    /// Path does not reside inside a discoverable Git repository.
    #[error("not a git repository at {path}: {reason}")]
    NotARepository {
        /// Inspected filesystem path.
        path: PathBuf,
        /// Redacted diagnostic detail.
        reason: String,
    },

    /// Bare Git repositories are unsupported for working-tree operations.
    #[error("bare git repository at {path} has no working tree")]
    BareRepositoryUnsupported {
        /// Canonical bare repository path.
        path: PathBuf,
    },

    /// Revision specification was malformed, unsafe, or could not be resolved.
    #[error("invalid or unresolved git revision {spec:?}: {reason}")]
    InvalidRevision {
        /// Supplied revision specification.
        spec: String,
        /// Redacted resolution failure reason.
        reason: String,
    },

    /// Two commits share no common ancestor (for example, orphan branches).
    #[error("no merge-base exists between {left:?} and {right:?}")]
    NoMergeBase {
        /// Left revision specification.
        left: String,
        /// Right revision specification.
        right: String,
    },

    /// `HEAD` points to an unborn branch with no commits yet.
    #[error("repository at {repo_root} has an unborn HEAD with no commits")]
    UnbornHead {
        /// Working-tree root path.
        repo_root: PathBuf,
    },

    /// Working-tree or index status computation failed.
    #[error("git status failed: {reason}")]
    StatusFailed {
        /// Redacted failure reason.
        reason: String,
    },

    /// Clean-checkout snapshot refused because uncommitted changes exist (`R001`, `T001`).
    #[error("uncommitted_changes at {repo_root}: {dirty_paths:?}")]
    UncommittedChanges {
        /// Canonical working-tree root path.
        repo_root: PathBuf,
        /// Sorted repo-relative dirty/untracked paths.
        dirty_paths: Vec<String>,
    },

    /// Snapshot refused because a registered submodule has uncommitted changes (`T001`).
    #[error("submodule '{path}' has uncommitted changes that a Git tree cannot represent")]
    DirtySubmodule {
        /// Repo-relative submodule path.
        path: String,
    },

    /// Snapshot refused because a tracked file is marked `assume-unchanged` (`T001`).
    #[error("file '{path}' is marked assume-unchanged and cannot be faithfully snapshotted")]
    AssumeUnchanged {
        /// Repo-relative file path.
        path: String,
    },

    /// Snapshot refused because a tracked file is marked `skip-worktree` (`T001`).
    #[error("file '{path}' is marked skip-worktree and cannot be faithfully snapshotted")]
    SkipWorktree {
        /// Repo-relative file path.
        path: String,
    },

    /// The tool worktree chosen for a claim is dirty.
    #[error(
        "dirty_shared_tree at {repo_root}: {dirty_paths:?}. Commit or stash your changes and retry the claim."
    )]
    DirtySharedTree {
        /// Canonical working-tree root path.
        repo_root: PathBuf,
        /// Sorted repo-relative dirty paths.
        dirty_paths: Vec<String>,
        /// True when status output hit the entry cap.
        truncated: bool,
    },

    /// Target worktree directory already exists on disk.
    #[error("worktree path already exists: {path}")]
    WorktreeAlreadyExists {
        /// Conflicting filesystem path.
        path: PathBuf,
    },

    /// Target `agent/<task>-<slug>` branch already exists.
    #[error(
        "branch already exists: {branch}. Check git worktree list and verify the earlier claim before retrying."
    )]
    BranchAlreadyExists {
        /// Existing local branch name.
        branch: String,
    },

    /// Destructive worktree removal was refused to prevent data loss (`R019`).
    #[error("refused destructive removal of worktree {name:?} at {worktree_root}: {reasons:?}")]
    DestructiveRemovalRefused {
        /// Administrative worktree name.
        name: String,
        /// Registered checkout path.
        worktree_root: PathBuf,
        /// Explicit blocking reasons preventing unattended or force removal.
        reasons: Vec<RemovalBlockReason>,
    },

    /// Timeout-wrapped `git` mutation subprocess exceeded its wall-clock deadline.
    #[error("git command timed out after {timeout_secs}s: {args:?}")]
    GitCommandTimedOut {
        /// Invoked `git` arguments.
        args: Vec<String>,
        /// Enforced timeout in seconds.
        timeout_secs: u64,
    },

    /// Timeout-wrapped `git` mutation subprocess exited non-zero.
    #[error("git command {args:?} failed (exit {exit_code}): {stderr}")]
    GitCommandFailed {
        /// Invoked `git` arguments.
        args: Vec<String>,
        /// Process exit code (`-1` if terminated by signal).
        exit_code: i32,
        /// Redacted bounded stderr diagnostic.
        stderr: String,
    },

    /// Structured redacted diagnostic for container/mount Git ownership or worktree pointer issues (`v0.4 T013`).
    #[error("[{}] {} {}", .0.code, .0.summary, .0.guidance)]
    MountDiagnostic(Box<GitMountDiagnostic>),

    /// Underlying `gix` library failure.
    #[error("gix error: {0}")]
    Gix(String),

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Shared canonical identity and worktree classification of a discovered Git checkout (`OQ001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryIdentity {
    /// Canonical working-tree root of the current checkout (primary or linked worktree).
    pub worktree_root: PathBuf,
    /// Canonical primary repository root shared across the main checkout and all linked worktrees.
    pub canonical_repo_root: PathBuf,
    /// Canonical private git directory for this checkout (`<repo>/.git` or `<common>/worktrees/<name>`).
    pub git_dir: PathBuf,
    /// Canonical shared `git-common-dir` identical across primary and all linked worktrees.
    pub git_common_dir: PathBuf,
    /// Deterministic domain-separated SHA-256 repository identifier derived from `git_common_dir`.
    pub repository_id: String,
    /// Linked worktree administrative name (`None` for the primary checkout).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_name: Option<String>,
    /// Classification of this checkout (`primary | linked_harness | anvil_managed`).
    pub worktree_kind: WorktreeKind,
    /// `true` when opened from a linked git worktree, `false` for the primary checkout.
    pub is_linked_worktree: bool,
}

/// Read-only snapshot of a repository's `HEAD` reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadInfo {
    /// Full 40-character lowercase hex commit SHA (`None` when `HEAD` is unborn).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Short branch name when attached to `refs/heads/<branch>` (for example, `"main"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Full symbolic reference name when attached (for example, `"refs/heads/main"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_ref: Option<String>,
    /// `true` when `HEAD` points directly to a commit OID rather than a symbolic branch ref.
    pub is_detached: bool,
    /// `true` when `HEAD` points to an unborn branch with zero commits.
    pub is_unborn: bool,
}

/// Classification of a single staged, unstaged, or untracked path change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStatusKind {
    /// New file staged in the index (`HEAD` -> index addition).
    StagedAdded,
    /// Tracked file modified in the index (`HEAD` -> index modification).
    StagedModified,
    /// Tracked file deleted in the index (`HEAD` -> index deletion).
    StagedDeleted,
    /// Tracked file renamed or copied in the index (`HEAD` -> index rewrite).
    StagedRenamed,
    /// Tracked file mode/type changed in the index (`HEAD` -> index type change).
    StagedTypeChange,
    /// Tracked file modified in the working tree (index -> worktree modification).
    Modified,
    /// Tracked file removed from the working tree (index -> worktree deletion).
    Deleted,
    /// Tracked file changed type in the working tree (for example, file <-> symlink).
    TypeChange,
    /// Untracked non-ignored file present in the working tree.
    Untracked,
    /// Unmerged index conflict entry.
    Conflicted,
}

impl FileStatusKind {
    /// Returns `true` for index (`HEAD` -> index) staged changes.
    #[must_use]
    pub const fn is_staged(self) -> bool {
        matches!(
            self,
            Self::StagedAdded
                | Self::StagedModified
                | Self::StagedDeleted
                | Self::StagedRenamed
                | Self::StagedTypeChange
        )
    }

    /// Returns `true` for working-tree unstaged tracked changes or conflicts.
    #[must_use]
    pub const fn is_unstaged(self) -> bool {
        matches!(
            self,
            Self::Modified | Self::Deleted | Self::TypeChange | Self::Conflicted
        )
    }

    /// Returns `true` for untracked files.
    #[must_use]
    pub const fn is_untracked(self) -> bool {
        matches!(self, Self::Untracked)
    }
}

/// Deterministic status entry for a single repository-relative path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusEntry {
    /// Normalized forward-slash repository-relative path.
    pub path: String,
    /// Change classification.
    pub kind: FileStatusKind,
}

/// Options controlling read-only [`GitRepo::status`] traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusOptions {
    /// Include untracked non-ignored files in status results (`true` by default).
    pub include_untracked: bool,
    /// Ignore `.worktrees` / `.worktrees/...` entries (used by shared-tree dirty checks per `OQ001`).
    pub ignore_worktrees_dir: bool,
    /// Hard upper bound on collected status entries (prevents OOM on huge untracked trees).
    pub max_entries: usize,
}

impl Default for StatusOptions {
    fn default() -> Self {
        Self {
            include_untracked: true,
            ignore_worktrees_dir: false,
            max_entries: DEFAULT_MAX_STATUS_ENTRIES,
        }
    }
}

impl StatusOptions {
    /// Preset for shared-tree dirty checks: includes untracked files while ignoring `.worktrees/`.
    #[must_use]
    pub const fn shared_tree_default() -> Self {
        Self {
            include_untracked: true,
            ignore_worktrees_dir: true,
            max_entries: DEFAULT_MAX_STATUS_ENTRIES,
        }
    }
}

/// Read-only working-tree and index status report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingTreeStatus {
    /// Deterministically sorted status entries.
    pub entries: Vec<StatusEntry>,
    /// `true` when at least one dirty entry exists (after applying [`StatusOptions`]).
    pub is_dirty: bool,
    /// `true` if status collection stopped early at [`StatusOptions::max_entries`].
    pub truncated: bool,
}

impl WorkingTreeStatus {
    /// Unique sorted repository-relative paths with staged (`HEAD` -> index) changes.
    #[must_use]
    pub fn staged_paths(&self) -> Vec<String> {
        unique_filtered_paths(&self.entries, |e| e.kind.is_staged())
    }

    /// Unique sorted repository-relative paths with unstaged tracked modifications/deletions/conflicts.
    #[must_use]
    pub fn unstaged_paths(&self) -> Vec<String> {
        unique_filtered_paths(&self.entries, |e| e.kind.is_unstaged())
    }

    /// Unique sorted repository-relative paths of untracked non-ignored files.
    #[must_use]
    pub fn untracked_paths(&self) -> Vec<String> {
        unique_filtered_paths(&self.entries, |e| e.kind.is_untracked())
    }

    /// Unique sorted repository-relative paths across all reported dirty entries.
    #[must_use]
    pub fn all_paths(&self) -> Vec<String> {
        unique_filtered_paths(&self.entries, |_| true)
    }
}

/// Read-only metadata for a registered linked worktree discovered under `<git_common_dir>/worktrees/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkedWorktreeInfo {
    /// Administrative worktree folder name under `<git_common_dir>/worktrees/<name>`.
    pub name: String,
    /// Registered checkout path (canonicalized when present on disk).
    pub worktree_root: PathBuf,
    /// Canonical private git directory (`<git_common_dir>/worktrees/<name>`).
    pub git_dir: PathBuf,
    /// `true` if `worktree_root` currently exists as a directory on disk.
    pub exists_on_disk: bool,
    /// `true` if `<git_dir>/locked` exists.
    pub is_locked: bool,
    /// `true` if `gix` considers this worktree prunable (missing checkout and unlocked).
    pub is_prunable: bool,
    /// Classified kind (`linked_harness` or `anvil_managed`).
    pub worktree_kind: WorktreeKind,
}

/// Handle to a read-only `gix` Git repository with cached canonical [`RepositoryIdentity`].
pub struct GitRepo {
    repo: gix::Repository,
    identity: RepositoryIdentity,
}

impl fmt::Debug for GitRepo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitRepo")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl GitRepo {
    /// Discover and open the Git repository containing `path` strictly read-only via `gix`.
    ///
    /// Resolves symlinks, accepts files or nested subdirectories inside either a primary
    /// checkout or any linked git worktree, refuses bare repositories, and computes the
    /// shared canonical [`RepositoryIdentity`] and [`WorktreeKind`].
    pub fn discover(path: impl AsRef<Path>) -> Result<Self, GitError> {
        let raw = path.as_ref();
        validate_path_input(raw)?;

        let canonical_input =
            canonicalize_local_path(raw).map_err(|err| GitError::NotARepository {
                path: raw.to_path_buf(),
                reason: redact_text(&err.to_string()),
            })?;
        reject_state_components(&canonical_input)?;
        let search_start = if canonical_input.is_file() {
            canonical_input
                .parent()
                .ok_or_else(|| GitError::NotARepository {
                    path: raw.to_path_buf(),
                    reason: "file path has no parent directory".to_owned(),
                })?
                .to_path_buf()
        } else {
            canonical_input
        };

        let mut perms = gix::open::Permissions::isolated();
        // Preserve host system/user global ignore/attribute/line-ending config (such as
        // `core.autocrlf = true` in Windows `etc/gitconfig`) while strictly denying all
        // `GIT_*` redirecting and config-injection environment overrides.
        perms.config.system = true;
        #[cfg(windows)]
        {
            perms.config.git_binary = true;
        }
        perms.config.user = true;
        perms.config.git = true;
        perms.attributes.git = true;
        perms.env.home = gix::sec::Permission::Allow;
        perms.env.xdg_config_home = gix::sec::Permission::Allow;
        let open_opts = gix::open::Options::isolated().permissions(perms);
        let repo = match gix::discover_opts(
            &search_start,
            gix::discover::upwards::Options::default(),
            open_opts,
        ) {
            Ok(repo) => repo,
            Err(err) => {
                if let Some(diag) = inspect_git_mount_health(&search_start) {
                    return Err(GitError::MountDiagnostic(Box::new(diag)));
                }
                let reason = redact_git_diagnostic_text(&err.to_string(), &[raw, &search_start]);
                // A state-only claim is valid outside Git. Corrupt or unreadable checkout
                // metadata must not turn a failed worktree check into a state-only claim.
                if has_checkout_metadata(search_start.ancestors())? {
                    return Err(GitError::Gix(reason));
                }
                return Err(GitError::NotARepository {
                    path: raw.to_path_buf(),
                    reason,
                });
            }
        };

        let raw_workdir = repo
            .workdir()
            .ok_or_else(|| GitError::BareRepositoryUnsupported {
                path: canonicalize_local_path(repo.git_dir())
                    .unwrap_or_else(|_| repo.git_dir().to_path_buf()),
            })?;

        let worktree_root = canonicalize_local_path(raw_workdir)?;
        // Discovery may skip a corrupt inner checkout and select its parent.
        // Never create a claim in that unrelated parent repository.
        if has_checkout_metadata(
            search_start
                .ancestors()
                .take_while(|path| *path != worktree_root),
        )? {
            return Err(GitError::Gix("unreadable nested Git checkout".to_owned()));
        }
        let git_dir = canonicalize_local_path(repo.git_dir())?;
        let git_common_dir = canonicalize_local_path(repo.common_dir())?;

        let is_linked_worktree =
            repo.kind() == RepoKind::LinkedWorkTree || git_dir != git_common_dir;

        let canonical_repo_root = resolve_canonical_repo_root(&git_common_dir, &worktree_root)?;
        let repository_id = compute_repository_id(&git_common_dir)?;

        let worktree_name = if is_linked_worktree {
            git_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
        } else {
            None
        };

        let worktree_kind = classify_worktree_kind(
            is_linked_worktree,
            &worktree_root,
            &canonical_repo_root,
            &git_dir,
            worktree_name.as_deref(),
        );

        let identity = RepositoryIdentity {
            worktree_root,
            canonical_repo_root,
            git_dir,
            git_common_dir,
            repository_id,
            worktree_name,
            worktree_kind,
            is_linked_worktree,
        };

        Ok(Self { repo, identity })
    }

    /// Return the resolved canonical repository identity and worktree classification.
    #[must_use]
    pub const fn identity(&self) -> &RepositoryIdentity {
        &self.identity
    }

    /// Return the canonical working-tree root of this checkout (`git rev-parse --show-toplevel`).
    #[must_use]
    pub fn worktree_root(&self) -> &Path {
        &self.identity.worktree_root
    }

    /// Return the canonical primary repository root shared across all linked worktrees.
    #[must_use]
    pub fn canonical_repo_root(&self) -> &Path {
        &self.identity.canonical_repo_root
    }

    /// Return the canonical private git directory for this checkout (`git rev-parse --git-dir`).
    #[must_use]
    pub fn git_dir(&self) -> &Path {
        &self.identity.git_dir
    }

    /// Return the canonical shared git common directory (`git rev-parse --git-common-dir`).
    #[must_use]
    pub fn git_common_dir(&self) -> &Path {
        &self.identity.git_common_dir
    }

    /// Return the deterministic canonical repository identifier shared across linked worktrees.
    #[must_use]
    pub fn repository_id(&self) -> &str {
        &self.identity.repository_id
    }

    /// Return the classified [`WorktreeKind`] (`primary | linked_harness | anvil_managed`).
    #[must_use]
    pub const fn worktree_kind(&self) -> WorktreeKind {
        self.identity.worktree_kind
    }

    /// Inspect `HEAD` strictly read-only without mutating references.
    pub fn head_info(&self) -> Result<HeadInfo, GitError> {
        let head = self
            .repo
            .head()
            .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?;

        let is_detached = head.is_detached();
        let is_unborn = head.is_unborn();
        let full_ref = head
            .referent_name()
            .map(|name| {
                std::str::from_utf8(name.as_bstr().as_bytes())
                    .map(str::to_owned)
                    .map_err(|err| {
                        GitError::InvalidInput(format!("non-UTF-8 Git branch name: {err}"))
                    })
            })
            .transpose()?;
        let branch = full_ref
            .as_deref()
            .and_then(|r| r.strip_prefix("refs/heads/"))
            .map(ToOwned::to_owned);

        let commit_sha = if is_unborn {
            None
        } else {
            let mut head = head;
            let commit = head
                .peel_to_commit()
                .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?;
            Some(commit.id.to_hex().to_string())
        };

        Ok(HeadInfo {
            commit_sha,
            branch,
            full_ref,
            is_detached,
            is_unborn,
        })
    }

    /// Resolve a Git revision specification natively via `gix` (`git rev-parse --verify <spec>`),
    /// returning its canonical 40-character lowercase hex object ID.
    pub fn rev_parse(&self, spec: &str) -> Result<String, GitError> {
        let trimmed = validate_revision_spec(spec)?;
        if trimmed == "HEAD"
            && self
                .repo
                .head()
                .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?
                .is_unborn()
        {
            return Err(GitError::UnbornHead {
                repo_root: self.identity.worktree_root.clone(),
            });
        }
        let id = self
            .repo
            .rev_parse_single(trimmed.as_bytes().as_bstr())
            .map_err(|err| GitError::InvalidRevision {
                spec: trimmed.to_owned(),
                reason: redact_text(&err.to_string()),
            })?;
        Ok(id.detach().to_hex().to_string())
    }

    /// Resolve a Git revision specification and peel it to a commit object ID
    /// (`git rev-parse --verify <spec>^{commit}`).
    pub fn rev_parse_commit(&self, spec: &str) -> Result<String, GitError> {
        let oid = self.resolve_commit_oid(spec)?;
        Ok(oid.to_hex().to_string())
    }

    /// Compute the best merge-base commit between `left` and `right` natively via `gix`
    /// (`git merge-base <left> <right>`).
    pub fn merge_base(&self, left: &str, right: &str) -> Result<String, GitError> {
        let left_oid = self.resolve_commit_oid(left)?;
        let right_oid = self.resolve_commit_oid(right)?;

        let base = self
            .repo
            .merge_base(left_oid, right_oid)
            .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?;

        match base {
            Some(id) => Ok(id.detach().to_hex().to_string()),
            None => Err(GitError::NoMergeBase {
                left: left.trim().to_owned(),
                right: right.trim().to_owned(),
            }),
        }
    }

    /// Return `true` iff `ancestor` is an ancestor of (or equal to) `descendant`
    /// (`git merge-base --is-ancestor <ancestor> <descendant>`).
    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool, GitError> {
        let ancestor_oid = self.resolve_commit_oid(ancestor)?;
        let descendant_oid = self.resolve_commit_oid(descendant)?;

        self.repo
            .is_ancestor(ancestor_oid, descendant_oid)
            .map_err(|err| GitError::Gix(redact_text(&err.to_string())))
    }

    /// Count commits reachable exclusively from `tip` (`ahead`) and exclusively from `base`
    /// (`behind`), matching `git rev-list --left-right --count <tip>...<base>` natively via `gix`.
    pub fn ahead_behind_counts(&self, tip: &str, base: &str) -> Result<(usize, usize), GitError> {
        let tip_oid = self.resolve_commit_oid(tip)?;
        let base_oid = self.resolve_commit_oid(base)?;

        let outcome = self
            .repo
            .ahead_behind_counts(tip_oid, base_oid)
            .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?;
        Ok((outcome.ahead, outcome.behind))
    }

    /// Compute strictly read-only working-tree and index status via `gix` without touching
    /// `.git/index` or spawning any `git` subprocess.
    pub fn status(&self, options: &StatusOptions) -> Result<WorkingTreeStatus, GitError> {
        if options.max_entries == 0 {
            return Err(GitError::InvalidInput(
                "StatusOptions::max_entries must be >= 1".to_owned(),
            ));
        }

        let interrupt = Arc::new(AtomicBool::new(false));
        let untracked_mode = if options.include_untracked {
            UntrackedFiles::Files
        } else {
            UntrackedFiles::None
        };

        let platform = self
            .repo
            .status(gix::progress::Discard)
            .map_err(|err| GitError::StatusFailed {
                reason: redact_text(&err.to_string()),
            })?
            .untracked_files(untracked_mode)
            .should_interrupt_owned(Arc::clone(&interrupt));

        let iter = platform
            .into_iter(Vec::new())
            .map_err(|err| GitError::StatusFailed {
                reason: redact_text(&err.to_string()),
            })?;

        let mut set: BTreeSet<StatusEntry> = BTreeSet::new();
        let mut truncated = false;

        for item_res in iter {
            let item = item_res.map_err(|err| GitError::StatusFailed {
                reason: redact_text(&err.to_string()),
            })?;
            let Some(entry) = map_status_item(&item) else {
                continue;
            };
            if options.ignore_worktrees_dir && is_worktrees_dir_path(&entry.path) {
                continue;
            }
            if set.len() >= options.max_entries && !set.contains(&entry) {
                truncated = true;
                interrupt.store(true, Ordering::Release);
                break;
            }
            set.insert(entry);
        }

        let entries: Vec<StatusEntry> = set.into_iter().collect();
        let is_dirty = !entries.is_empty();
        Ok(WorkingTreeStatus {
            entries,
            is_dirty,
            truncated,
        })
    }

    /// Enumerate non-state linked worktrees under `<git_common_dir>/worktrees/` strictly
    /// read-only via `gix`, sorted deterministically by worktree name.
    pub fn list_linked_worktrees(&self) -> Result<Vec<LinkedWorktreeInfo>, GitError> {
        let proxies = self
            .repo
            .worktrees()
            .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?;

        let mut out = Vec::with_capacity(proxies.len());
        for proxy in proxies {
            let name = proxy
                .id()
                .map(|b| String::from_utf8_lossy(b.as_bytes()).into_owned())
                .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?;
            let raw_base = proxy
                .base()
                .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?;
            // A stale registration may point into a reserved namespace.
            // Never probe it or select it as a candidate for orphan cleanup.
            if reject_state_components(&raw_base).is_err() {
                continue;
            }
            let exists_on_disk = raw_base.is_dir();
            let worktree_root = if exists_on_disk {
                canonicalize_local_path(&raw_base).unwrap_or(raw_base)
            } else {
                raw_base
            };
            if reject_state_components(&worktree_root).is_err() {
                continue;
            }
            let raw_git_dir = proxy.git_dir().to_path_buf();
            let git_dir = canonicalize_local_path(&raw_git_dir).unwrap_or(raw_git_dir);
            let is_locked = proxy.is_locked();
            let is_prunable = proxy.is_prunable();
            let worktree_kind = classify_worktree_kind(
                true,
                &worktree_root,
                &self.identity.canonical_repo_root,
                &git_dir,
                Some(&name),
            );
            out.push(LinkedWorktreeInfo {
                name,
                worktree_root,
                git_dir,
                exists_on_disk,
                is_locked,
                is_prunable,
                worktree_kind,
            });
        }

        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn resolve_commit_oid(&self, spec: &str) -> Result<gix::ObjectId, GitError> {
        let trimmed = validate_revision_spec(spec)?;
        if trimmed == "HEAD"
            && self
                .repo
                .head()
                .map_err(|err| GitError::Gix(redact_text(&err.to_string())))?
                .is_unborn()
        {
            return Err(GitError::UnbornHead {
                repo_root: self.identity.worktree_root.clone(),
            });
        }
        let id = self
            .repo
            .rev_parse_single(trimmed.as_bytes().as_bstr())
            .map_err(|err| GitError::InvalidRevision {
                spec: trimmed.to_owned(),
                reason: redact_text(&err.to_string()),
            })?;
        let object = id.object().map_err(|err| GitError::InvalidRevision {
            spec: trimmed.to_owned(),
            reason: redact_text(&err.to_string()),
        })?;
        let commit = object
            .peel_to_commit()
            .map_err(|err| GitError::InvalidRevision {
                spec: trimmed.to_owned(),
                reason: redact_text(&err.to_string()),
            })?;
        Ok(commit.id)
    }
}

/// Inspect a repository path strictly read-only and return its canonical [`RepositoryIdentity`].
pub fn inspect_repository(path: impl AsRef<Path>) -> Result<RepositoryIdentity, GitError> {
    Ok(GitRepo::discover(path)?.identity().clone())
}

/// Detect [`WorktreeKind`] (`primary | linked_harness | anvil_managed`) for `path` via `gix`.
pub fn detect_worktree_kind(path: impl AsRef<Path>) -> Result<WorktreeKind, GitError> {
    Ok(GitRepo::discover(path)?.worktree_kind())
}

fn has_checkout_metadata<'a>(parents: impl Iterator<Item = &'a Path>) -> Result<bool, GitError> {
    for parent in parents {
        match fs::symlink_metadata(parent.join(".git")) {
            Ok(_) => return Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

fn reject_state_components(path: &Path) -> Result<(), GitError> {
    if path.components().any(|part| {
        let name = part.as_os_str();
        name.eq_ignore_ascii_case(".anvil") || name.eq_ignore_ascii_case(".anvil-rs")
    }) {
        return Err(GitError::InvalidInput(
            "choose a checkout outside Anvil state directories".to_owned(),
        ));
    }
    Ok(())
}

fn validate_path_input(path: &Path) -> Result<(), GitError> {
    reject_state_components(path)?;
    if path.as_os_str().is_empty() {
        return Err(GitError::InvalidInput("path cannot be empty".to_owned()));
    }
    if path.to_string_lossy().contains('\0') {
        return Err(GitError::InvalidInput(
            "path cannot contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

fn validate_revision_spec(raw: &str) -> Result<&str, GitError> {
    if raw.chars().any(|ch| ch.is_control()) {
        return Err(GitError::InvalidRevision {
            spec: redact_text(raw),
            reason: "revision spec cannot contain control characters".to_owned(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GitError::InvalidRevision {
            spec: String::new(),
            reason: "revision spec cannot be empty".to_owned(),
        });
    }
    if trimmed.len() > MAX_REVISION_SPEC_BYTES {
        return Err(GitError::InvalidRevision {
            spec: format!("{}...", &trimmed[..trimmed.floor_char_boundary(32)]),
            reason: format!("revision spec exceeds {MAX_REVISION_SPEC_BYTES} bytes"),
        });
    }
    if trimmed.starts_with('-') {
        return Err(GitError::InvalidRevision {
            spec: trimmed.to_owned(),
            reason: "revision spec cannot start with '-'".to_owned(),
        });
    }
    Ok(trimmed)
}

fn resolve_canonical_repo_root(
    canonical_common_dir: &Path,
    canonical_worktree_root: &Path,
) -> Result<PathBuf, GitError> {
    if canonical_common_dir.file_name().and_then(|n| n.to_str()) == Some(".git")
        && let Some(parent) = canonical_common_dir.parent()
    {
        return Ok(canonicalize_local_path(parent).unwrap_or_else(|_| parent.to_path_buf()));
    }
    // Linked worktree attached to a bare repository (`<bare>.git` without a `.git` subdir):
    // use the canonical shared common dir as the shared repository anchor so all linked
    // worktrees of that bare repo share one canonical identity.
    if canonical_common_dir.is_dir() {
        return Ok(canonical_common_dir.to_path_buf());
    }
    Ok(canonical_worktree_root.to_path_buf())
}

fn compute_repository_id(canonical_common_dir: &Path) -> Result<String, GitError> {
    let normalized = canonical_common_dir.to_string_lossy().replace('\\', "/");
    domain_separated_sha256(DOMAIN_REPOSITORY_ID, &normalized)
        .map_err(|err| GitError::InvalidInput(err.to_string()))
}

fn classify_worktree_kind(
    is_linked_worktree: bool,
    worktree_root: &Path,
    canonical_repo_root: &Path,
    git_dir: &Path,
    worktree_name: Option<&str>,
) -> WorktreeKind {
    if !is_linked_worktree {
        return WorktreeKind::Primary;
    }

    // 1. Explicit non-symlink marker file inside the private worktree git_dir.
    if has_anvil_managed_marker(git_dir) {
        return WorktreeKind::AnvilManaged;
    }

    // 2. Explicit in-repository `.worktrees/` directory layout (`<repo>/.worktrees/<name>`).
    if is_under_anvil_worktrees_dir(worktree_root, canonical_repo_root) {
        return WorktreeKind::AnvilManaged;
    }

    // 3. Explicit harness-managed worktree parent directories (e.g. `.claude/worktrees/...`,
    //    `.codex/worktrees/...`, `.agy/worktrees/...`) classify as `linked_harness` even if
    //    a harness picks a `wt-*` basename.
    if is_under_harness_worktrees_dir(worktree_root) {
        return WorktreeKind::LinkedHarness;
    }

    // 4. Sibling Anvil worktree naming convention (`wt-<task>` or `anvil-wt-<task>`).
    let basename = worktree_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if is_anvil_worktree_name(basename) || worktree_name.is_some_and(is_anvil_worktree_name) {
        return WorktreeKind::AnvilManaged;
    }

    WorktreeKind::LinkedHarness
}

fn has_anvil_managed_marker(git_dir: &Path) -> bool {
    let marker = git_dir.join(ANVIL_MANAGED_WORKTREE_MARKER);
    fs::symlink_metadata(marker)
        .is_ok_and(|meta| meta.file_type().is_file() && !meta.file_type().is_symlink())
}

fn is_under_anvil_worktrees_dir(worktree_root: &Path, canonical_repo_root: &Path) -> bool {
    let Ok(rel) = worktree_root.strip_prefix(canonical_repo_root) else {
        return false;
    };
    let mut comps = rel.components();
    matches!(comps.next(), Some(Component::Normal(first)) if first == ANVIL_WORKTREES_DIRNAME)
        && comps.next().is_some()
}

fn is_under_harness_worktrees_dir(worktree_root: &Path) -> bool {
    let components: Vec<&str> = worktree_root
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => seg.to_str(),
            _ => None,
        })
        .collect();
    components.windows(2).any(|pair| {
        HARNESS_WORKTREE_PARENT_DIRS
            .iter()
            .any(|dir| pair[0].eq_ignore_ascii_case(dir))
            && pair[1].eq_ignore_ascii_case("worktrees")
    })
}

fn is_anvil_worktree_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("anvil-wt-") {
        return !rest.is_empty()
            && rest
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric());
    }
    if let Some(rest) = name.strip_prefix("wt-") {
        let mut bytes = rest.bytes();
        let Some(prefix) = bytes.next() else {
            return false;
        };
        let Some(second) = bytes.next() else {
            return false;
        };
        return matches!(prefix, b't' | b'T' | b'b' | b'B') && second.is_ascii_digit();
    }
    false
}

fn map_status_item(item: &StatusItem) -> Option<StatusEntry> {
    match item {
        StatusItem::TreeIndex(change) => map_tree_index_change(change),
        StatusItem::IndexWorktree(iw_item) => map_index_worktree_item(iw_item),
    }
}

fn map_tree_index_change(change: &TreeIndexChange) -> Option<StatusEntry> {
    match change {
        TreeIndexChange::Addition { location, .. } => Some(StatusEntry {
            path: normalize_status_path(location.as_bytes()),
            kind: FileStatusKind::StagedAdded,
        }),
        TreeIndexChange::Deletion { location, .. } => Some(StatusEntry {
            path: normalize_status_path(location.as_bytes()),
            kind: FileStatusKind::StagedDeleted,
        }),
        TreeIndexChange::Modification {
            location,
            previous_entry_mode,
            entry_mode,
            ..
        } => {
            let kind = if is_mode_type_change(*previous_entry_mode, *entry_mode) {
                FileStatusKind::StagedTypeChange
            } else {
                FileStatusKind::StagedModified
            };
            Some(StatusEntry {
                path: normalize_status_path(location.as_bytes()),
                kind,
            })
        }
        TreeIndexChange::Rewrite { location, .. } => Some(StatusEntry {
            path: normalize_status_path(location.as_bytes()),
            kind: FileStatusKind::StagedRenamed,
        }),
    }
}

fn map_index_worktree_item(item: &IndexWorktreeItem) -> Option<StatusEntry> {
    match item {
        IndexWorktreeItem::Modification {
            rela_path, status, ..
        } => {
            let kind = match status {
                EntryStatus::NeedsUpdate(_) => return None,
                EntryStatus::Conflict { .. } => FileStatusKind::Conflicted,
                EntryStatus::IntentToAdd => FileStatusKind::Untracked,
                EntryStatus::Change(WorktreeChange::Removed) => FileStatusKind::Deleted,
                EntryStatus::Change(WorktreeChange::Type { .. }) => FileStatusKind::TypeChange,
                EntryStatus::Change(
                    WorktreeChange::Modification { .. } | WorktreeChange::SubmoduleModification(_),
                ) => FileStatusKind::Modified,
            };
            Some(StatusEntry {
                path: normalize_status_path(rela_path.as_bytes()),
                kind,
            })
        }
        IndexWorktreeItem::DirectoryContents { entry, .. } => {
            if entry.status != DirwalkEntryStatus::Untracked {
                return None;
            }
            Some(StatusEntry {
                path: normalize_status_path(entry.rela_path.as_bytes()),
                kind: FileStatusKind::Untracked,
            })
        }
        IndexWorktreeItem::Rewrite { dirwalk_entry, .. } => Some(StatusEntry {
            path: normalize_status_path(dirwalk_entry.rela_path.as_bytes()),
            kind: FileStatusKind::Modified,
        }),
    }
}

fn is_mode_type_change(prev: gix::index::entry::Mode, curr: gix::index::entry::Mode) -> bool {
    let normalize_file = |m: gix::index::entry::Mode| {
        if m == gix::index::entry::Mode::FILE_EXECUTABLE {
            gix::index::entry::Mode::FILE
        } else {
            m
        }
    };
    normalize_file(prev) != normalize_file(curr)
}

fn normalize_status_path(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw).replace('\\', "/");
    text.trim_end_matches('/').to_owned()
}

fn is_worktrees_dir_path(normalized_path: &str) -> bool {
    normalized_path == ANVIL_WORKTREES_DIRNAME
        || normalized_path
            .strip_prefix(ANVIL_WORKTREES_DIRNAME)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn unique_filtered_paths(
    entries: &[StatusEntry],
    predicate: impl Fn(&StatusEntry) -> bool,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    for entry in entries {
        if predicate(entry) {
            set.insert(entry.path.clone());
        }
    }
    set.into_iter().collect()
}
