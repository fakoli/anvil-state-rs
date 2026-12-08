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
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::{ActorId, TaskId, WorktreeKind, contains_secret_literal, redact_text};
use serde::{Deserialize, Serialize};

use crate::{
    ANVIL_MANAGED_WORKTREE_MARKER, ANVIL_WORKTREES_DIRNAME, GitError, GitRepo, StatusOptions,
    WorkingTreeStatus,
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
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(250);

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

/// Requested worktree isolation strategy for claiming a task (`OQ001`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimIsolationMode {
    /// Auto-enable `--worktree` when another active claim already exists in the repository;
    /// reuse an existing `linked_harness` worktree cleanly without nesting; allow shared-tree
    /// mode when no other active claim exists.
    #[default]
    Auto,
    /// Explicitly request worktree isolation (still reuses an existing `linked_harness`
    /// worktree cleanly without creating redundant nested worktrees).
    Worktree,
    /// Explicitly opt into shared-tree mode (ignoring `.worktrees/` in dirty checks).
    SharedTree,
}

/// Concrete isolation action selected by [`plan_claim_isolation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationAction {
    /// Create a fresh Anvil-managed worktree under `<canonical_repo_root>/.worktrees/`.
    CreateAnvilWorktree,
    /// Reuse the enclosing harness-created linked worktree without nesting.
    ReuseLinkedHarness,
    /// Reuse the enclosing Anvil-managed worktree (when no competing active claim exists).
    ReuseAnvilWorktree,
    /// Work directly in the primary shared checkout (enforcing `.worktrees/`-aware dirty check).
    UseSharedTree,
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
    /// Number of OTHER active claims currently live in this repository.
    pub active_claims_in_repo: usize,
    /// Optional explicit destination directory when creating an Anvil worktree.
    pub custom_worktree_path: Option<PathBuf>,
}

/// Deterministic plan describing how a task claim should isolate its working tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimIsolationPlan {
    /// Action to execute.
    pub action: IsolationAction,
    /// `true` iff `ClaimIsolationMode::Auto` automatically promoted the claim to a worktree
    /// because another active claim already exists in the repository.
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

/// Request to prepare (or validate/reuse) a working tree for a task claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimWorktreeRequest {
    /// Isolation planning inputs.
    pub isolation: ClaimIsolationInput,
    /// Base revision to branch from when creating a new Anvil worktree (defaults to `"HEAD"`).
    pub base_ref: String,
    /// Enforce clean shared tree (ignoring `.worktrees/`) when `UseSharedTree` is selected.
    pub require_clean_shared_tree: bool,
    /// Timeout and binary settings for mutating `git` subprocess calls.
    pub git_config: GitCommandConfig,
}

impl ClaimWorktreeRequest {
    /// Construct a default request rooted at `HEAD` with clean shared-tree enforcement enabled.
    #[must_use]
    pub fn new(isolation: ClaimIsolationInput) -> Self {
        Self {
            isolation,
            base_ref: "HEAD".to_owned(),
            require_clean_shared_tree: true,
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
    /// `true` if auto-`--worktree` triggered due to an existing active claim in the repo.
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
    /// Commit SHA at claim start / branch creation.
    pub base_sha: String,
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
    /// `true` iff the working tree has uncommitted changes outside `.worktrees/`.
    pub worktree_is_dirty: bool,
    /// Sorted uncommitted paths outside `.worktrees/`.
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
    let task_part = sanitize_task_segment(task_id);
    let slug = slugify_title(title);
    let candidate = format!("{WORKTREE_BRANCH_PREFIX}{task_part}-{slug}");
    if candidate.ends_with(".lock") {
        format!("{candidate}-wt")
    } else {
        candidate
    }
}

/// Format the canonical administrative worktree directory name (`wt-<task>`).
#[must_use]
pub fn format_worktree_dir_name(task_id: &TaskId) -> String {
    format!("wt-{}", sanitize_task_segment(task_id))
}

fn sanitize_task_segment(task_id: &TaskId) -> String {
    let mut out = String::new();
    let mut prev_dot = false;
    for ch in task_id.as_str().chars() {
        let mapped = match ch {
            ':' => '-',
            c if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') => {
                c.to_ascii_lowercase()
            }
            _ => '-',
        };
        if mapped == '.' && prev_dot {
            continue;
        }
        prev_dot = mapped == '.';
        out.push(mapped);
    }
    let trimmed = out.trim_matches(|c| matches!(c, '.' | '-'));
    if trimmed.is_empty() {
        "task".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Check that the shared working tree is clean while ignoring `.worktrees/` (`OQ001`, `R019`).
///
/// Untracked files and nested linked worktrees under `.worktrees/` never trigger
/// [`GitError::DirtySharedTree`].
pub fn check_shared_tree_clean(repo: &GitRepo) -> Result<WorkingTreeStatus, GitError> {
    let status = repo.status(&StatusOptions::shared_tree_default())?;
    if status.is_dirty {
        return Err(GitError::DirtySharedTree {
            repo_root: repo.worktree_root().to_path_buf(),
            dirty_paths: status.all_paths(),
            truncated: status.truncated,
        });
    }
    Ok(status)
}

/// Pure read-only policy planner determining whether a task claim should auto-enable a
/// worktree, reuse an enclosing `linked_harness` worktree, or use shared-tree mode (`OQ001`).
pub fn plan_claim_isolation(
    repo: &GitRepo,
    input: &ClaimIsolationInput,
) -> Result<ClaimIsolationPlan, GitError> {
    let detected = repo.worktree_kind();
    let head = repo.head_info()?;
    let default_target = repo
        .canonical_repo_root()
        .join(ANVIL_WORKTREES_DIRNAME)
        .join(format_worktree_dir_name(&input.task_id));
    let worktree_target = input.custom_worktree_path.clone().unwrap_or(default_target);
    let agent_branch = format_agent_branch_name(&input.task_id, &input.task_title);

    match input.mode {
        ClaimIsolationMode::SharedTree => Ok(ClaimIsolationPlan {
            action: IsolationAction::UseSharedTree,
            auto_enabled_worktree: false,
            detected_worktree_kind: detected,
            target_worktree_kind: detected,
            target_path: repo.worktree_root().to_path_buf(),
            branch: head.branch,
            reason: "explicit shared-tree mode requested".to_owned(),
        }),
        ClaimIsolationMode::Worktree => {
            if detected == WorktreeKind::LinkedHarness {
                return Ok(ClaimIsolationPlan {
                    action: IsolationAction::ReuseLinkedHarness,
                    auto_enabled_worktree: false,
                    detected_worktree_kind: detected,
                    target_worktree_kind: WorktreeKind::LinkedHarness,
                    target_path: repo.worktree_root().to_path_buf(),
                    branch: head.branch,
                    reason: "running inside harness-created linked worktree; reusing without nested worktree creation".to_owned(),
                });
            }
            Ok(ClaimIsolationPlan {
                action: IsolationAction::CreateAnvilWorktree,
                auto_enabled_worktree: false,
                detected_worktree_kind: detected,
                target_worktree_kind: WorktreeKind::AnvilManaged,
                target_path: worktree_target,
                branch: Some(agent_branch),
                reason: "explicit --worktree isolation requested".to_owned(),
            })
        }
        ClaimIsolationMode::Auto => match detected {
            WorktreeKind::LinkedHarness => Ok(ClaimIsolationPlan {
                action: IsolationAction::ReuseLinkedHarness,
                auto_enabled_worktree: false,
                detected_worktree_kind: detected,
                target_worktree_kind: WorktreeKind::LinkedHarness,
                target_path: repo.worktree_root().to_path_buf(),
                branch: head.branch,
                reason: "already isolated in harness-created linked worktree; reusing cleanly without nesting".to_owned(),
            }),
            WorktreeKind::AnvilManaged => {
                if input.active_claims_in_repo > 0 {
                    Ok(ClaimIsolationPlan {
                        action: IsolationAction::CreateAnvilWorktree,
                        auto_enabled_worktree: true,
                        detected_worktree_kind: detected,
                        target_worktree_kind: WorktreeKind::AnvilManaged,
                        target_path: worktree_target,
                        branch: Some(agent_branch),
                        reason: format!(
                            "auto-enabled sibling --worktree under {} because {} other active claim(s) exist in repository",
                            ANVIL_WORKTREES_DIRNAME, input.active_claims_in_repo
                        ),
                    })
                } else {
                    Ok(ClaimIsolationPlan {
                        action: IsolationAction::ReuseAnvilWorktree,
                        auto_enabled_worktree: false,
                        detected_worktree_kind: detected,
                        target_worktree_kind: WorktreeKind::AnvilManaged,
                        target_path: repo.worktree_root().to_path_buf(),
                        branch: head.branch,
                        reason: "reusing current Anvil-managed worktree with no competing active claims".to_owned(),
                    })
                }
            }
            WorktreeKind::Primary => {
                if input.active_claims_in_repo > 0 {
                    Ok(ClaimIsolationPlan {
                        action: IsolationAction::CreateAnvilWorktree,
                        auto_enabled_worktree: true,
                        detected_worktree_kind: detected,
                        target_worktree_kind: WorktreeKind::AnvilManaged,
                        target_path: worktree_target,
                        branch: Some(agent_branch),
                        reason: format!(
                            "auto-enabled --worktree because {} active claim(s) already exist in repository",
                            input.active_claims_in_repo
                        ),
                    })
                } else {
                    Ok(ClaimIsolationPlan {
                        action: IsolationAction::UseSharedTree,
                        auto_enabled_worktree: false,
                        detected_worktree_kind: detected,
                        target_worktree_kind: WorktreeKind::Primary,
                        target_path: repo.worktree_root().to_path_buf(),
                        branch: head.branch,
                        reason: "no other active claims in repository; using primary shared checkout".to_owned(),
                    })
                }
            }
        },
    }
}

/// Execute the planned claim isolation strategy, creating a timeout-wrapped Anvil-managed
/// worktree on `agent/<task>-<slug>` when required, reusing `linked_harness` without nesting,
/// or enforcing `.worktrees/`-aware cleanliness in shared-tree mode (`R019`, `OQ001`).
pub fn prepare_claim_worktree(
    repo: &GitRepo,
    request: &ClaimWorktreeRequest,
) -> Result<PreparedClaimWorktree, GitError> {
    let plan = plan_claim_isolation(repo, &request.isolation)?;
    let base_sha = repo.rev_parse_commit(&request.base_ref)?;

    match plan.action {
        IsolationAction::UseSharedTree => {
            if request.require_clean_shared_tree {
                let _ = check_shared_tree_clean(repo)?;
            }
            Ok(PreparedClaimWorktree {
                action: plan.action,
                created: false,
                auto_enabled_worktree: false,
                worktree_kind: plan.target_worktree_kind,
                worktree_root: repo.worktree_root().to_path_buf(),
                canonical_repo_root: repo.canonical_repo_root().to_path_buf(),
                repository_id: repo.repository_id().to_owned(),
                branch: plan.branch,
                base_sha,
                reason: plan.reason,
            })
        }
        IsolationAction::ReuseLinkedHarness | IsolationAction::ReuseAnvilWorktree => {
            Ok(PreparedClaimWorktree {
                action: plan.action,
                created: false,
                auto_enabled_worktree: false,
                worktree_kind: plan.target_worktree_kind,
                worktree_root: repo.worktree_root().to_path_buf(),
                canonical_repo_root: repo.canonical_repo_root().to_path_buf(),
                repository_id: repo.repository_id().to_owned(),
                branch: plan.branch,
                base_sha,
                reason: plan.reason,
            })
        }
        IsolationAction::CreateAnvilWorktree => {
            request.git_config.validate()?;
            let branch = plan.branch.ok_or_else(|| {
                GitError::InvalidInput("missing branch name for worktree creation".to_owned())
            })?;
            validate_branch_for_creation(repo, &branch)?;
            validate_target_path_for_creation(
                &plan.target_path,
                repo.canonical_repo_root(),
                repo.git_dir(),
                repo.git_common_dir(),
            )?;
            ensure_worktree_parent_dir(&plan.target_path, repo.canonical_repo_root())?;

            let target_str = plan
                .target_path
                .to_str()
                .ok_or_else(|| {
                    GitError::InvalidInput(format!(
                        "worktree path is not valid UTF-8: {}",
                        plan.target_path.display()
                    ))
                })?
                .to_owned();

            let args = vec![
                "worktree".to_owned(),
                "add".to_owned(),
                "-b".to_owned(),
                branch.clone(),
                "--".to_owned(),
                target_str,
                base_sha.clone(),
            ];
            run_git_with_timeout(repo.canonical_repo_root(), &args, &request.git_config)?;

            let created_repo = GitRepo::discover(&plan.target_path)?;
            write_anvil_managed_marker(created_repo.git_dir())?;
            // Re-open to verify marker classification and shared canonical repository identity.
            let verified_repo = GitRepo::discover(&plan.target_path)?;
            if verified_repo.worktree_kind() != WorktreeKind::AnvilManaged {
                return Err(GitError::InvalidInput(format!(
                    "newly created worktree {} did not classify as anvil_managed",
                    verified_repo.worktree_root().display()
                )));
            }

            Ok(PreparedClaimWorktree {
                action: plan.action,
                created: true,
                auto_enabled_worktree: plan.auto_enabled_worktree,
                worktree_kind: verified_repo.worktree_kind(),
                worktree_root: verified_repo.worktree_root().to_path_buf(),
                canonical_repo_root: verified_repo.canonical_repo_root().to_path_buf(),
                repository_id: verified_repo.repository_id().to_owned(),
                branch: Some(branch),
                base_sha,
                reason: plan.reason,
            })
        }
    }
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
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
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

        if !wt.exists_on_disk {
            reasons.insert(RemovalBlockReason::MissingCheckout);
        } else {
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
    let target_canonical = fs::canonicalize(trimmed).ok();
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

/// Non-mutating base-freshness probe (`merge-check`, `R019`).
///
/// Executes 100% natively via read-only `gix` plumbing without touching `.git/index`,
/// refs, or the working tree, reporting exact `ahead_of_base` / `behind_base` counts,
/// `merge_base_sha`, ancestry booleans, and `.worktrees/`-aware working-tree cleanliness.
pub fn merge_check(
    repo: &GitRepo,
    base_ref: &str,
    head_ref: Option<&str>,
) -> Result<MergeCheckReport, GitError> {
    let head_spec = head_ref.unwrap_or("HEAD").trim().to_owned();
    let base_spec = base_ref.trim().to_owned();

    let head_sha = repo.rev_parse_commit(&head_spec)?;
    let base_sha = repo.rev_parse_commit(&base_spec)?;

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

    let wt_status = repo.status(&StatusOptions::shared_tree_default())?;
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

fn validate_branch_for_creation(repo: &GitRepo, branch: &str) -> Result<(), GitError> {
    if branch.is_empty()
        || branch.starts_with('-')
        || branch.contains("..")
        || branch.contains("@{")
        || branch.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(GitError::InvalidInput(format!(
            "unsafe branch name for worktree creation: {branch:?}"
        )));
    }
    let full_ref = format!("refs/heads/{branch}");
    if repo.rev_parse(&full_ref).is_ok() {
        return Err(GitError::BranchAlreadyExists {
            branch: branch.to_owned(),
        });
    }
    Ok(())
}

fn validate_target_path_for_creation(
    target_path: &Path,
    canonical_repo_root: &Path,
    git_dir: &Path,
    git_common_dir: &Path,
) -> Result<(), GitError> {
    if target_path.as_os_str().is_empty() {
        return Err(GitError::InvalidInput(
            "worktree target path cannot be empty".to_owned(),
        ));
    }
    if target_path
        .to_string_lossy()
        .chars()
        .any(|c| c.is_control())
    {
        return Err(GitError::InvalidInput(
            "worktree target path cannot contain control characters".to_owned(),
        ));
    }
    if target_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(GitError::InvalidInput(
            "worktree target path cannot contain '..' traversal segments".to_owned(),
        ));
    }
    if target_path == canonical_repo_root {
        return Err(GitError::WorktreeAlreadyExists {
            path: target_path.to_path_buf(),
        });
    }
    if target_path.starts_with(git_dir) || target_path.starts_with(git_common_dir) {
        return Err(GitError::InvalidInput(format!(
            "refusing worktree target inside git metadata directory: {}",
            target_path.display()
        )));
    }
    if fs::symlink_metadata(target_path).is_ok() {
        return Err(GitError::WorktreeAlreadyExists {
            path: target_path.to_path_buf(),
        });
    }
    Ok(())
}

fn ensure_worktree_parent_dir(
    target_path: &Path,
    canonical_repo_root: &Path,
) -> Result<(), GitError> {
    let Some(parent) = target_path.parent() else {
        return Err(GitError::InvalidInput(format!(
            "worktree target has no parent directory: {}",
            target_path.display()
        )));
    };
    // Verify no intermediate directory inside `canonical_repo_root` (such as `.worktrees`)
    // is a symlink or non-directory before creating missing subdirectories.
    if let Ok(rel) = parent.strip_prefix(canonical_repo_root) {
        let mut cursor = canonical_repo_root.to_path_buf();
        for comp in rel.components() {
            cursor.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cursor)
                && (meta.file_type().is_symlink() || !meta.is_dir())
            {
                return Err(GitError::InvalidInput(format!(
                    "refusing symlink or non-directory worktree ancestor: {}",
                    cursor.display()
                )));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(GitError::InvalidInput(format!(
                "refusing symlink or non-directory worktree parent: {}",
                parent.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(parent)?;
    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(GitError::InvalidInput(format!(
            "refusing symlink or non-directory worktree parent: {}",
            parent.display()
        )));
    }
    Ok(())
}

fn write_anvil_managed_marker(git_dir: &Path) -> Result<(), GitError> {
    let marker_path = git_dir.join(ANVIL_MANAGED_WORKTREE_MARKER);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&marker_path)?;
    file.write_all(b"anvil-managed-worktree:v1\n")?;
    file.sync_all()?;
    Ok(())
}

fn run_git_with_timeout(
    repo_root: &Path,
    args: &[String],
    config: &GitCommandConfig,
) -> Result<(Vec<u8>, Vec<u8>), GitError> {
    config.validate()?;

    let mut cmd = Command::new(&config.git_bin);
    cmd.arg("-C")
        .arg(repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");

    let mut child = cmd.spawn().map_err(|err| GitError::GitCommandFailed {
        args: args.to_vec(),
        exit_code: -1,
        stderr: redact_text(&format!(
            "failed to spawn {}: {err}",
            config.git_bin.display()
        )),
    })?;

    let stdout_rx = spawn_bounded_reader(child.stdout.take(), MAX_GIT_OUTPUT_BYTES);
    let stderr_rx = spawn_bounded_reader(child.stderr.take(), MAX_GIT_OUTPUT_BYTES);

    let deadline = Instant::now() + Duration::from_secs(config.timeout_secs);
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_rx.recv_timeout(PIPE_DRAIN_GRACE);
                    let _ = stderr_rx.recv_timeout(PIPE_DRAIN_GRACE);
                    return Err(GitError::GitCommandTimedOut {
                        args: args.to_vec(),
                        timeout_secs: config.timeout_secs,
                    });
                }
                thread::sleep(POLL_INTERVAL);
            }
        }
    };

    let stdout = stdout_rx.recv_timeout(PIPE_DRAIN_GRACE).unwrap_or_default();
    let stderr = stderr_rx.recv_timeout(PIPE_DRAIN_GRACE).unwrap_or_default();

    if !status.success() {
        let exit_code = status.code().unwrap_or(-1);
        let stderr_text = redact_text(String::from_utf8_lossy(&stderr).trim());
        return Err(GitError::GitCommandFailed {
            args: args.to_vec(),
            exit_code,
            stderr: stderr_text,
        });
    }

    Ok((stdout, stderr))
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
        let _ = tx.send(out);
    });
    rx
}
