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

use std::ffi::OsString;
fn build_git_command(
    root: &Path,
    args: &[&str],
    config: &GitCommandConfig,
    keys: impl IntoIterator<Item = OsString>,
) -> Command {
    let mut command = Command::new(&config.git_bin);
    command
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(root)
        .args(args);
    for name in GIT_REDIRECTING_ENV {
        command.env_remove(name);
    }
    for name in keys {
        if name
            .to_str()
            .is_some_and(|s| s.starts_with("GIT_CONFIG_VALUE_") || s.starts_with("GIT_CONFIG_KEY_"))
        {
            command.env_remove(name);
        }
    }
    command
}
use super::*;
use crate::command::arguments;
use anvil_core::{
    ActorId, TaskId,
    config::GIT_REDIRECTING_ENV,
    contains_secret_literal, is_windows_unc_path, strip_windows_verbatim_drive_prefix,
    verify::{CommandError, run_bounded_command},
};
use std::{
    io::{ErrorKind, Read, Write},
    path::Component,
    process::Command,
    time::{Duration, Instant},
};

mod branches;
mod maintenance;
mod mount;
pub use branches::*;
pub use maintenance::*;
pub use mount::*;

pub const DEFAULT_GIT_TIMEOUT_SECS: u64 = 30;
pub const MAX_GIT_TIMEOUT_SECS: u64 = 300;
pub const MAX_GIT_OUTPUT_BYTES: usize = 262144;

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct GitCommandConfig {
    pub git_bin: PathBuf,
    pub timeout_secs: u64,
}
impl Default for GitCommandConfig {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_GIT_TIMEOUT_SECS,
            git_bin: "git".into(),
        }
    }
}
impl GitCommandConfig {
    pub fn validate(&self) -> Checked<()> {
        if self.git_bin.as_os_str().is_empty() {
            return Err(invalid("git_bin cannot be empty"));
        }
        let seconds = self.timeout_secs;
        if !(1..=MAX_GIT_TIMEOUT_SECS).contains(&seconds) {
            return Err(invalid(format!(
                "git timeout_secs ({seconds}) must be within 1..={MAX_GIT_TIMEOUT_SECS}"
            )));
        }
        Ok(())
    }
    fn deadline(&self) -> Instant {
        Instant::now() + Duration::from_secs(self.timeout_secs)
    }
    fn run(&self, root: &Path, args: &[&str]) -> Checked<Vec<u8>> {
        self.validate()?;
        self.until(root, args, self.deadline())
    }
    fn until(&self, root: &Path, args: &[&str], deadline: Instant) -> Checked<Vec<u8>> {
        let command = build_git_command(root, args, self, std::env::vars_os().map(|(key, _)| key));
        let failed = |exit_code, stderr| GitError::GitCommandFailed {
            args: arguments(args),
            stderr,
            exit_code,
        };
        let result = match run_bounded_command(command, deadline, MAX_GIT_OUTPUT_BYTES) {
            Ok(result) => result,
            Err(CommandError::Io(e)) => return Err(e.into()),
            Err(CommandError::Spawn(e)) => {
                return Err(failed(
                    -1,
                    redact_text(&format!("failed to spawn {}: {e}", self.git_bin.display())),
                ));
            }
        };
        if result.timed_out {
            return Err(GitError::GitCommandTimedOut {
                timeout_secs: self.timeout_secs,
                args: arguments(args),
            });
        }
        if result.exit_code == 0 {
            return Ok(result.stdout);
        }
        let detail = String::from_utf8_lossy(&result.stderr);
        Err(match classify_git_stderr_diagnostic(detail.trim()) {
            Some(problem) => GitError::MountDiagnostic(Box::new(problem)),
            None => failed(
                result.exit_code,
                redact_git_diagnostic_text(detail.trim(), &[root]),
            ),
        })
    }
}

choices! {
    #[derive(Default)] enum ClaimIsolationMode{#[default] Auto,Worktree,SharedTree}
    enum IsolationAction{CreateAnvilWorktree,ReuseLinkedHarness,ReuseAnvilWorktree}
}
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct ClaimIsolationInput {
    pub task_id: TaskId,
    pub task_title: String,
    pub mode: ClaimIsolationMode,
    pub custom_worktree_path: Option<PathBuf>,
}
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct PriorClaimWorktree {
    pub branch: String,
    pub worktree_root: PathBuf,
    pub repository_id: String,
}
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct ClaimWorktreeRequest {
    pub isolation: ClaimIsolationInput,
    pub base_ref: Option<String>,
    pub start_commit: Option<String>,
    pub previous: Option<PriorClaimWorktree>,
    pub git_config: GitCommandConfig,
}
impl ClaimWorktreeRequest {
    #[must_use]
    pub fn new(isolation: ClaimIsolationInput) -> Self {
        Self {
            isolation,
            git_config: Default::default(),
            previous: None,
            start_commit: None,
            base_ref: None,
        }
    }
}
records! {
    struct ClaimIsolationPlan{
        action:IsolationAction,auto_enabled_worktree:bool,detected_worktree_kind:WorktreeKind,
        target_worktree_kind:WorktreeKind,target_path:PathBuf,
        #[serde(default,skip_serializing_if="Option::is_none")] branch:Option<String>,reason:String
    }
    struct PreparedClaimWorktree{
        action:IsolationAction,created:bool,auto_enabled_worktree:bool,worktree_kind:WorktreeKind,
        worktree_root:PathBuf,canonical_repo_root:PathBuf,repository_id:String,
        #[serde(default,skip_serializing_if="Option::is_none")] branch:Option<String>,task_id:TaskId,
        start_sha:String,base_sha:String,fallback_reason:Option<ClaimBaseFallback>,commits_ahead:usize,
        dirty_paths:Vec<String>,reason:String
    }
}

fn path_text(path: &Path) -> Checked<&str> {
    outside_state(path)?;
    if is_windows_unc_path(path) {
        return Err(invalid(
            "worktree path must be on a local drive, not a network UNC share",
        ));
    }
    match path.to_str() {
        Some(s) if s == s.trim() && !s.chars().any(char::is_control) => Ok(s),
        _ => Err(invalid(
            "worktree path must be UTF-8 without control characters",
        )),
    }
}

fn destination(repo: &GitRepo, input: &ClaimIsolationInput) -> Checked<PathBuf> {
    let root = repo.canonical_repo_root();
    let mut name = root
        .file_name()
        .ok_or_else(|| invalid("cannot create a sibling worktree at the filesystem root"))?
        .to_os_string();
    name.push(".anvil-rs-worktrees");
    let base = root.with_file_name(name);
    let Some(custom) = &input.custom_worktree_path else {
        return Ok(base.join(format_worktree_dir_name(&input.task_id)));
    };
    let path = strip_windows_verbatim_drive_prefix(custom);
    if path.file_name().is_none()
        || path.components().any(|part| part == Component::ParentDir)
        || path.is_relative()
            && (path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))))
    {
        return Err(invalid(
            "choose a worktree directory without parent traversal",
        ));
    }
    let clean: PathBuf = path
        .components()
        .filter(|p| *p != Component::CurDir)
        .collect();
    #[cfg(target_os = "macos")]
    for special in ["var", "etc", "tmp"] {
        let alias = Path::new("/").join(special);
        if let Ok(tail) = clean.strip_prefix(&alias) {
            let actual = Path::new("/private").join(special);
            if fs::canonicalize(&alias)? == actual {
                return Ok(actual.join(tail));
            }
        }
    }
    Ok(base.join(clean))
}
fn validate_target_path_for_creation(
    path: &Path,
    root: &Path,
    git_dir: &Path,
    common_dir: &Path,
) -> Checked<()> {
    path_text(path)?;
    if !path.is_absolute()
        || [root, git_dir, common_dir]
            .iter()
            .any(|directory| path.starts_with(directory))
        || path.components().any(|part| {
            part == Component::ParentDir || part.as_os_str().eq_ignore_ascii_case(".git")
        })
    {
        return Err(invalid(
            "choose a worktree path outside the project and Git metadata",
        ));
    }
    Ok(())
}
fn inspect_destination(repo: &GitRepo, target: &Path) -> Checked<PathBuf> {
    let check = |path: &Path| {
        validate_target_path_for_creation(
            path,
            repo.canonical_repo_root(),
            repo.git_dir(),
            repo.git_common_dir(),
        )
    };
    check(target)?;
    let mut prefix = PathBuf::new();
    for element in target.components() {
        prefix.push(element);
        if !matches!(element, Component::Normal(_)) {
            continue;
        }
        match prefix.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let parent = prefix
                    .parent()
                    .ok_or_else(|| invalid("worktree target must have an existing ancestor"))?;
                let resolved =
                    canonical(parent)?.join(target.strip_prefix(parent).map_err(custody_cause)?);
                check(&resolved)?;
                if repo
                    .list_linked_worktrees()?
                    .iter()
                    .any(|linked| resolved.starts_with(&linked.worktree_root))
                {
                    return Err(invalid("choose a destination outside existing worktrees"));
                }
                return Ok(resolved);
            }
            Err(e) => return Err(e.into()),
            Ok(_) if prefix == target => break,
            Ok(meta) if !meta.is_dir() => {
                return Err(invalid(
                    "worktree parents must be directories without symlinks",
                ));
            }
            Ok(_) => match prefix.join(".git").symlink_metadata() {
                Ok(_) => return Err(invalid("choose a destination outside existing checkouts")),
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            },
        }
    }
    Err(GitError::WorktreeAlreadyExists {
        path: target.into(),
    })
}
fn clean(repo: &GitRepo, options: StatusOptions) -> Checked<WorkingTreeStatus> {
    let changes = repo.status(&options)?;
    if !changes.is_dirty {
        return Ok(changes);
    }
    Err(GitError::DirtySharedTree {
        truncated: changes.truncated,
        dirty_paths: changes.all_paths(),
        repo_root: repo.worktree_root().into(),
    })
}
pub fn check_shared_tree_clean(repo: &GitRepo) -> Checked<WorkingTreeStatus> {
    clean(repo, StatusOptions::shared_tree_default())
}

pub fn plan_claim_isolation(
    repo: &GitRepo,
    input: &ClaimIsolationInput,
) -> Checked<ClaimIsolationPlan> {
    let detected_worktree_kind = repo.worktree_kind();
    let head = repo.head_info()?;
    if head.is_unborn {
        return Err(GitError::UnbornHead {
            repo_root: repo.worktree_root().into(),
        });
    }
    let harness = detected_worktree_kind == WorktreeKind::LinkedHarness;
    let (action, target_worktree_kind, target_path, branch, reason) = if harness {
        if input.custom_worktree_path.is_some() {
            return Err(invalid(
                "already in a tool worktree. Retry without --worktree-path",
            ));
        }
        (
            IsolationAction::ReuseLinkedHarness,
            detected_worktree_kind,
            repo.worktree_root().into(),
            head.branch,
            "keeping the tool worktree and its branch",
        )
    } else {
        if input.mode == ClaimIsolationMode::SharedTree {
            return Err(invalid(
                "a claim requires its own worktree. Retry without --shared-tree",
            ));
        }
        (
            IsolationAction::CreateAnvilWorktree,
            WorktreeKind::AnvilManaged,
            destination(repo, input)?,
            Some(format_agent_branch_name(&input.task_id, &input.task_title)),
            "isolating the task in a new worktree from the default branch",
        )
    };
    Ok(ClaimIsolationPlan {
        action,
        detected_worktree_kind,
        target_worktree_kind,
        target_path,
        branch,
        reason: reason.into(),
        auto_enabled_worktree: !harness && input.mode == ClaimIsolationMode::Auto,
    })
}

fn custody_cause(reason: impl fmt::Display) -> GitError {
    let cause = redact_text(&reason.to_string());
    let detail = if cause.is_empty() {
        String::new()
    } else {
        format!(" ({cause})")
    };
    invalid(format!(
        "unsafe worktree reuse{detail}. Check git worktree list and restore the original checkout and branch before retrying"
    ))
}
fn custody() -> GitError {
    custody_cause("")
}
fn guard(condition: bool) -> Checked<()> {
    if condition { Ok(()) } else { Err(custody()) }
}
fn mounted(path: &Path) -> Checked<()> {
    if let Some(problem) = inspect_git_mount_health(path) {
        return Err(GitError::MountDiagnostic(Box::new(problem)));
    }
    Ok(())
}
fn registration(owner: &GitRepo, linked: &GitRepo, path: &Path) -> Checked<()> {
    path_text(path)?;
    mounted(path)?;
    guard(
        linked.identity().is_linked_worktree
            && path == linked.worktree_root()
            && owner.git_common_dir() == linked.git_common_dir(),
    )?;
    let id = linked
        .git_dir()
        .file_name()
        .and_then(|x| x.to_str())
        .ok_or_else(custody)?;
    let entry = owner
        .inner
        .worktree_proxy_by_id(id)
        .map_err(custody_cause)?
        .ok_or_else(custody)?;
    let base = entry.base().map_err(custody_cause)?;
    outside_state(&base)?;
    guard(
        !entry.is_locked()
            && !entry.is_prunable()
            && canonical(entry.git_dir())? == linked.git_dir()
            && canonical(base)? == path
            && path.is_dir(),
    )
}
fn tip(repo: &GitRepo, branch: &str) -> Checked<String> {
    let head = repo.head_info()?;
    let reference = local_ref(repo, branch)?.ok_or_else(custody)?;
    let id = reference.try_id().ok_or_else(custody)?.to_string();
    guard(head.branch.as_deref() == Some(branch) && head.commit_sha.as_ref() == Some(&id))?;
    Ok(id)
}
fn marker(task: &TaskId, branch: &str) -> String {
    format!("anvil-managed-worktree:v2\n{task}\n{branch}\n")
}

pub fn verified_claim_checkout(
    repo: &GitRepo,
    previous: &PriorClaimWorktree,
    task: &TaskId,
    kind: WorktreeKind,
) -> Checked<GitRepo> {
    let PriorClaimWorktree {
        branch,
        worktree_root,
        repository_id,
    } = previous;
    path_text(worktree_root)?;
    guard(
        repository_id == repo.repository_id()
            && worktree_root.is_absolute()
            && canonical(worktree_root).is_ok_and(|p| p == *worktree_root),
    )?;
    let checkout = GitRepo::discover(worktree_root)?;
    registration(repo, &checkout, worktree_root)?;
    guard(checkout.worktree_kind() == kind)?;
    if kind == WorktreeKind::AnvilManaged {
        guard(marked(task, branch))?;
        let record = read_pointer(&checkout.git_dir().join(ANVIL_MANAGED_WORKTREE_MARKER), 512)
            .map_err(custody_cause)?;
        guard(record == marker(task, branch))?;
    }
    tip(&checkout, branch)?;
    Ok(checkout)
}

const NEED_BRANCH: &str = "the worktree has no branch. Switch to its branch and retry the claim";
const MISSING_BRANCH: &str = "missing branch name for worktree creation";
impl ClaimWorktreeRequest {
    fn resume(&self, repo: &GitRepo, previous: &PriorClaimWorktree) -> Checked<GitRepo> {
        verified_claim_checkout(
            repo,
            previous,
            &self.isolation.task_id,
            WorktreeKind::AnvilManaged,
        )
    }
    fn inspect(&self, repo: &GitRepo) -> Checked<(ClaimIsolationPlan, Option<GitRepo>)> {
        self.git_config.validate()?;
        path_text(repo.canonical_repo_root())?;
        let custom = self.isolation.custom_worktree_path.as_deref();
        if let Some(path) = custom {
            path_text(path)?;
        }
        mounted(repo.worktree_root())?;
        let mut plan = plan_claim_isolation(repo, &self.isolation)?;
        if let Some(prior) = &self.previous {
            if self.isolation.mode == ClaimIsolationMode::SharedTree
                || custom.is_some() && plan.target_path != prior.worktree_root
            {
                return Err(invalid(
                    "this task already has a worktree. Retry without a worktree override",
                ));
            }
            let existing = self.resume(repo, prior)?;
            plan = ClaimIsolationPlan {
                target_path: prior.worktree_root.clone(),
                target_worktree_kind: WorktreeKind::AnvilManaged,
                auto_enabled_worktree: false,
                action: IsolationAction::ReuseAnvilWorktree,
                branch: Some(prior.branch.clone()),
                ..plan
            };
            return Ok((plan, Some(existing)));
        }
        if plan.action == IsolationAction::ReuseLinkedHarness {
            registration(repo, repo, &plan.target_path)?;
            clean(repo, Default::default())?;
            tip(
                repo,
                plan.branch.as_deref().ok_or_else(|| invalid(NEED_BRANCH))?,
            )?;
        } else {
            free_branch(
                repo,
                plan.branch
                    .as_deref()
                    .ok_or_else(|| invalid(MISSING_BRANCH))?,
            )?;
            plan.target_path = inspect_destination(repo, &plan.target_path)?;
        }
        Ok((plan, None))
    }
    fn base(&self, repo: &GitRepo) -> Checked<ClaimBase> {
        let selected = resolve_claim_base(repo, &self.git_config)?;
        selected.check(repo, self.base_ref.as_deref())?;
        Ok(selected)
    }
}
pub fn available_claim_checkout(
    repo: &GitRepo,
    request: &ClaimWorktreeRequest,
) -> Checked<Option<ClaimIsolationPlan>> {
    use GitError::*;
    let (plan, prior) = match request.inspect(repo) {
        Ok(result) => result,
        Err(InvalidInput(_) | WorktreeAlreadyExists { .. })
            if request.isolation.mode != ClaimIsolationMode::SharedTree
                && request.isolation.custom_worktree_path.is_none() =>
        {
            return Ok(None);
        }
        Err(DirtySharedTree { .. } | BranchAlreadyExists { .. } | UnbornHead { .. }) => {
            return Ok(None);
        }
        Err(NotARepository { .. }) if request.previous.is_some() => return Ok(None),
        Err(e) => return Err(e),
    };
    let owner = prior.as_ref().unwrap_or(repo);
    if prior.is_some() && owner.status(&StatusOptions::default())?.truncated {
        return Ok(None);
    }
    let sources = Sources::from_repo(owner)?;
    if sources.remote.is_none() {
        sources
            .offline(owner, None, ClaimBaseFallback::NoRemote)?
            .check(owner, request.base_ref.as_deref())?;
    }
    Ok(Some(plan))
}

fn pristine(repo: &GitRepo, git: &GitCommandConfig) -> Checked<()> {
    if repo.status(&StatusOptions::default())?.is_dirty
        || !git
            .run(repo.worktree_root(), &["ls-files", "--others", "-z"])?
            .is_empty()
    {
        return Err(invalid(
            "the new worktree contains local changes. Inspect it before retrying",
        ));
    }
    Ok(())
}

fn create_checkout(
    owner: &GitRepo,
    request: &ClaimWorktreeRequest,
    plan: &mut ClaimIsolationPlan,
    base: &ClaimBase,
) -> Checked<String> {
    let branch = plan
        .branch
        .as_deref()
        .ok_or_else(|| invalid(MISSING_BRANCH))?;
    let start = match request.start_commit.as_deref().map(str::trim) {
        None | Some("") => base.base_sha.clone(),
        Some(spec) => owner.rev_parse_commit(spec)?,
    };
    plan.target_path = inspect_destination(owner, &plan.target_path)?;
    let path = &plan.target_path;
    let text = path_text(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("worktree target must have a parent"))?;
    fs::create_dir_all(parent)?;
    if canonical(parent)? != parent {
        return Err(invalid("worktree parent changed during preparation"));
    }
    let git = &request.git_config;
    git.run(
        owner.canonical_repo_root(),
        &["worktree", "add", "-b", branch, "--", text, &start],
    )?;
    let linked = GitRepo::discover(path)?;
    registration(owner, &linked, path)?;
    if tip(&linked, branch)? != start {
        return Err(invalid(
            "the new branch moved during setup. Inspect the checkout before retrying",
        ));
    }
    pristine(&linked, git)?;
    let mut create = fs::OpenOptions::new();
    create.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create.mode(0o600);
    }
    let mut output = create.open(linked.git_dir().join(ANVIL_MANAGED_WORKTREE_MARKER))?;
    output.write_all(marker(&request.isolation.task_id, branch).as_bytes())?;
    output.sync_all()?;
    Ok(start)
}

pub fn prepare_claim_worktree(
    repo: &GitRepo,
    request: &ClaimWorktreeRequest,
) -> Checked<PreparedClaimWorktree> {
    let (mut plan, prior) = request.inspect(repo)?;
    let repo = prior.as_ref().unwrap_or(repo);
    let created = plan.action == IsolationAction::CreateAnvilWorktree;
    let (base, start_sha, commits_ahead, dirty_paths) = if created {
        let base = request.base(repo)?;
        let start = create_checkout(repo, request, &mut plan, &base)?;
        (base, start, 0, vec![])
    } else {
        let branch = repo
            .head_info()?
            .branch
            .ok_or_else(|| invalid(NEED_BRANCH))?;
        let mut start = tip(repo, &branch)?;
        let base = request.base(repo)?;
        let (ahead, _) = repo.ahead_behind_counts(&start, &base.base_sha)?;
        let root = repo.worktree_root();
        let managed = request.previous.is_some();
        let current = match &request.previous {
            Some(saved) => {
                plan.reason = "resuming this task's existing worktree".into();
                request.resume(repo, saved)?
            }
            None => {
                let linked = GitRepo::discover(root)?;
                registration(repo, &linked, root)?;
                linked
            }
        };
        guard(current.git_dir() == repo.git_dir() && tip(&current, &branch)? == start)?;
        let changes = if managed {
            current.status(&StatusOptions::default())?
        } else {
            clean(&current, Default::default())?
        };
        if changes.truncated {
            return Err(GitError::StatusFailed {
                reason: "too many uncommitted paths. Inspect git status before retrying".into(),
            });
        }
        if managed && ahead == 0 && !changes.is_dirty && start != base.base_sha {
            guard(tip(&current, &branch)? == start)?;
            request.git_config.run(
                root,
                &[
                    "merge",
                    "--ff-only",
                    "--no-autostash",
                    "--no-overwrite-ignore",
                    "--",
                    &base.base_sha,
                ],
            )?;
            start = tip(&current, &branch)?;
            guard(start == base.base_sha)?;
            clean(&GitRepo::discover(root)?, Default::default())?;
        }
        plan.branch = Some(branch);
        (base, start, ahead, changes.all_paths())
    };
    Ok(PreparedClaimWorktree {
        created,
        start_sha,
        commits_ahead,
        dirty_paths,
        base_sha: base.base_sha,
        fallback_reason: base.fallback_reason,
        action: plan.action,
        branch: plan.branch,
        reason: plan.reason,
        worktree_kind: plan.target_worktree_kind,
        worktree_root: plan.target_path,
        auto_enabled_worktree: plan.auto_enabled_worktree,
        repository_id: repo.repository_id().into(),
        canonical_repo_root: repo.canonical_repo_root().into(),
        task_id: request.isolation.task_id.clone(),
    })
}
pub fn rollback_created_claim_worktree(
    repo: &GitRepo,
    prepared: &PreparedClaimWorktree,
    git_config: &GitCommandConfig,
) -> Checked<()> {
    if !prepared.created {
        return Ok(());
    }
    if prepared.worktree_kind != WorktreeKind::AnvilManaged {
        return Err(invalid(format!(
            "refusing to roll back non-anvil_managed worktree kind {}",
            prepared.worktree_kind
        )));
    }
    git_config.validate()?;
    validate_sha(&prepared.base_sha)?;
    let start = &prepared.start_sha;
    validate_sha(start)?;
    let saved = PriorClaimWorktree {
        worktree_root: prepared.worktree_root.clone(),
        repository_id: prepared.repository_id.clone(),
        branch: prepared.branch.clone().ok_or_else(custody)?,
    };
    let linked = verified_claim_checkout(repo, &saved, &prepared.task_id, prepared.worktree_kind)?;
    if tip(&linked, &saved.branch)? != *start {
        return Err(GitError::DestructiveRemovalRefused {
            reasons: vec![RemovalBlockReason::UnmergedCommits],
            worktree_root: saved.worktree_root,
            name: saved.branch,
        });
    }
    pristine(&linked, git_config)?;
    remove_orphan_worktree(
        repo,
        path_text(&saved.worktree_root)?,
        &[],
        start,
        None,
        git_config,
    )?;
    let name = format!("refs/heads/{}", saved.branch);
    git_config.run(
        repo.canonical_repo_root(),
        &["update-ref", "--no-deref", "-d", &name, start],
    )?;
    Ok(())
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
            assert!(
                branches::parse_remote_head(output.as_bytes()).is_err(),
                "{branch}"
            );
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
        let cmd = build_git_command(&repo_root, &["status"], &cfg, extra);
        let envs: std::collections::BTreeMap<&std::ffi::OsStr, Option<&std::ffi::OsStr>> =
            cmd.get_envs().collect();

        assert_eq!(
            envs.get(std::ffi::OsStr::new("GIT_TERMINAL_PROMPT")),
            Some(&Some(std::ffi::OsStr::new("0")))
        );
        for var in GIT_REDIRECTING_ENV {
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
