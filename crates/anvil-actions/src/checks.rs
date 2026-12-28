//! Isolated automatic check runner, `R004` result reuse, queue coalescing, and `R014` recovery.
//!
//! Implements `T102` (one clean copy + separate size-limited build folder per project) and `T002`
//! (per-project serialization, newest-commit coalescing, `R004` reuse, `--fresh`, and `R014`
//! interrupted worker restart/exhaustion).

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anvil_core::fs_safe::{
    create_private_dir, ensure_not_symlink, open_private_nofollow_lock, write_private_nofollow_file,
};
use anvil_core::verify::{CommandSpec, LocalCommandRunner, MAX_OUTPUT_BYTES};
use anvil_core::{
    ActorId, AnvilConfig, CheckCompletedData, CheckOutcomeKind, CheckQueuedData, CheckReuseInputs,
    ClaimId, PendingCheckStatus, TaskId, TaskStatus, Timestamp, normalize_conflict_path,
    redact_text, sha256_hex, validate_check_env_key,
};
use anvil_store::{
    ApprovedPrdRevision, CheckResultView, PendingCheckView, ReadOnlyStore, Store, StoreError,
    TaskView,
};

use crate::judge::{CheckJudgment, judge_with_retry};

/// Default upper size bound for the shared per-project build folder (`4 GiB`).
pub const DEFAULT_MAX_BUILD_DIR_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Default per-command check timeout (`5 minutes`).
pub const DEFAULT_CHECK_TIMEOUT_SECS: u64 = 300;

/// Maximum worker attempts for a single pending check commit (`R014`: initial + 1 restart).
pub const MAX_WORKER_ATTEMPTS: u32 = 2;

/// Lockfiles whose content changes trigger re-running `worktree_setup_commands`.
pub const LOCKFILE_NAMES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "go.sum",
];

/// Explicit allowlist of bare toolchain executables safe to version-probe for `R004` (`F003`).
/// Arbitrary project scripts (`./scripts/check`) and path-qualified executables are never executed
/// outside the isolated clean copy; they return `"unknown"`.
const PROBED_TOOLCHAIN_ALLOWLIST: &[&str] = &[
    "cargo", "rustc", "pytest", "python", "python3", "node", "npm", "pnpm", "yarn", "npx",
    "vitest", "go", "uv", "poetry",
];

/// Upper byte cap when streaming a lockfile into the setup fingerprint (`16 MiB`, `F005`).
const MAX_LOCKFILE_FINGERPRINT_BYTES: u64 = 16 * 1024 * 1024;

static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Errors returned by the automatic check runner.
#[derive(Debug)]
pub enum CheckError {
    /// Filesystem or OS locking failure.
    Io(String),
    /// Git materialization or verification failure.
    Git(String),
    /// Core validation or hashing error.
    Core(String),
    /// Store persistence or query error.
    Store(StoreError),
    /// Invalid caller input.
    InvalidInput(String),
    /// State-mutating check runner disabled inside a closing-review process (`T109`).
    ClosingReviewReadOnly(String),
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "check runner I/O error: {msg}"),
            Self::Git(msg) => write!(f, "check runner git error: {msg}"),
            Self::Core(msg) => write!(f, "check runner core error: {msg}"),
            Self::Store(err) => write!(f, "check runner store error: {err}"),
            Self::InvalidInput(msg) => write!(f, "invalid check input: {msg}"),
            Self::ClosingReviewReadOnly(msg) => write!(f, "{msg}"),
        }
    }
}

fn require_not_closing_check(action: &str) -> Result<(), CheckError> {
    crate::require_not_closing_process(action)
        .map_err(|refusal| CheckError::ClosingReviewReadOnly(refusal.to_string()))
}

impl std::error::Error for CheckError {}

impl From<StoreError> for CheckError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

/// Configuration for running automatic checks in a project's isolated clean copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRunnerConfig {
    /// Setup commands (`worktree_setup_commands`) run on clean-copy creation and lockfile changes.
    pub setup_commands: Vec<String>,
    /// Explicit environment variables passed to check commands (part of `R004` reuse key).
    pub check_env: BTreeMap<String, String>,
    /// Repository-relative working directory (defaults to `"."`).
    pub working_dir_rel: String,
    /// Size cap for the per-project build directory; exceeding it clears the build directory.
    pub max_build_dir_bytes: u64,
    /// Per-command execution timeout in seconds.
    pub timeout_secs: u64,
    /// Maximum captured bytes per output stream.
    pub max_output_bytes: usize,
    /// When `true`, bypasses stored reusable passes and starts from an empty clean copy.
    pub fresh: bool,
    /// Optional explicit program version override (for deterministic tests); probed when `None`.
    pub program_version_override: Option<String>,
    /// Whether to post commit status via the installed `gh` CLI (`R007`, `T005`; default `false`).
    pub pr_status: bool,
    /// Optional explicit `gh` executable override (for deterministic tests); uses `"gh"` on `PATH` when `None`.
    pub gh_program_override: Option<PathBuf>,
    /// Optional satellite host attribution (`host_id`, `os`, `arch`; `v0.7-central-hub:T003`, `R002`).
    pub host: anvil_core::HostAttribution,
}

impl Default for CheckRunnerConfig {
    fn default() -> Self {
        Self {
            setup_commands: Vec::new(),
            check_env: BTreeMap::new(),
            working_dir_rel: ".".to_owned(),
            max_build_dir_bytes: DEFAULT_MAX_BUILD_DIR_BYTES,
            timeout_secs: DEFAULT_CHECK_TIMEOUT_SECS,
            max_output_bytes: MAX_OUTPUT_BYTES,
            fresh: false,
            program_version_override: None,
            pr_status: false,
            gh_program_override: None,
            host: anvil_core::HostAttribution::default(),
        }
    }
}

impl CheckRunnerConfig {
    /// Build a runner config seeded from `AnvilConfig`.
    #[must_use]
    pub fn from_anvil_config(config: &AnvilConfig) -> Self {
        Self {
            setup_commands: config.worktree_setup_commands.clone(),
            pr_status: config.pr_status,
            host: config.host_attribution().unwrap_or_default(),
            ..Self::default()
        }
    }
}

/// Request to execute or enqueue a check against an exact committed tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRequest {
    /// Owning task ID.
    pub task_id: TaskId,
    /// Optional active claim ID associated with the check.
    pub claim_id: Option<ClaimId>,
    /// Exact shell command to run.
    pub command: String,
    /// Exact Git commit SHA to materialize in the clean copy.
    pub commit_sha: String,
    /// Exact Git tree SHA of `commit_sha`.
    pub tree_sha: String,
    /// Path to the local Git repository containing `commit_sha` (also passed as `ANVIL_MAIN_REPO_DIR`).
    pub source_repo_dir: PathBuf,
    /// Actor recording the check events.
    pub actor: ActorId,
    /// Timestamp for recorded events.
    pub now: Timestamp,
}

/// Outcome of running (or reusing) a single check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRunOutcome {
    /// Stored or newly recorded check result view.
    pub result: CheckResultView,
    /// True when the result was reused from the store without spawning a process.
    pub reused: bool,
    /// Structured judgment when the command actually executed.
    pub judgment: Option<CheckJudgment>,
    /// True when `worktree_setup_commands` ran during this invocation.
    pub setup_ran: bool,
    /// True when the shared build directory exceeded `max_build_dir_bytes` and was cleared.
    pub build_dir_cleared: bool,
    /// Path to the project's isolated clean copy.
    pub clean_copy_dir: PathBuf,
    /// Path to the project's isolated build directory (`CARGO_TARGET_DIR`).
    pub build_dir: PathBuf,
}

/// Action taken while recovering an interrupted background check (`R014`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Worker died once (`worker_attempts < 2`); check was restarted and completed.
    Restarted(Box<CheckRunOutcome>),
    /// Worker died twice on the same commit; marked `could_not_run` with `submit --wait`.
    ExhaustedCouldNotRun {
        result_id: String,
        next_step: String,
        task_still_claimed: bool,
    },
}

/// Report for one recovered pending check (`R014`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCheckRecovery {
    pub check_id: String,
    pub task_id: TaskId,
    pub commit_sha: String,
    pub action: RecoveryAction,
}

/// Paths owned by the per-project check runner under `<state_dir>/check-runner/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerPaths {
    pub root_dir: PathBuf,
    pub clean_copy_dir: PathBuf,
    pub build_dir: PathBuf,
    pub lock_path: PathBuf,
    pub setup_hash_path: PathBuf,
    pub closing_waiter_lock_path: PathBuf,
    pub closing_fetch_lock_path: PathBuf,
    pub closing_waiter_state_path: PathBuf,
}

impl RunnerPaths {
    /// Resolve the fixed per-project runner paths inside `state_dir`.
    #[must_use]
    pub fn for_state_dir(state_dir: &Path) -> Self {
        let root_dir = state_dir.join("check-runner");
        Self {
            clean_copy_dir: root_dir.join("clean-copy"),
            build_dir: root_dir.join("build-dir"),
            lock_path: root_dir.join("runner.lock"),
            setup_hash_path: root_dir.join("setup.hash"),
            closing_waiter_lock_path: root_dir.join("closing-waiter.lock"),
            closing_fetch_lock_path: root_dir.join("closing-fetch.lock"),
            closing_waiter_state_path: root_dir.join("closing-waiter.state"),
            root_dir,
        }
    }
}

pub(crate) struct RunnerLockGuard {
    _file: File,
}

pub(crate) fn acquire_runner_lock(paths: &RunnerPaths) -> Result<RunnerLockGuard, CheckError> {
    // Handle concurrent first-time callers racing on `create_private_dir` (`F001`).
    match create_private_dir(&paths.root_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&paths.root_dir).map_err(|meta_err| {
                CheckError::Io(format!("stat {}: {meta_err}", paths.root_dir.display()))
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CheckError::Io(format!(
                    "root_dir {} must be a real non-symlink directory",
                    paths.root_dir.display()
                )));
            }
        }
        Err(err) => {
            return Err(CheckError::Io(format!(
                "create {}: {err}",
                paths.root_dir.display()
            )));
        }
    }
    ensure_not_symlink(&paths.clean_copy_dir).map_err(|err| {
        CheckError::Io(format!(
            "clean_copy_dir {}: {err}",
            paths.clean_copy_dir.display()
        ))
    })?;
    ensure_not_symlink(&paths.build_dir)
        .map_err(|err| CheckError::Io(format!("build_dir {}: {err}", paths.build_dir.display())))?;
    ensure_not_symlink(&paths.setup_hash_path).map_err(|err| {
        CheckError::Io(format!(
            "setup_hash_path {}: {err}",
            paths.setup_hash_path.display()
        ))
    })?;

    let lock_file = open_private_nofollow_lock(&paths.lock_path)
        .map_err(|err| CheckError::Io(format!("open {}: {err}", paths.lock_path.display())))?;
    lock_file
        .lock()
        .map_err(|err| CheckError::Io(format!("lock {}: {err}", paths.lock_path.display())))?;
    Ok(RunnerLockGuard { _file: lock_file })
}

/// Build canonical `R004` reuse inputs for a check request and runner configuration.
pub fn build_reuse_inputs(
    tree_sha: &str,
    command: &str,
    config: &CheckRunnerConfig,
) -> Result<(CheckReuseInputs, String), CheckError> {
    let working_dir_rel = normalize_working_dir_rel(&config.working_dir_rel)?;
    let program_version = match &config.program_version_override {
        Some(v) if !v.trim().is_empty() => v.trim().to_owned(),
        _ => probe_program_version(command),
    };
    let inputs = CheckReuseInputs {
        tree: tree_sha.trim().to_owned(),
        command: command.trim().to_owned(),
        working_dir_rel,
        os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        program_version,
        setup_commands: config.setup_commands.clone(),
        check_env: config.check_env.clone(),
    };
    inputs
        .validate()
        .map_err(|reason| CheckError::InvalidInput(reason.to_owned()))?;
    let key = inputs
        .reuse_key()
        .map_err(|err| CheckError::Core(err.to_string()))?;
    Ok((inputs, key))
}

/// Probe the version string of an allowlisted bare toolchain executable (`F003`).
///
/// Project scripts (`./scripts/check`), path-qualified commands, and unrecognized executables
/// are never spawned outside the isolated clean copy and always return `"unknown"`.
/// Probing uses scrubbed environment, null stdin, bounded output, and a 5-second hard timeout.
#[must_use]
pub fn probe_program_version(command: &str) -> String {
    let Some(program) = command.split_whitespace().next() else {
        return "unknown".to_owned();
    };
    let trimmed = program.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !PROBED_TOOLCHAIN_ALLOWLIST.contains(&trimmed)
    {
        return "unknown".to_owned();
    }
    let version_cmd = if trimmed == "go" {
        "go version".to_owned()
    } else {
        format!("{trimmed} --version")
    };
    let spec = CommandSpec {
        command: version_cmd,
        cwd: std::env::temp_dir(),
        timeout: Duration::from_secs(5),
        max_output_bytes: 4096,
    };
    let Ok(exec) = LocalCommandRunner.run_with_env_overrides(&spec, &[], &[]) else {
        return "unknown".to_owned();
    };
    if exec.timed_out || exec.exit_code != 0 {
        return "unknown".to_owned();
    }
    let combined = if !exec.stdout.is_empty() {
        String::from_utf8_lossy(&exec.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&exec.stderr).into_owned()
    };
    let first_line = combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("unknown");
    let capped: String = first_line.chars().take(128).collect();
    if capped.is_empty() {
        "unknown".to_owned()
    } else {
        capped
    }
}

/// Enqueue a check for `req.task_id`.
///
/// Per `T002`, any older `Queued` pending check for the same task is automatically marked
/// `Superseded` by the store projection, while queued checks for other tasks remain untouched.
pub fn enqueue_check(store: &Store, req: &CheckRequest, fresh: bool) -> Result<String, CheckError> {
    require_not_closing_check("checks:enqueue")?;
    validate_request(req)?;
    let check_id = next_id("chk", &req.task_id, &req.commit_sha);
    let data = CheckQueuedData {
        check_id: check_id.clone(),
        task_id: req.task_id.clone(),
        claim_id: req.claim_id.clone(),
        commands: vec![req.command.trim().to_owned()],
        commit_sha: req.commit_sha.trim().to_owned(),
        tree_sha: req.tree_sha.trim().to_owned(),
        status: PendingCheckStatus::Queued,
        worker_attempts: 0,
        worker_pid: None,
        fresh,
    };
    store.record_check_queued(data, req.actor.clone(), req.now)?;
    Ok(check_id)
}

/// Validate runner configuration (`working_dir_rel` and `check_env`) fail-closed before
/// acquiring locks or mutating any `pending_checks` rows (`F001`).
pub fn validate_runner_config(config: &CheckRunnerConfig) -> Result<(), CheckError> {
    let _ = normalize_working_dir_rel(&config.working_dir_rel)?;
    for key in config.check_env.keys() {
        validate_check_env_key(key)
            .map_err(|reason| CheckError::InvalidInput(reason.to_owned()))?;
    }
    Ok(())
}

/// Executed (or reused) check result prepared in memory before atomic persistence (`T103`).
#[derive(Debug, Clone)]
pub struct PreparedCheckResult {
    pub completed: CheckCompletedData,
    pub reused: bool,
    pub judgment: Option<CheckJudgment>,
}

/// Run (or reuse) a single check against an exact committed `(commit_sha, tree_sha)` under
/// `runner.lock` WITHOUT writing to the store yet, so `submit` can commit all passing proofs and
/// `done` in one atomic transaction (`T103`).
pub fn execute_check_for_commit_no_record(
    store: &Store,
    req: &CheckRequest,
    config: &CheckRunnerConfig,
    pending_check_id: Option<String>,
    wipe_clean_copy: bool,
) -> Result<PreparedCheckResult, CheckError> {
    validate_request(req)?;
    validate_runner_config(config)?;
    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let _lock = acquire_runner_lock(&paths)?;
    execute_check_locked_no_record(
        store,
        &paths,
        req,
        config,
        pending_check_id,
        wipe_clean_copy,
    )
}

/// Run (or reuse) a single check against an arbitrary Git `tree_sha` (such as an uncommitted
/// working-folder snapshot for `--check-only`) in the isolated clean copy WITHOUT mutating any
/// Git refs/index or recording any task state transition (`T103`, `R005`).
#[allow(clippy::too_many_arguments)]
pub fn execute_check_for_tree_no_record(
    store: &Store,
    task_id: &TaskId,
    claim_id: Option<ClaimId>,
    command: &str,
    tree_sha: &str,
    head_commit: Option<&str>,
    source_repo_dir: &Path,
    config: &CheckRunnerConfig,
    actor: ActorId,
    now: Timestamp,
    wipe_clean_copy: bool,
) -> Result<PreparedCheckResult, CheckError> {
    if command.trim().is_empty() {
        return Err(CheckError::InvalidInput(
            "command must be non-empty".to_owned(),
        ));
    }
    if !is_valid_git_oid(tree_sha) {
        return Err(CheckError::InvalidInput(
            "tree_sha must be a valid 40- or 64-hex Git OID".to_owned(),
        ));
    }
    validate_runner_config(config)?;

    // Create an ephemeral dangling commit pointing to `tree_sha` without touching HEAD,
    // branches, or `.git/index`, so `prepare_clean_copy` can fetch the exact tree cleanly.
    let commit_env = [
        ("GIT_AUTHOR_NAME", "Anvil Check"),
        ("GIT_AUTHOR_EMAIL", "anvil@example.test"),
        ("GIT_COMMITTER_NAME", "Anvil Check"),
        ("GIT_COMMITTER_EMAIL", "anvil@example.test"),
    ];
    let ephemeral_commit = run_git(
        source_repo_dir,
        &[
            "commit-tree",
            tree_sha.trim(),
            "-m",
            "anvil check-only snapshot",
        ],
        &commit_env,
    )?
    .trim()
    .to_owned();

    let req = CheckRequest {
        task_id: task_id.clone(),
        claim_id,
        command: command.trim().to_owned(),
        commit_sha: ephemeral_commit,
        tree_sha: tree_sha.trim().to_owned(),
        source_repo_dir: source_repo_dir.to_path_buf(),
        actor,
        now,
    };
    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let _lock = acquire_runner_lock(&paths)?;
    let mut prepared =
        execute_check_locked_no_record(store, &paths, &req, config, None, wipe_clean_copy)?;
    // Preserve the actual HEAD commit (if any) rather than the ephemeral dangling commit OID.
    prepared.completed.commit_sha = head_commit.map(ToOwned::to_owned);
    Ok(prepared)
}

pub(crate) fn execute_check_locked_no_record(
    store: &Store,
    paths: &RunnerPaths,
    req: &CheckRequest,
    config: &CheckRunnerConfig,
    pending_check_id: Option<String>,
    wipe_clean_copy: bool,
) -> Result<PreparedCheckResult, CheckError> {
    validate_request(req)?;
    let (reuse_inputs, reuse_key) = build_reuse_inputs(&req.tree_sha, &req.command, config)?;

    if !config.fresh
        && let Some(existing) = store.find_reusable_pass(&reuse_key)?
    {
        let result_id = next_id("chkres", &req.task_id, &req.commit_sha);
        let completed = CheckCompletedData {
            result_id,
            check_id: pending_check_id,
            task_id: req.task_id.clone(),
            claim_id: req.claim_id.clone(),
            commit_sha: Some(req.commit_sha.trim().to_owned()),
            reuse_inputs,
            reuse_key,
            outcome: existing.outcome,
            exit_code: existing.exit_code,
            attempt_count: existing.attempt_count,
            test_count: existing.test_count,
            output_extract: existing.output_extract,
            next_step: existing.next_step,
            reused_from_result_id: Some(existing.result_id),
            duration_ms: 0,
            host_id: config.host.host_id.clone(),
            os: config.host.os.clone(),
            arch: config.host.arch.clone(),
        };
        return Ok(PreparedCheckResult {
            completed,
            reused: true,
            judgment: None,
        });
    }

    let _ = enforce_build_dir_limit(&paths.build_dir, config.max_build_dir_bytes)?;
    ensure_not_symlink(&paths.build_dir)
        .map_err(|err| CheckError::Io(format!("build_dir {}: {err}", paths.build_dir.display())))?;
    if !paths.build_dir.exists() {
        create_private_dir(&paths.build_dir).map_err(|err| {
            CheckError::Io(format!("create {}: {err}", paths.build_dir.display()))
        })?;
    }

    let _ = prepare_clean_copy(paths, req, config, wipe_clean_copy)?;

    let exec_dir = if reuse_inputs.working_dir_rel == "." {
        paths.clean_copy_dir.clone()
    } else {
        paths.clean_copy_dir.join(&reuse_inputs.working_dir_rel)
    };
    if !exec_dir.is_dir() {
        return Err(CheckError::InvalidInput(format!(
            "working directory `{}` does not exist in committed tree",
            reuse_inputs.working_dir_rel
        )));
    }
    let canonical_clean_copy = fs::canonicalize(&paths.clean_copy_dir).map_err(|err| {
        CheckError::Io(format!(
            "canonicalize clean copy {}: {err}",
            paths.clean_copy_dir.display()
        ))
    })?;
    let canonical_exec_dir = fs::canonicalize(&exec_dir).map_err(|err| {
        CheckError::Io(format!(
            "canonicalize working directory {}: {err}",
            exec_dir.display()
        ))
    })?;
    if !canonical_exec_dir.starts_with(&canonical_clean_copy) {
        return Err(CheckError::InvalidInput(format!(
            "working directory `{}` escapes the isolated clean copy",
            reuse_inputs.working_dir_rel
        )));
    }

    let runner = LocalCommandRunner;
    let spec = CommandSpec {
        command: req.command.trim().to_owned(),
        cwd: canonical_exec_dir,
        timeout: Duration::from_secs(config.timeout_secs.max(1)),
        max_output_bytes: config.max_output_bytes,
    };
    let overrides = build_env_overrides(&paths.build_dir, &req.source_repo_dir, &config.check_env);
    let remove_keys = ["CARGO_TARGET_DIR"];

    let start = std::time::Instant::now();
    let judgment = judge_with_retry(&spec.command, || {
        runner.run_with_env_overrides(&spec, &overrides, &remove_keys)
    });
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let _ = enforce_build_dir_limit(&paths.build_dir, config.max_build_dir_bytes)?;

    let result_id = next_id("chkres", &req.task_id, &req.commit_sha);
    let completed = CheckCompletedData {
        result_id,
        check_id: pending_check_id,
        task_id: req.task_id.clone(),
        claim_id: req.claim_id.clone(),
        commit_sha: Some(req.commit_sha.trim().to_owned()),
        reuse_inputs,
        reuse_key,
        outcome: judgment.outcome,
        exit_code: judgment.exit_code,
        attempt_count: judgment.attempt_count,
        test_count: judgment.test_count,
        output_extract: judgment.extract.clone(),
        next_step: judgment.next_step.clone(),
        reused_from_result_id: None,
        duration_ms,
        host_id: config.host.host_id.clone(),
        os: config.host.os.clone(),
        arch: config.host.arch.clone(),
    };
    Ok(PreparedCheckResult {
        completed,
        reused: false,
        judgment: Some(judgment),
    })
}

/// Run (or reuse) a single check serialized per project under `<state_dir>/check-runner/runner.lock`.
pub fn run_check(
    store: &Store,
    req: &CheckRequest,
    config: &CheckRunnerConfig,
) -> Result<CheckRunOutcome, CheckError> {
    require_not_closing_check("checks:run")?;
    validate_request(req)?;
    validate_runner_config(config)?;
    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let outcome = {
        let _lock = acquire_runner_lock(&paths)?;
        run_check_locked(store, &paths, req, config, None, config.fresh)?
    };
    if config.pr_status {
        let updates: Vec<PrStatusUpdate> =
            pr_status_seq_for_unlinked_outcome(&outcome, &req.task_id, &req.commit_sha)
                .map(|seq| {
                    vec![(
                        req.task_id.clone(),
                        req.commit_sha.clone(),
                        outcome.result.outcome.is_reusable_pass(),
                        1,
                        Some(seq),
                    )]
                })
                .unwrap_or_default();
        publish_pr_status_and_flush(store, &req.source_repo_dir, config, &updates, req.now);
    }
    Ok(outcome)
}

/// Drain all currently `Queued` pending checks in FIFO order, one at a time per project.
///
/// Acquires `runner.lock` before reading/transitioning rows so concurrent callers cannot double-run
/// or strand a pending check in `Running` (`F008`).
pub fn drain_queued_checks(
    store: &Store,
    source_repo_dir: &Path,
    config: &CheckRunnerConfig,
    actor: &ActorId,
    now: Timestamp,
) -> Result<Vec<CheckRunOutcome>, CheckError> {
    require_not_closing_check("checks:drain")?;
    // Validate runner configuration before acquiring locks or transitioning any row to `Running`.
    validate_runner_config(config)?;
    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let _lock = acquire_runner_lock(&paths)?;

    let pending = store.list_pending_checks(None)?;
    let mut queued: Vec<PendingCheckView> = pending
        .into_iter()
        .filter(|row| row.status == PendingCheckStatus::Queued)
        .collect();
    queued.sort_by(|a, b| {
        a.queued_at
            .cmp(&b.queued_at)
            .then(a.check_id.cmp(&b.check_id))
    });

    let mut outcomes = Vec::new();
    let mut pr_updates: Vec<PrStatusUpdate> = Vec::new();
    for row in queued {
        // Re-verify still queued under lock.
        let fresh_rows = store.list_pending_checks(Some(&row.task_id))?;
        let Some(current) = fresh_rows.into_iter().find(|r| r.check_id == row.check_id) else {
            continue;
        };
        if current.status != PendingCheckStatus::Queued || current.commands.is_empty() {
            continue;
        }

        // Transition to Running with current PID and incremented attempt count.
        let next_attempts = current.worker_attempts.saturating_add(1);
        let running_data = CheckQueuedData {
            check_id: current.check_id.clone(),
            task_id: current.task_id.clone(),
            claim_id: current.claim_id.clone(),
            commands: current.commands.clone(),
            commit_sha: current.commit_sha.clone(),
            tree_sha: current.tree_sha.clone(),
            status: PendingCheckStatus::Running,
            worker_attempts: next_attempts,
            worker_pid: Some(std::process::id()),
            fresh: current.fresh,
        };
        match store.record_check_queued(running_data, actor.clone(), now) {
            Ok(_) => {}
            Err(anvil_store::StoreError::Transition(_)) => continue,
            Err(err) => return Err(err.into()),
        }

        if let Some((outcome, executed_count)) = run_pending_row_or_record_could_not_run(
            store,
            &paths,
            &current,
            next_attempts,
            source_repo_dir,
            config,
            actor,
            now,
        )? {
            let persisted_seq = if outcome.reused {
                crate::pr_status::latest_persisted_seq_for_task_commit(
                    store,
                    &current.task_id,
                    &current.commit_sha,
                )
            } else {
                Some(outcome.result.event_seq)
            };
            pr_updates.push((
                current.task_id.clone(),
                current.commit_sha.clone(),
                outcome.result.outcome.is_reusable_pass(),
                executed_count,
                persisted_seq,
            ));
            outcomes.push(outcome);
        }
    }
    drop(_lock);
    if config.pr_status {
        publish_pr_status_and_flush(store, source_repo_dir, config, &pr_updates, now);
    }

    Ok(outcomes)
}

/// Inspect `Running` pending checks for dead worker PIDs and apply `R014` recovery.
pub fn recover_interrupted_checks(
    store: &Store,
    source_repo_dir: &Path,
    config: &CheckRunnerConfig,
    actor: &ActorId,
    now: Timestamp,
) -> Result<Vec<PendingCheckRecovery>, CheckError> {
    recover_interrupted_checks_with_liveness(
        store,
        source_repo_dir,
        config,
        actor,
        now,
        default_is_pid_alive,
    )
}

/// Inspect `Running` pending checks with an injectable PID-liveness predicate (for deterministic tests).
pub fn recover_interrupted_checks_with_liveness<F>(
    store: &Store,
    source_repo_dir: &Path,
    config: &CheckRunnerConfig,
    actor: &ActorId,
    now: Timestamp,
    is_pid_alive: F,
) -> Result<Vec<PendingCheckRecovery>, CheckError>
where
    F: Fn(u32) -> bool,
{
    require_not_closing_check("checks:recover")?;
    validate_runner_config(config)?;
    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let _lock = acquire_runner_lock(&paths)?;

    let pending = store.list_pending_checks(None)?;
    let mut running: Vec<PendingCheckView> = pending
        .into_iter()
        .filter(|row| row.status == PendingCheckStatus::Running)
        .collect();
    running.sort_by(|a, b| {
        a.queued_at
            .cmp(&b.queued_at)
            .then(a.check_id.cmp(&b.check_id))
    });

    let mut recoveries = Vec::new();
    let mut pr_updates: Vec<PrStatusUpdate> = Vec::new();
    for row in running {
        // Re-verify row state under lock.
        let latest = store
            .list_pending_checks(Some(&row.task_id))?
            .into_iter()
            .find(|r| r.check_id == row.check_id);
        let Some(row) = latest else {
            continue;
        };
        if row.status != PendingCheckStatus::Running || row.commands.is_empty() {
            continue;
        }
        let alive = row.worker_pid.is_some_and(&is_pid_alive);
        if alive {
            continue;
        }

        if row.worker_attempts < MAX_WORKER_ATTEMPTS {
            // First interruption: restart once on the same commit.
            let next_attempt = row.worker_attempts.saturating_add(1);
            let restart_data = CheckQueuedData {
                check_id: row.check_id.clone(),
                task_id: row.task_id.clone(),
                claim_id: row.claim_id.clone(),
                commands: row.commands.clone(),
                commit_sha: row.commit_sha.clone(),
                tree_sha: row.tree_sha.clone(),
                status: PendingCheckStatus::Running,
                worker_attempts: next_attempt,
                worker_pid: Some(std::process::id()),
                fresh: row.fresh,
            };
            match store.record_check_queued(restart_data, actor.clone(), now) {
                Ok(_) => {}
                Err(anvil_store::StoreError::Transition(_)) => continue,
                Err(err) => return Err(err.into()),
            }

            if let Some((outcome, executed_count)) = run_pending_row_or_record_could_not_run(
                store,
                &paths,
                &row,
                next_attempt,
                source_repo_dir,
                config,
                actor,
                now,
            )? {
                let persisted_seq = if outcome.reused {
                    crate::pr_status::latest_persisted_seq_for_task_commit(
                        store,
                        &row.task_id,
                        &row.commit_sha,
                    )
                } else {
                    Some(outcome.result.event_seq)
                };
                pr_updates.push((
                    row.task_id.clone(),
                    row.commit_sha.clone(),
                    outcome.result.outcome.is_reusable_pass(),
                    executed_count,
                    persisted_seq,
                ));
                recoveries.push(PendingCheckRecovery {
                    check_id: row.check_id,
                    task_id: row.task_id,
                    commit_sha: row.commit_sha,
                    action: RecoveryAction::Restarted(Box::new(outcome)),
                });
            }
        } else {
            // Second interruption on the same commit: mark Cancelled (preserved by projection)
            // and record CouldNotRun + submit --wait while keeping the task claimed.
            let cancel_data = CheckQueuedData {
                check_id: row.check_id.clone(),
                task_id: row.task_id.clone(),
                claim_id: row.claim_id.clone(),
                commands: row.commands.clone(),
                commit_sha: row.commit_sha.clone(),
                tree_sha: row.tree_sha.clone(),
                status: PendingCheckStatus::Cancelled,
                worker_attempts: row.worker_attempts,
                worker_pid: row.worker_pid,
                fresh: row.fresh,
            };
            store.record_check_queued(cancel_data, actor.clone(), now)?;

            let primary_command = row.commands.first().map(String::as_str).unwrap_or("check");
            let (reuse_inputs, reuse_key) =
                build_reuse_inputs(&row.tree_sha, primary_command, config)?;
            let result_id = next_id("chkres", &row.task_id, &row.commit_sha);
            let next_step = "anvil-rs submit --wait".to_owned();
            let completed = CheckCompletedData {
                result_id: result_id.clone(),
                check_id: Some(row.check_id.clone()),
                task_id: row.task_id.clone(),
                claim_id: row.claim_id.clone(),
                commit_sha: Some(row.commit_sha.clone()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::CouldNotRun,
                exit_code: None,
                attempt_count: row.worker_attempts,
                test_count: None,
                output_extract:
                    "Background check process stopped twice on this commit; work was not judged."
                        .to_owned(),
                next_step: Some(next_step.clone()),
                reused_from_result_id: None,
                duration_ms: 0,
                host_id: config.host.host_id.clone(),
                os: config.host.os.clone(),
                arch: config.host.arch.clone(),
            };
            store.record_check_completed(completed, actor.clone(), now)?;

            let task_still_claimed = store
                .get_task(&row.task_id)
                .map(|t| matches!(t.status, TaskStatus::Claimed | TaskStatus::InProgress))
                .unwrap_or(false);

            pr_updates.push((
                row.task_id.clone(),
                row.commit_sha.clone(),
                false,
                row.commands.len(),
                crate::pr_status::latest_persisted_seq_for_task_commit(
                    store,
                    &row.task_id,
                    &row.commit_sha,
                ),
            ));
            recoveries.push(PendingCheckRecovery {
                check_id: row.check_id,
                task_id: row.task_id,
                commit_sha: row.commit_sha,
                action: RecoveryAction::ExhaustedCouldNotRun {
                    result_id,
                    next_step,
                    task_still_claimed,
                },
            });
        }
    }
    drop(_lock);
    if config.pr_status {
        publish_pr_status_and_flush(store, source_repo_dir, config, &pr_updates, now);
    }

    Ok(recoveries)
}

/// Execute all commands in a pending check row in order under `runner.lock` (`F002`).
///
/// - On early non-passing command, transitions the pending row to `Completed` without emitting a
///   duplicate `check_results` row.
/// - On pre-execution error, records a `CouldNotRun` result; if the malformed row cannot even form
///   valid `CheckReuseInputs`, transitions the pending row to `Cancelled` so it is never stranded
///   in `Running` and subsequent queued tasks still run.
#[allow(clippy::too_many_arguments)]
fn run_pending_row_or_record_could_not_run(
    store: &Store,
    paths: &RunnerPaths,
    row: &PendingCheckView,
    worker_attempts: u32,
    source_repo_dir: &Path,
    config: &CheckRunnerConfig,
    actor: &ActorId,
    now: Timestamp,
) -> Result<Option<(CheckRunOutcome, usize)>, CheckError> {
    let mut row_cfg = config.clone();
    if row.fresh {
        row_cfg.fresh = true;
    }
    let total = row.commands.len();
    let mut last_outcome: Option<CheckRunOutcome> = None;
    let mut executed_count: usize = 0;

    for (idx, command) in row.commands.iter().enumerate() {
        let is_last = idx + 1 == total;
        let req = CheckRequest {
            task_id: row.task_id.clone(),
            claim_id: row.claim_id.clone(),
            command: command.clone(),
            commit_sha: row.commit_sha.clone(),
            tree_sha: row.tree_sha.clone(),
            source_repo_dir: source_repo_dir.to_path_buf(),
            actor: actor.clone(),
            now,
        };
        let link_id = if is_last {
            Some(row.check_id.clone())
        } else {
            None
        };
        let wipe_clean_copy = row_cfg.fresh && idx == 0;
        match run_check_locked(store, paths, &req, &row_cfg, link_id, wipe_clean_copy) {
            Ok(outcome) => {
                executed_count = executed_count.saturating_add(1);
                let passed = outcome.result.outcome.is_reusable_pass();
                if !passed && !is_last {
                    // `run_check_locked` already recorded the single `check_results` row; mark the
                    // pending row `Completed` without duplicating `check_results` (`F002`).
                    let completed_pending = CheckQueuedData {
                        check_id: row.check_id.clone(),
                        task_id: row.task_id.clone(),
                        claim_id: row.claim_id.clone(),
                        commands: row.commands.clone(),
                        commit_sha: row.commit_sha.clone(),
                        tree_sha: row.tree_sha.clone(),
                        status: PendingCheckStatus::Completed,
                        worker_attempts,
                        worker_pid: Some(std::process::id()),
                        fresh: row.fresh,
                    };
                    store.record_check_queued(completed_pending, actor.clone(), now)?;
                }
                last_outcome = Some(outcome);
                if !passed {
                    break;
                }
            }
            Err(err) => {
                executed_count = executed_count.saturating_add(1);
                let extract = redact_text(&format!(
                    "Check could not run before command execution: {err}"
                ));
                match record_pending_terminal_result(
                    store,
                    paths,
                    row,
                    command,
                    &row_cfg,
                    actor,
                    now,
                    CheckOutcomeKind::CouldNotRun,
                    extract,
                    Some("anvil-rs submit --wait".to_owned()),
                ) {
                    Ok(fallback) => return Ok(Some((fallback, executed_count))),
                    Err(CheckError::InvalidInput(_)) => {
                        // Malformed pending row cannot produce valid R004 reuse inputs: cancel it
                        // so it is never stranded in `Running` or blocking other tasks (`F002`).
                        let cancel_data = CheckQueuedData {
                            check_id: row.check_id.clone(),
                            task_id: row.task_id.clone(),
                            claim_id: row.claim_id.clone(),
                            commands: row.commands.clone(),
                            commit_sha: row.commit_sha.clone(),
                            tree_sha: row.tree_sha.clone(),
                            status: PendingCheckStatus::Cancelled,
                            worker_attempts,
                            worker_pid: Some(std::process::id()),
                            fresh: row.fresh,
                        };
                        store.record_check_queued(cancel_data, actor.clone(), now)?;
                        return Ok(None);
                    }
                    Err(other) => return Err(other),
                }
            }
        }
    }

    Ok(last_outcome.map(|o| (o, executed_count)))
}

#[allow(clippy::too_many_arguments)]
fn record_pending_terminal_result(
    store: &Store,
    paths: &RunnerPaths,
    row: &PendingCheckView,
    command: &str,
    config: &CheckRunnerConfig,
    actor: &ActorId,
    now: Timestamp,
    outcome: CheckOutcomeKind,
    output_extract: String,
    next_step: Option<String>,
) -> Result<CheckRunOutcome, CheckError> {
    let (reuse_inputs, reuse_key) = build_reuse_inputs(&row.tree_sha, command, config)?;
    let result_id = next_id("chkres", &row.task_id, &row.commit_sha);
    let completed = CheckCompletedData {
        result_id: result_id.clone(),
        check_id: Some(row.check_id.clone()),
        task_id: row.task_id.clone(),
        claim_id: row.claim_id.clone(),
        commit_sha: Some(row.commit_sha.clone()),
        reuse_inputs,
        reuse_key,
        outcome,
        exit_code: None,
        attempt_count: 1,
        test_count: None,
        output_extract,
        next_step,
        reused_from_result_id: None,
        duration_ms: 0,
        host_id: config.host.host_id.clone(),
        os: config.host.os.clone(),
        arch: config.host.arch.clone(),
    };
    store.record_check_completed(completed, actor.clone(), now)?;
    let stored = store
        .list_check_results(Some(&row.task_id))?
        .into_iter()
        .find(|r| r.result_id == result_id)
        .ok_or_else(|| {
            CheckError::Io(format!(
                "recorded check result `{result_id}` missing from projection"
            ))
        })?;
    Ok(CheckRunOutcome {
        result: stored,
        reused: false,
        judgment: None,
        setup_ran: false,
        build_dir_cleared: false,
        clean_copy_dir: paths.clean_copy_dir.clone(),
        build_dir: paths.build_dir.clone(),
    })
}

/// Check results are in event order. A result with no commit cannot replace a known head.
pub(crate) fn latest_passing_commit(results: Vec<CheckResultView>) -> Option<String> {
    results
        .into_iter()
        .rev()
        .filter(|result| result.outcome.is_reusable_pass())
        .find_map(|result| result.commit_sha)
}

/// Check whether an OS process with `pid` is currently alive (`F010`).
///
/// On Linux, inspects `/proc/{pid}/stat` and treats zombie processes (`'Z'`) as dead.
#[must_use]
pub fn default_is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        // Format: `<pid> (<comm>) <state> ...`; parse state after the LAST `')'`.
        let Some(rparen) = stat.rfind(')') else {
            return false;
        };
        let state = stat[rparen + 1..].trim_start().chars().next();
        !matches!(state, None | Some('Z' | 'X' | 'x'))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        Command::new("tasklist")
            .args(["/FO", "CSV", "/NH", "/FI", &filter])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())
            .is_some_and(|out| {
                let text = String::from_utf8_lossy(&out.stdout);
                let needle = format!("\"{pid}\"");
                text.lines().any(|line| line.contains(&needle))
            })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// Spawn a detached background worker, returning its PID immediately.
///
/// On Windows, captured pipes must not be inherited by the long-lived worker, so `win-custody`
/// launches it without inheriting handles. The PID is read before resuming the suspended child.
#[cfg(windows)]
pub(crate) fn spawn_detached_worker(command: &mut win_custody::Launch<'_>) -> io::Result<u32> {
    let child = command.spawn_suspended()?;
    let pid = child.pid();
    child.resume()?;
    Ok(pid)
}

/// Spawn a detached background worker, returning its PID immediately and reaping it in a
/// lightweight thread so long-lived MCP servers do not leak `<defunct>` zombies while
/// short-lived CLI processes still exit immediately (`F10`).
#[cfg(not(windows))]
pub(crate) fn spawn_detached_worker(command: &mut Command) -> io::Result<u32> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    let pid = child.id();
    std::thread::spawn(move || {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "detached reaper thread only prevents zombie processes; worker outcome is recorded in store"
        )]
        let _ = child.wait();
    });
    Ok(pid)
}

/// Measure the total size in bytes of all regular files under `dir`.
pub fn directory_size_bytes(dir: &Path) -> Result<u64, CheckError> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut total: u64 = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = fs::read_dir(&current)
            .map_err(|err| CheckError::Io(format!("read_dir {}: {err}", current.display())))?;
        for entry in entries {
            let entry = entry.map_err(|err| CheckError::Io(err.to_string()))?;
            let meta = fs::symlink_metadata(entry.path())
                .map_err(|err| CheckError::Io(err.to_string()))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn run_check_locked(
    store: &Store,
    paths: &RunnerPaths,
    req: &CheckRequest,
    config: &CheckRunnerConfig,
    pending_check_id: Option<String>,
    wipe_clean_copy: bool,
) -> Result<CheckRunOutcome, CheckError> {
    validate_request(req)?;
    let (reuse_inputs, reuse_key) = build_reuse_inputs(&req.tree_sha, &req.command, config)?;

    // R004 reuse fast path (skipped when --fresh is requested).
    if !config.fresh
        && let Some(existing) = store.find_reusable_pass(&reuse_key)?
    {
        if let Some(ref pid) = pending_check_id {
            let result_id = next_id("chkres", &req.task_id, &req.commit_sha);
            let completed = CheckCompletedData {
                result_id,
                check_id: Some(pid.clone()),
                task_id: req.task_id.clone(),
                claim_id: req.claim_id.clone(),
                commit_sha: Some(req.commit_sha.clone()),
                reuse_inputs,
                reuse_key,
                outcome: existing.outcome,
                exit_code: existing.exit_code,
                attempt_count: existing.attempt_count,
                test_count: existing.test_count,
                output_extract: existing.output_extract.clone(),
                next_step: existing.next_step.clone(),
                reused_from_result_id: Some(existing.result_id.clone()),
                duration_ms: 0,
                host_id: config.host.host_id.clone(),
                os: config.host.os.clone(),
                arch: config.host.arch.clone(),
            };
            store.record_check_completed(completed, req.actor.clone(), req.now)?;
        }
        return Ok(CheckRunOutcome {
            result: existing,
            reused: true,
            judgment: None,
            setup_ran: false,
            build_dir_cleared: false,
            clean_copy_dir: paths.clean_copy_dir.clone(),
            build_dir: paths.build_dir.clone(),
        });
    }

    // Enforce build-dir size limit before running (rejecting symlinks).
    let mut build_dir_cleared =
        enforce_build_dir_limit(&paths.build_dir, config.max_build_dir_bytes)?;
    ensure_not_symlink(&paths.build_dir)
        .map_err(|err| CheckError::Io(format!("build_dir {}: {err}", paths.build_dir.display())))?;
    if !paths.build_dir.exists() {
        create_private_dir(&paths.build_dir).map_err(|err| {
            CheckError::Io(format!("create {}: {err}", paths.build_dir.display()))
        })?;
    }

    // Materialize exact committed tree into the single isolated clean copy.
    let setup_ran = prepare_clean_copy(paths, req, config, wipe_clean_copy)?;

    // Resolve and canonically contain `working_dir_rel` inside `clean_copy_dir` (blocks tracked symlinks).
    let exec_dir = if reuse_inputs.working_dir_rel == "." {
        paths.clean_copy_dir.clone()
    } else {
        paths.clean_copy_dir.join(&reuse_inputs.working_dir_rel)
    };
    if !exec_dir.is_dir() {
        return Err(CheckError::InvalidInput(format!(
            "working directory `{}` does not exist in committed tree",
            reuse_inputs.working_dir_rel
        )));
    }
    let canonical_clean_copy = fs::canonicalize(&paths.clean_copy_dir).map_err(|err| {
        CheckError::Io(format!(
            "canonicalize clean copy {}: {err}",
            paths.clean_copy_dir.display()
        ))
    })?;
    let canonical_exec_dir = fs::canonicalize(&exec_dir).map_err(|err| {
        CheckError::Io(format!(
            "canonicalize working directory {}: {err}",
            exec_dir.display()
        ))
    })?;
    if !canonical_exec_dir.starts_with(&canonical_clean_copy) {
        return Err(CheckError::InvalidInput(format!(
            "working directory `{}` escapes the isolated clean copy",
            reuse_inputs.working_dir_rel
        )));
    }

    let runner = LocalCommandRunner;
    let spec = CommandSpec {
        command: req.command.trim().to_owned(),
        cwd: canonical_exec_dir,
        timeout: Duration::from_secs(config.timeout_secs.max(1)),
        max_output_bytes: config.max_output_bytes,
    };
    let overrides = build_env_overrides(&paths.build_dir, &req.source_repo_dir, &config.check_env);
    let remove_keys = ["CARGO_TARGET_DIR"];

    let start = std::time::Instant::now();
    let judgment = judge_with_retry(&spec.command, || {
        runner.run_with_env_overrides(&spec, &overrides, &remove_keys)
    });
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let result_id = next_id("chkres", &req.task_id, &req.commit_sha);
    let completed = CheckCompletedData {
        result_id: result_id.clone(),
        check_id: pending_check_id,
        task_id: req.task_id.clone(),
        claim_id: req.claim_id.clone(),
        commit_sha: Some(req.commit_sha.trim().to_owned()),
        reuse_inputs: reuse_inputs.clone(),
        reuse_key: reuse_key.clone(),
        outcome: judgment.outcome,
        exit_code: judgment.exit_code,
        attempt_count: judgment.attempt_count,
        test_count: judgment.test_count,
        output_extract: judgment.extract.clone(),
        next_step: judgment.next_step.clone(),
        reused_from_result_id: None,
        duration_ms,
        host_id: config.host.host_id.clone(),
        os: config.host.os.clone(),
        arch: config.host.arch.clone(),
    };
    store.record_check_completed(completed, req.actor.clone(), req.now)?;

    // Also enforce build-dir limit post-run if the check itself pushed it over the cap.
    if enforce_build_dir_limit(&paths.build_dir, config.max_build_dir_bytes)? {
        build_dir_cleared = true;
    }

    let stored = store
        .list_check_results(Some(&req.task_id))?
        .into_iter()
        .find(|r| r.result_id == result_id)
        .ok_or_else(|| {
            CheckError::Io(format!(
                "recorded check result `{result_id}` missing from projection"
            ))
        })?;

    Ok(CheckRunOutcome {
        result: stored,
        reused: false,
        judgment: Some(judgment),
        setup_ran,
        build_dir_cleared,
        clean_copy_dir: paths.clean_copy_dir.clone(),
        build_dir: paths.build_dir.clone(),
    })
}

fn prepare_clean_copy(
    paths: &RunnerPaths,
    req: &CheckRequest,
    config: &CheckRunnerConfig,
    wipe_clean_copy: bool,
) -> Result<bool, CheckError> {
    ensure_not_symlink(&paths.clean_copy_dir).map_err(|err| {
        CheckError::Io(format!(
            "clean_copy_dir {}: {err}",
            paths.clean_copy_dir.display()
        ))
    })?;
    ensure_not_symlink(&paths.setup_hash_path).map_err(|err| {
        CheckError::Io(format!(
            "setup_hash_path {}: {err}",
            paths.setup_hash_path.display()
        ))
    })?;

    if wipe_clean_copy && paths.clean_copy_dir.exists() {
        fs::remove_dir_all(&paths.clean_copy_dir).map_err(|err| {
            CheckError::Io(format!(
                "remove clean copy {} for --fresh: {err}",
                paths.clean_copy_dir.display()
            ))
        })?;
        #[allow(
            clippy::let_underscore_must_use,
            reason = "setup hash file may already be absent when wiping clean copy for --fresh"
        )]
        let _ = fs::remove_file(&paths.setup_hash_path);
    }

    let created_fresh = !paths.clean_copy_dir.join(".git").exists();
    if created_fresh {
        if !paths.clean_copy_dir.exists() {
            create_private_dir(&paths.clean_copy_dir).map_err(|err| {
                CheckError::Io(format!(
                    "create clean copy {}: {err}",
                    paths.clean_copy_dir.display()
                ))
            })?;
        }
        run_git(&paths.clean_copy_dir, &["init", "-q"], &[])?;
    }

    // Fetch exact commit from source_repo_dir (allowing non-tip SHA fetches under default Git config)
    // using `--` before `<source_str>` to prevent option injection (F004).
    let source_str = req.source_repo_dir.to_string_lossy().into_owned();
    let fetch_env = [
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "uploadpack.allowAnySHA1InWant"),
        ("GIT_CONFIG_VALUE_0", "true"),
    ];
    run_git(
        &paths.clean_copy_dir,
        &[
            "fetch",
            "--no-tags",
            "--force",
            "--",
            &source_str,
            req.commit_sha.trim(),
        ],
        &fetch_env,
    )?;
    run_git(
        &paths.clean_copy_dir,
        &["checkout", "--force", "--detach", "FETCH_HEAD"],
        &[],
    )?;
    // Remove untracked non-ignored files while preserving ignored setup products (e.g. node_modules).
    run_git(&paths.clean_copy_dir, &["clean", "-fd"], &[])?;

    // Verify materialized tree matches requested tree_sha.
    let actual_tree = run_git(&paths.clean_copy_dir, &["rev-parse", "HEAD^{tree}"], &[])?;
    if actual_tree.trim() != req.tree_sha.trim() {
        return Err(CheckError::Git(format!(
            "clean copy tree `{}` did not match expected `{}`",
            actual_tree.trim(),
            req.tree_sha.trim()
        )));
    }

    // Run worktree_setup_commands on creation and whenever lockfiles or setup commands change.
    if config.setup_commands.is_empty() {
        return Ok(false);
    }

    let fingerprint = compute_setup_fingerprint(&paths.clean_copy_dir, &config.setup_commands)?;
    let previous = fs::read_to_string(&paths.setup_hash_path).ok();
    let needs_setup =
        created_fresh || previous.as_deref().map(str::trim) != Some(fingerprint.as_str());
    if !needs_setup {
        return Ok(false);
    }

    let runner = LocalCommandRunner;
    let overrides = build_env_overrides(&paths.build_dir, &req.source_repo_dir, &config.check_env);
    let remove_keys = ["CARGO_TARGET_DIR"];
    for cmd in &config.setup_commands {
        let spec = CommandSpec {
            command: cmd.clone(),
            cwd: paths.clean_copy_dir.clone(),
            timeout: Duration::from_secs(config.timeout_secs.max(1)),
            max_output_bytes: config.max_output_bytes,
        };
        let exec = runner
            .run_with_env_overrides(&spec, &overrides, &remove_keys)
            .map_err(|err| CheckError::Io(format!("setup command `{cmd}` failed: {err}")))?;
        if exec.exit_code != 0 || exec.timed_out {
            return Err(CheckError::Io(format!(
                "setup command `{cmd}` exited with code {} (timed_out={})",
                exec.exit_code, exec.timed_out
            )));
        }
    }

    write_private_nofollow_file(&paths.setup_hash_path, fingerprint.as_bytes()).map_err(|err| {
        CheckError::Io(format!(
            "write setup hash {}: {err}",
            paths.setup_hash_path.display()
        ))
    })?;
    Ok(true)
}

fn compute_setup_fingerprint(
    clean_copy_dir: &Path,
    setup_commands: &[String],
) -> Result<String, CheckError> {
    let mut material = Vec::new();
    for cmd in setup_commands {
        material.extend_from_slice(b"cmd:");
        material.extend_from_slice(cmd.as_bytes());
        material.push(0);
    }
    for name in LOCKFILE_NAMES {
        let path = clean_copy_dir.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(CheckError::Io(format!(
                    "stat lockfile {}: {err}",
                    path.display()
                )));
            }
        };
        // Never follow symlinks outside `clean_copy_dir` (`F005`).
        if meta.file_type().is_symlink() {
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(CheckError::Io(format!(
                "lockfile {} is not a regular file",
                path.display()
            )));
        }
        let file = File::open(&path)
            .map_err(|err| CheckError::Io(format!("open lockfile {}: {err}", path.display())))?;
        let mut bounded = file.take(MAX_LOCKFILE_FINGERPRINT_BYTES);
        let mut buf = [0u8; 8192];
        material.extend_from_slice(b"lock:");
        material.extend_from_slice(name.as_bytes());
        material.push(0);
        loop {
            let n = bounded.read(&mut buf).map_err(|err| {
                CheckError::Io(format!("read lockfile {}: {err}", path.display()))
            })?;
            if n == 0 {
                break;
            }
            let chunk_digest = sha256_hex(&buf[..n]);
            material.extend_from_slice(chunk_digest.as_bytes());
        }
        material.push(0);
    }
    Ok(sha256_hex(&material))
}

fn enforce_build_dir_limit(build_dir: &Path, max_bytes: u64) -> Result<bool, CheckError> {
    ensure_not_symlink(build_dir)
        .map_err(|err| CheckError::Io(format!("build_dir {}: {err}", build_dir.display())))?;
    if !build_dir.exists() {
        return Ok(false);
    }
    let size = directory_size_bytes(build_dir)?;
    if size <= max_bytes {
        return Ok(false);
    }
    fs::remove_dir_all(build_dir).map_err(|err| {
        CheckError::Io(format!(
            "clear oversized build dir {}: {err}",
            build_dir.display()
        ))
    })?;
    create_private_dir(build_dir).map_err(|err| {
        CheckError::Io(format!("recreate build dir {}: {err}", build_dir.display()))
    })?;
    Ok(true)
}

fn build_env_overrides(
    build_dir: &Path,
    source_repo_dir: &Path,
    check_env: &BTreeMap<String, String>,
) -> Vec<(OsString, OsString)> {
    // Apply user check_env FIRST, then enforce reserved isolation variables last (F009).
    let mut overrides = Vec::with_capacity(check_env.len() + 2);
    for (k, v) in check_env {
        overrides.push((OsString::from(k), OsString::from(v)));
    }
    overrides.push((
        OsString::from("CARGO_TARGET_DIR"),
        build_dir.as_os_str().to_os_string(),
    ));
    overrides.push((
        OsString::from("ANVIL_MAIN_REPO_DIR"),
        source_repo_dir.as_os_str().to_os_string(),
    ));
    overrides
}

fn run_git(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Result<String, CheckError> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .map_err(|err| CheckError::Git(format!("spawn git {:?}: {err}", args)))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CheckError::Git(format!(
            "git {:?} failed (exit {:?}): {}",
            args,
            output.status.code(),
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Request to execute all approved verification checks for a task strictly from
/// its stored approved PRD revision (`R004`, `T104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedChecksRequest {
    /// Target task ID.
    pub task_id: TaskId,
    /// Optional active claim ID associated with the checks.
    pub claim_id: Option<ClaimId>,
    /// Exact Git commit SHA to materialize in the clean copy.
    pub commit_sha: String,
    /// Exact Git tree SHA of `commit_sha`.
    pub tree_sha: String,
    /// Path to the local Git repository containing `commit_sha`.
    pub source_repo_dir: PathBuf,
    /// Actor recording the check events.
    pub actor: ActorId,
    /// Timestamp for recorded events.
    pub now: Timestamp,
}

fn resolve_approved_commands_for_task(
    task: &TaskView,
    approved: &ApprovedPrdRevision,
) -> Vec<String> {
    // Prefer non-empty persisted `verification_contract.required_commands` (which preserves
    // `add_task_check`, `replace_task_check`, and `revise_task` mutations) while falling back
    // to the approved PRD's parsed task commands when the contract list is empty (`F005`).
    if !task.verification_contract.required_commands.is_empty() {
        return task.verification_contract.required_commands.clone();
    }
    approved
        .parsed
        .tasks
        .iter()
        .find(|t| t.id.as_str() == task.task_id.bare_part())
        .map(|t| t.verification_commands.clone())
        .unwrap_or_default()
}

/// Resolve verification commands for `task_id` strictly from the stored approved PRD
/// snapshot (`prds.approved_markdown`), never from any editable file on disk (`R004`, `T104`).
///
/// Unplanned tasks (with no owning PRD) return their frozen `verification_contract.required_commands`.
/// If the approved PRD record is missing or unreadable, fails closed without loading any fallback file.
pub fn resolve_approved_check_commands(
    store: &Store,
    task_id: &TaskId,
) -> Result<Vec<String>, CheckError> {
    let task = store.get_task(task_id)?;
    if task.unplanned {
        return Ok(task.verification_contract.required_commands);
    }
    let approved = store.load_approved_prd(&task.prd_id)?;
    Ok(resolve_approved_commands_for_task(&task, &approved))
}

/// Read-only equivalent of [`resolve_approved_check_commands`] (`R004`, `T104`).
pub fn resolve_approved_check_commands_readonly(
    store: &ReadOnlyStore,
    task_id: &TaskId,
) -> Result<Vec<String>, CheckError> {
    let task = store.get_task(task_id)?;
    if task.unplanned {
        return Ok(task.verification_contract.required_commands);
    }
    let approved = store.load_approved_prd(&task.prd_id)?;
    Ok(resolve_approved_commands_for_task(&task, &approved))
}

/// Execute every approved verification check for `req.task_id`, reading check commands
/// strictly from the stored approved PRD revision (`prds.approved_markdown`) and never
/// from any unapproved draft or editable file on disk (`R004`, `T104`).
pub fn run_approved_checks_for_task(
    store: &Store,
    req: &ApprovedChecksRequest,
    config: &CheckRunnerConfig,
) -> Result<Vec<CheckRunOutcome>, CheckError> {
    let commands = resolve_approved_check_commands(store, &req.task_id)?;
    if commands.is_empty() {
        return Err(CheckError::InvalidInput(format!(
            "task `{}` has no approved verification commands",
            req.task_id
        )));
    }
    let mut check_reqs = Vec::with_capacity(commands.len());
    for command in commands {
        let check_req = CheckRequest {
            task_id: req.task_id.clone(),
            claim_id: req.claim_id.clone(),
            command,
            commit_sha: req.commit_sha.clone(),
            tree_sha: req.tree_sha.clone(),
            source_repo_dir: req.source_repo_dir.clone(),
            actor: req.actor.clone(),
            now: req.now,
        };
        validate_request(&check_req)?;
        let _ = build_reuse_inputs(&check_req.tree_sha, &check_req.command, config)?;
        check_reqs.push(check_req);
    }

    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let outcomes = {
        let _lock = acquire_runner_lock(&paths)?;
        let mut outcomes = Vec::with_capacity(check_reqs.len());
        for (idx, check_req) in check_reqs.iter().enumerate() {
            let outcome = run_check_locked(
                store,
                &paths,
                check_req,
                config,
                None,
                config.fresh && idx == 0,
            )?;
            outcomes.push(outcome);
        }
        outcomes
    };
    if config.pr_status {
        let all_passed = outcomes.iter().all(|o| o.result.outcome.is_reusable_pass());
        let updates: Vec<PrStatusUpdate> = outcomes
            .iter()
            .filter_map(|o| pr_status_seq_for_unlinked_outcome(o, &req.task_id, &req.commit_sha))
            .max()
            .map(|latest_seq| {
                vec![(
                    req.task_id.clone(),
                    req.commit_sha.clone(),
                    all_passed,
                    outcomes.len(),
                    Some(latest_seq),
                )]
            })
            .unwrap_or_default();
        publish_pr_status_and_flush(store, &req.source_repo_dir, config, &updates, req.now);
    }
    Ok(outcomes)
}

/// Return `Some(event_seq)` only when `outcome` belongs to `(task_id, commit_sha)`.
///
/// For unlinked reused passes (`pending_check_id == None`), returning `None` prevents a foreign
/// task's cached pass (with a higher `event_seq`) from overwriting `task_id`'s own persisted
/// failure on the same commit.
fn pr_status_seq_for_unlinked_outcome(
    outcome: &CheckRunOutcome,
    task_id: &TaskId,
    commit_sha: &str,
) -> Option<u64> {
    if !outcome.reused {
        return Some(outcome.result.event_seq);
    }
    let same_task = outcome.result.task_id == *task_id;
    let same_commit = outcome
        .result
        .commit_sha
        .as_deref()
        .is_some_and(|sha| sha.trim().eq_ignore_ascii_case(commit_sha.trim()));
    (same_task && same_commit).then_some(outcome.result.event_seq)
}

pub(crate) type PrStatusUpdate = (TaskId, String, bool, usize, Option<u64>);

pub(crate) fn publish_pr_status_and_flush(
    store: &Store,
    source_repo_dir: &Path,
    config: &CheckRunnerConfig,
    updates: &[PrStatusUpdate],
    now: Timestamp,
) {
    let state_dir = store.state_dir();
    for (task_id, commit_sha, passed, check_count, persisted_seq) in updates {
        let pr_req = crate::pr_status::PrStatusRequest {
            task_id: task_id.clone(),
            commit_sha: commit_sha.clone(),
            passed: *passed,
            check_count: *check_count,
            repo_dir: source_repo_dir.to_path_buf(),
            gh_program: config.gh_program_override.clone(),
            now,
        };
        let _ =
            crate::pr_status::post_or_defer_pr_status_if_latest(state_dir, true, &pr_req, || {
                let Some(seq) = *persisted_seq else {
                    return false;
                };
                crate::pr_status::latest_persisted_seq_for_task_commit(store, task_id, commit_sha)
                    .is_some_and(|latest| latest > seq)
            });
    }
    let _ = crate::pr_status::flush_deferred_pr_statuses(
        state_dir,
        source_repo_dir,
        true,
        config.gh_program_override.as_deref(),
        now,
    );
}

fn is_valid_git_oid(raw: &str) -> bool {
    let s = raw.trim();
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_request(req: &CheckRequest) -> Result<(), CheckError> {
    if req.command.trim().is_empty() {
        return Err(CheckError::InvalidInput(
            "command must be non-empty".to_owned(),
        ));
    }
    if !is_valid_git_oid(&req.commit_sha) {
        return Err(CheckError::InvalidInput(
            "commit_sha must be a valid 40- or 64-hex Git OID".to_owned(),
        ));
    }
    if !is_valid_git_oid(&req.tree_sha) {
        return Err(CheckError::InvalidInput(
            "tree_sha must be a valid 40- or 64-hex Git OID".to_owned(),
        ));
    }
    if !req.source_repo_dir.is_dir() {
        return Err(CheckError::InvalidInput(format!(
            "source_repo_dir `{}` is not a directory",
            req.source_repo_dir.display()
        )));
    }
    Ok(())
}

fn normalize_working_dir_rel(raw: &str) -> Result<String, CheckError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(".".to_owned());
    }
    normalize_conflict_path(trimmed).map_err(|err| {
        CheckError::InvalidInput(format!(
            "working_dir_rel `{trimmed}` must be a safe repository-relative path: {err}"
        ))
    })
}

pub(crate) fn next_id(prefix: &str, task_id: &TaskId, commit_sha: &str) -> String {
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let entropy = RandomState::new().build_hasher().finish();
    let short_commit: String = commit_sha.chars().take(8).collect();
    let digest = sha256_hex(
        format!("{prefix}:{task_id}:{commit_sha}:{pid}:{seq}:{nanos}:{entropy}").as_bytes(),
    );
    let short_digest: String = digest.chars().take(12).collect();
    format!("{prefix}-{short_commit}-{short_digest}")
}
