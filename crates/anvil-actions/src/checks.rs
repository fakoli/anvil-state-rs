//! Isolated automatic check runner, `R004` result reuse, queue coalescing, and `R014` recovery.
//!
//! Implements `T102` (one clean copy + separate size-limited build folder per project) and `T002`
//! (per-project serialization, newest-commit coalescing, `R004` reuse, `--fresh`, and `R014`
//! interrupted worker restart/exhaustion).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anvil_core::verify::{CommandSpec, LocalCommandRunner, MAX_OUTPUT_BYTES};
use anvil_core::{
    ActorId, AnvilConfig, CheckCompletedData, CheckOutcomeKind, CheckQueuedData, CheckReuseInputs,
    ClaimId, PendingCheckStatus, TaskId, TaskStatus, Timestamp, sha256_hex,
};
use anvil_store::{CheckResultView, PendingCheckView, Store, StoreError};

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
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "check runner I/O error: {msg}"),
            Self::Git(msg) => write!(f, "check runner git error: {msg}"),
            Self::Core(msg) => write!(f, "check runner core error: {msg}"),
            Self::Store(err) => write!(f, "check runner store error: {err}"),
            Self::InvalidInput(msg) => write!(f, "invalid check input: {msg}"),
        }
    }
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
        }
    }
}

impl CheckRunnerConfig {
    /// Build a runner config seeded from `AnvilConfig`.
    #[must_use]
    pub fn from_anvil_config(config: &AnvilConfig) -> Self {
        Self {
            setup_commands: config.worktree_setup_commands.clone(),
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
            root_dir,
        }
    }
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
        os: std::env::consts::OS.to_owned(),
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

/// Probe the version string of the leading executable in `command`, falling back to `"unknown"`.
#[must_use]
pub fn probe_program_version(command: &str) -> String {
    let Some(program) = command.split_whitespace().next() else {
        return "unknown".to_owned();
    };
    let trimmed = program.trim();
    if trimmed.is_empty() {
        return "unknown".to_owned();
    }
    let version_arg =
        if trimmed == "go" || trimmed.ends_with("/go") || trimmed.ends_with("\\go.exe") {
            "version"
        } else {
            "--version"
        };
    let Ok(output) = Command::new(trimmed).arg(version_arg).output() else {
        return "unknown".to_owned();
    };
    let combined = if !output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&output.stderr).into_owned()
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

/// Run (or reuse) a single check serialized per project under `<state_dir>/check-runner/runner.lock`.
pub fn run_check(
    store: &Store,
    req: &CheckRequest,
    config: &CheckRunnerConfig,
) -> Result<CheckRunOutcome, CheckError> {
    run_check_internal(store, req, config, None)
}

/// Drain all currently `Queued` pending checks in FIFO order, one at a time per project.
pub fn drain_queued_checks(
    store: &Store,
    source_repo_dir: &Path,
    config: &CheckRunnerConfig,
    actor: &ActorId,
    now: Timestamp,
) -> Result<Vec<CheckRunOutcome>, CheckError> {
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
    for row in queued {
        // Re-verify still queued (in case another writer superseded it).
        let fresh_rows = store.list_pending_checks(Some(&row.task_id))?;
        let Some(current) = fresh_rows.into_iter().find(|r| r.check_id == row.check_id) else {
            continue;
        };
        if current.status != PendingCheckStatus::Queued {
            continue;
        }
        let Some(command) = current.commands.first().cloned() else {
            continue;
        };

        // Transition to Running with current PID and incremented attempt count.
        let running_data = CheckQueuedData {
            check_id: current.check_id.clone(),
            task_id: current.task_id.clone(),
            claim_id: current.claim_id.clone(),
            commands: current.commands.clone(),
            commit_sha: current.commit_sha.clone(),
            tree_sha: current.tree_sha.clone(),
            status: PendingCheckStatus::Running,
            worker_attempts: current.worker_attempts.saturating_add(1),
            worker_pid: Some(std::process::id()),
            fresh: current.fresh,
        };
        store.record_check_queued(running_data, actor.clone(), now)?;

        let mut row_cfg = config.clone();
        if current.fresh {
            row_cfg.fresh = true;
        }
        let req = CheckRequest {
            task_id: current.task_id,
            claim_id: current.claim_id,
            command,
            commit_sha: current.commit_sha,
            tree_sha: current.tree_sha,
            source_repo_dir: source_repo_dir.to_path_buf(),
            actor: actor.clone(),
            now,
        };
        let outcome = run_check_internal(store, &req, &row_cfg, Some(current.check_id))?;
        outcomes.push(outcome);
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
    for row in running {
        let alive = row.worker_pid.is_some_and(&is_pid_alive);
        if alive {
            continue;
        }
        let Some(command) = row.commands.first().cloned() else {
            continue;
        };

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
            store.record_check_queued(restart_data, actor.clone(), now)?;

            let mut row_cfg = config.clone();
            if row.fresh {
                row_cfg.fresh = true;
            }
            let req = CheckRequest {
                task_id: row.task_id.clone(),
                claim_id: row.claim_id.clone(),
                command,
                commit_sha: row.commit_sha.clone(),
                tree_sha: row.tree_sha.clone(),
                source_repo_dir: source_repo_dir.to_path_buf(),
                actor: actor.clone(),
                now,
            };
            let outcome = run_check_internal(store, &req, &row_cfg, Some(row.check_id.clone()))?;
            recoveries.push(PendingCheckRecovery {
                check_id: row.check_id,
                task_id: row.task_id,
                commit_sha: row.commit_sha,
                action: RecoveryAction::Restarted(Box::new(outcome)),
            });
        } else {
            // Second interruption on the same commit: stop retrying, report could_not_run + submit --wait.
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

            let (reuse_inputs, reuse_key) = build_reuse_inputs(&row.tree_sha, &command, config)?;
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
            };
            store.record_check_completed(completed, actor.clone(), now)?;

            let task_still_claimed = store
                .get_task(&row.task_id)
                .map(|t| matches!(t.status, TaskStatus::Claimed | TaskStatus::InProgress))
                .unwrap_or(false);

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

    Ok(recoveries)
}

/// Check whether an OS process with `pid` is currently alive.
#[must_use]
pub fn default_is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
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

fn run_check_internal(
    store: &Store,
    req: &CheckRequest,
    config: &CheckRunnerConfig,
    pending_check_id: Option<String>,
) -> Result<CheckRunOutcome, CheckError> {
    validate_request(req)?;
    let paths = RunnerPaths::for_state_dir(store.state_dir());
    fs::create_dir_all(&paths.root_dir)
        .map_err(|err| CheckError::Io(format!("create {}: {err}", paths.root_dir.display())))?;

    // Serialize all checks per project via dedicated OS file lock.
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&paths.lock_path)
        .map_err(|err| CheckError::Io(format!("open {}: {err}", paths.lock_path.display())))?;
    lock_file
        .lock()
        .map_err(|err| CheckError::Io(format!("lock {}: {err}", paths.lock_path.display())))?;

    let (reuse_inputs, reuse_key) = build_reuse_inputs(&req.tree_sha, &req.command, config)?;

    // R004 reuse fast path (skipped when --fresh is requested).
    if !config.fresh
        && let Some(existing) = store.find_reusable_pass(&reuse_key)?
    {
        if let Some(ref pid) = pending_check_id {
            // Link the pending check to the reused passing result so the queue marks it Completed.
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
            };
            store.record_check_completed(completed, req.actor.clone(), req.now)?;
        }
        return Ok(CheckRunOutcome {
            result: existing,
            reused: true,
            judgment: None,
            setup_ran: false,
            build_dir_cleared: false,
            clean_copy_dir: paths.clean_copy_dir,
            build_dir: paths.build_dir,
        });
    }

    // Enforce build-dir size limit before running.
    let mut build_dir_cleared =
        enforce_build_dir_limit(&paths.build_dir, config.max_build_dir_bytes)?;
    fs::create_dir_all(&paths.build_dir)
        .map_err(|err| CheckError::Io(format!("create {}: {err}", paths.build_dir.display())))?;

    // Materialize exact committed tree into the single isolated clean copy.
    let setup_ran = prepare_clean_copy(&paths, req, config)?;

    // Execute check command inside clean_copy/<working_dir_rel> with scrubbed env + isolated build dir.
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

    let runner = LocalCommandRunner;
    let spec = CommandSpec {
        command: req.command.trim().to_owned(),
        cwd: exec_dir,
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

    drop(lock_file);
    Ok(CheckRunOutcome {
        result: stored,
        reused: false,
        judgment: Some(judgment),
        setup_ran,
        build_dir_cleared,
        clean_copy_dir: paths.clean_copy_dir,
        build_dir: paths.build_dir,
    })
}

fn prepare_clean_copy(
    paths: &RunnerPaths,
    req: &CheckRequest,
    config: &CheckRunnerConfig,
) -> Result<bool, CheckError> {
    if config.fresh && paths.clean_copy_dir.exists() {
        fs::remove_dir_all(&paths.clean_copy_dir).map_err(|err| {
            CheckError::Io(format!(
                "remove clean copy {} for --fresh: {err}",
                paths.clean_copy_dir.display()
            ))
        })?;
        let _ = fs::remove_file(&paths.setup_hash_path);
    }

    let created_fresh = !paths.clean_copy_dir.join(".git").exists();
    if created_fresh {
        fs::create_dir_all(&paths.clean_copy_dir).map_err(|err| {
            CheckError::Io(format!(
                "create clean copy {}: {err}",
                paths.clean_copy_dir.display()
            ))
        })?;
        run_git(&paths.clean_copy_dir, &["init", "-q"])?;
    }

    // Fetch exact commit from source_repo_dir and detach clean copy to it.
    let source_str = req.source_repo_dir.to_string_lossy().into_owned();
    run_git(
        &paths.clean_copy_dir,
        &[
            "fetch",
            "--no-tags",
            "--force",
            &source_str,
            req.commit_sha.trim(),
        ],
    )?;
    run_git(
        &paths.clean_copy_dir,
        &["checkout", "--force", "--detach", "FETCH_HEAD"],
    )?;
    // Remove untracked non-ignored files while preserving ignored setup products (e.g. node_modules).
    run_git(&paths.clean_copy_dir, &["clean", "-fd"])?;

    // Verify materialized tree matches requested tree_sha.
    let actual_tree = run_git(&paths.clean_copy_dir, &["rev-parse", "HEAD^{tree}"])?;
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

    fs::write(&paths.setup_hash_path, &fingerprint).map_err(|err| {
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
        if path.is_file() {
            let bytes = fs::read(&path).map_err(|err| {
                CheckError::Io(format!("read lockfile {}: {err}", path.display()))
            })?;
            material.extend_from_slice(b"lock:");
            material.extend_from_slice(name.as_bytes());
            material.push(0);
            material.extend_from_slice(&bytes);
            material.push(0);
        }
    }
    Ok(sha256_hex(&material))
}

fn enforce_build_dir_limit(build_dir: &Path, max_bytes: u64) -> Result<bool, CheckError> {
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
    fs::create_dir_all(build_dir).map_err(|err| {
        CheckError::Io(format!("recreate build dir {}: {err}", build_dir.display()))
    })?;
    Ok(true)
}

fn build_env_overrides(
    build_dir: &Path,
    source_repo_dir: &Path,
    check_env: &BTreeMap<String, String>,
) -> Vec<(OsString, OsString)> {
    let mut overrides = Vec::with_capacity(check_env.len() + 2);
    overrides.push((
        OsString::from("CARGO_TARGET_DIR"),
        build_dir.as_os_str().to_os_string(),
    ));
    overrides.push((
        OsString::from("ANVIL_MAIN_REPO_DIR"),
        source_repo_dir.as_os_str().to_os_string(),
    ));
    for (k, v) in check_env {
        overrides.push((OsString::from(k), OsString::from(v)));
    }
    overrides
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String, CheckError> {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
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

fn validate_request(req: &CheckRequest) -> Result<(), CheckError> {
    if req.command.trim().is_empty() {
        return Err(CheckError::InvalidInput(
            "command must be non-empty".to_owned(),
        ));
    }
    if req.commit_sha.trim().is_empty() {
        return Err(CheckError::InvalidInput(
            "commit_sha must be non-empty".to_owned(),
        ));
    }
    if req.tree_sha.trim().is_empty() {
        return Err(CheckError::InvalidInput(
            "tree_sha must be non-empty".to_owned(),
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
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains("..") {
        return Err(CheckError::InvalidInput(format!(
            "working_dir_rel `{trimmed}` must be a safe repository-relative path"
        )));
    }
    Ok(trimmed.to_owned())
}

fn next_id(prefix: &str, task_id: &TaskId, commit_sha: &str) -> String {
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let short_commit: String = commit_sha.chars().take(8).collect();
    let digest = sha256_hex(format!("{prefix}:{task_id}:{commit_sha}:{pid}:{seq}").as_bytes());
    let short_digest: String = digest.chars().take(10).collect();
    format!("{prefix}-{short_commit}-{short_digest}")
}
