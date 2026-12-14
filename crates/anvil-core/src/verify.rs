//! Independent command re-execution verification engine (`S1` moat).
//!
//! Re-executes pinned verification commands inside isolated process groups with
//! hard wall-clock timeouts and bounded output capture, hashes outputs, and either:
//! - countersigns a passing [`VerifiedProof`] via Ed25519, or
//! - returns a structured [`VerificationFailureReport`] with per-command mismatch
//!   diagnostics to drive an additive `task.verification_failed` event without
//!   ever minting a passing `VerifiedProof`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::sha256_hex;
use crate::error::VerifyError;
use crate::ids::{ActorId, ClaimId, ProofId, TaskId, normalize_conflict_path};
use crate::models::{CommandProof, VerificationContract, VerifiedCommandResult, VerifiedProof};
use crate::redact::redact_text;
use crate::signing::{SignerKey, sign_verified_proof};
use crate::time::Timestamp;

/// Minimum enforced per-command timeout in seconds when deriving from a [`VerificationContract`].
pub const MIN_COMMAND_TIMEOUT_SECS: u64 = 1;
/// Maximum permitted per-command timeout in seconds (`1 hour`, aligned with `AnvilConfig`).
pub const MAX_COMMAND_TIMEOUT_SECS: u64 = 3_600;
/// Minimum per-stream capture ceiling in bytes when deriving from a [`VerificationContract`].
pub const MIN_CONTRACT_OUTPUT_BYTES: usize = 1_024;
/// Hard upper per-stream capture ceiling in bytes (`16 MiB`, aligned with `AnvilConfig`).
pub const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum permitted single verification command length in bytes (`64 KiB`).
pub const MAX_COMMAND_BYTES: usize = 65_536;
/// Maximum unique verification commands accepted in a single verification request.
pub const MAX_VERIFICATION_COMMANDS: usize = 256;
/// Maximum byte length for redacted diagnostic details and failure summaries.
pub const MAX_DIAGNOSTIC_DETAIL_BYTES: usize = 512;
/// Canonical additive event action name driven by a [`VerificationFailureReport`].
pub const VERIFICATION_FAILED_EVENT_ACTION: &str = "task.verification_failed";

/// Exact uppercase environment variable names scrubbed case-insensitively from
/// verification child processes spawned by [`LocalCommandRunner`].
///
/// Removing inherited test-runner, interpreter, shell-startup, dynamic-linker, and
/// unsafe git overrides prevents ambient environment injection (such as
/// `PYTEST_ADDOPTS=--co`) from neutralizing verification commands while preserving
/// normal toolchain variables (`PATH`, `HOME`, `TMPDIR`, `VIRTUAL_ENV`, `CARGO_HOME`,
/// `RUSTUP_HOME`, etc.).
pub const SCRUBBED_VERIFICATION_ENV_VARS: &[&str] = &[
    // Python / pytest test-runner and interpreter startup injection
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONINSPECT",
    // Node / Ruby / Perl interpreter option and library injection
    "NODE_OPTIONS",
    "RUBYOPT",
    "PERL5OPT",
    "PERL5LIB",
    // Shell startup and path hijacking
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "SHELLOPTS",
    // Dynamic linker preload / library hijacking (Linux + macOS)
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_FRAMEWORK_PATH",
    // Unsafe git repository / config / diff override injection
    "GIT_CONFIG",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
];

/// Uppercase environment variable prefixes scrubbed case-insensitively from
/// verification child processes spawned by [`LocalCommandRunner`].
pub const SCRUBBED_VERIFICATION_ENV_PREFIXES: &[&str] = &[
    // Git config override variables (`GIT_CONFIG_GLOBAL`, `GIT_CONFIG_PARAMETERS`,
    // `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_*`, `GIT_CONFIG_VALUE_*`, etc.)
    "GIT_CONFIG_",
    // Exported bash function definitions (`BASH_FUNC_<cmd>%%`) that can shadow
    // verification commands when `/bin/sh` is backed by bash
    "BASH_FUNC_",
];

/// Return `true` iff `key` matches an inherited test-runner, interpreter, shell-startup,
/// dynamic-linker, or unsafe git override variable that [`LocalCommandRunner`] must
/// scrub from verification child environments.
///
/// Matching is ASCII case-insensitive so mixed-case variants (for example `Pytest_Addopts`
/// or `git_config_global`) are also rejected.
#[must_use]
pub fn is_scrubbed_verification_env_key(key: &OsStr) -> bool {
    let upper = key.to_string_lossy().to_ascii_uppercase();
    if SCRUBBED_VERIFICATION_ENV_VARS
        .iter()
        .any(|blocked| upper == *blocked)
    {
        return true;
    }
    SCRUBBED_VERIFICATION_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// Filter an iterator of environment `(key, value)` pairs for verification subprocess
/// execution, removing every key matched by [`is_scrubbed_verification_env_key`].
///
/// Original `OsString` keys and values are preserved in order without case-folding
/// deduplication so case-distinct non-scrubbed Unix variables (such as `foo` and `FOO`)
/// and normal toolchain variables (`PATH`, `HOME`, `TMPDIR`, `VIRTUAL_ENV`, `CARGO_HOME`,
/// `RUSTUP_HOME`) pass through intact.
#[must_use]
pub fn sanitize_verification_env<I, K, V>(vars: I) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    vars.into_iter()
        .filter_map(|(k, v)| {
            let key = k.into();
            if is_scrubbed_verification_env_key(&key) {
                None
            } else {
                Some((key, v.into()))
            }
        })
        .collect()
}

const INITIAL_POLL_INTERVAL: Duration = Duration::from_micros(200);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const READER_DRAIN_GRACE: Duration = Duration::from_millis(250);
#[cfg(unix)]
const PGID_REAP_GRACE: Duration = Duration::from_millis(250);

type BoundedOutput = (Vec<u8>, bool);
type ReaderReceiver = mpsc::Receiver<std::io::Result<BoundedOutput>>;

struct PipeReader {
    rx: ReaderReceiver,
    handle: thread::JoinHandle<()>,
}

/// Bounded command execution request passed to a [`CommandRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Literal shell command string.
    pub command: String,
    /// Working directory for execution.
    pub cwd: PathBuf,
    /// Wall-clock timeout before forcibly terminating the subprocess process group.
    pub timeout: Duration,
    /// Maximum bytes captured per stream (`stdout` / `stderr`), capped at [`MAX_OUTPUT_BYTES`].
    pub max_output_bytes: usize,
}

/// Raw execution outcome returned by a [`CommandRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandExecution {
    /// Observed exit code (`-1` if killed by timeout or signal).
    pub exit_code: i32,
    /// Bounded stdout bytes captured.
    pub stdout: Vec<u8>,
    /// Bounded stderr bytes captured.
    pub stderr: Vec<u8>,
    /// Wall-clock elapsed milliseconds.
    pub duration_ms: u64,
    /// True if execution exceeded `timeout` and was terminated.
    pub timed_out: bool,
    /// True if stdout or stderr exceeded `max_output_bytes`.
    pub truncated: bool,
}

/// Category of independent verification failure or mismatch for a single command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandMismatchKind {
    /// Subprocess (or a pipe-holding descendant) exceeded `timeout` and was forcibly terminated.
    TimedOut,
    /// Independently re-executed command exited with a code other than `expected_exit_code` (`0`).
    ExitCodeMismatch,
    /// Author-recorded [`CommandProof`] declared a non-passing exit code (`!= 0`).
    RecordedExitCodeMismatch,
}

/// Structured per-command mismatch diagnostic returned when independent verification fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandMismatch {
    /// Literal verification command string.
    pub command: String,
    /// Optional canonical repository-relative working directory, if scoped by a recorded proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir_rel: Option<String>,
    /// Classification of the mismatch or failure.
    pub kind: CommandMismatchKind,
    /// Declared passing exit status (`0`).
    pub expected_exit_code: i32,
    /// Observed independent exit status (`-1` on timeout or signal).
    pub actual_exit_code: i32,
    /// Author-recorded exit status from a matching [`CommandProof`], if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_exit_code: Option<i32>,
    /// Author-recorded [`CommandProof`] ID matching this command, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_proof_id: Option<ProofId>,
    /// True when execution hit the hard wall-clock timeout.
    pub timed_out: bool,
    /// True when stdout or stderr exceeded the byte capture ceiling.
    pub truncated: bool,
    /// Wall-clock duration of independent execution in milliseconds.
    pub duration_ms: u64,
    /// Independently computed lowercase hex SHA-256 of bounded stdout.
    pub actual_stdout_sha256: String,
    /// Independently computed lowercase hex SHA-256 of bounded stderr.
    pub actual_stderr_sha256: String,
    /// Independently computed lowercase hex SHA-256 of combined output (`stdout || stderr`).
    pub actual_output_sha256: String,
    /// Author-recorded stdout SHA-256 digest from matching [`CommandProof`], if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_stdout_sha256: Option<String>,
    /// Author-recorded stderr SHA-256 digest from matching [`CommandProof`], if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_stderr_sha256: Option<String>,
    /// Secret-redacted, byte-bounded human-readable explanation of the mismatch.
    pub detail: String,
}

/// Structured failure report emitted when one or more verification commands fail or mismatch.
///
/// Designed to drive an additive `task.verification_failed` event without minting a passing
/// [`VerifiedProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationFailureReport {
    /// Target task ID.
    pub task_id: TaskId,
    /// Active claim ID bound to this verification run.
    pub claim_id: ClaimId,
    /// Actor identity of the independent verifier.
    pub verifier_id: ActorId,
    /// UTC timestamp when verification completed.
    pub verified_at: Timestamp,
    /// All independently observed command results (both passing and failing).
    pub results: Vec<VerifiedCommandResult>,
    /// Structured per-command mismatch diagnostics (guaranteed non-empty).
    pub mismatches: Vec<CommandMismatch>,
    /// Concise, secret-redacted, byte-bounded summary of verification failures.
    pub summary: String,
}

impl VerificationFailureReport {
    /// Canonical additive event action name (`"task.verification_failed"`).
    pub const EVENT_ACTION: &'static str = VERIFICATION_FAILED_EVENT_ACTION;

    /// Total number of per-command mismatches recorded.
    #[must_use]
    pub fn mismatch_count(&self) -> usize {
        self.mismatches.len()
    }

    /// Number of commands that timed out during independent verification.
    #[must_use]
    pub fn timed_out_count(&self) -> usize {
        self.mismatches
            .iter()
            .filter(|m| m.kind == CommandMismatchKind::TimedOut)
            .count()
    }
}

/// Strict outcome of independent verification (`S1` moat).
///
/// Guarantees structurally that a passing countersigned [`VerifiedProof`] is never minted
/// when any command fails, times out, or mismatches declared exit expectations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerificationOutcome {
    /// Every required and recorded command passed independently; carries an
    /// Ed25519-countersigned [`VerifiedProof`] with `proof.all_passed == true`.
    Passed {
        /// Countersigned passing verification proof.
        proof: VerifiedProof,
    },
    /// One or more commands failed, timed out, or mismatched; no [`VerifiedProof`] is minted.
    Failed {
        /// Structured per-command failure report driving an additive `task.verification_failed` event.
        report: VerificationFailureReport,
    },
}

impl VerificationOutcome {
    /// Return `true` iff every verification command passed and a passing [`VerifiedProof`] was minted.
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self, Self::Passed { .. })
    }

    /// Borrow the countersigned passing [`VerifiedProof`], if verification passed.
    #[must_use]
    pub const fn passed_proof(&self) -> Option<&VerifiedProof> {
        match self {
            Self::Passed { proof } => Some(proof),
            Self::Failed { .. } => None,
        }
    }

    /// Borrow the structured [`VerificationFailureReport`], if verification failed.
    #[must_use]
    pub const fn failure_report(&self) -> Option<&VerificationFailureReport> {
        match self {
            Self::Passed { .. } => None,
            Self::Failed { report } => Some(report),
        }
    }

    /// Borrow all independently observed [`VerifiedCommandResult`] entries regardless of outcome.
    #[must_use]
    pub fn results(&self) -> &[VerifiedCommandResult] {
        match self {
            Self::Passed { proof } => &proof.results,
            Self::Failed { report } => &report.results,
        }
    }
}

/// Pure abstraction over command execution for deterministic unit testing and bounded OS runs.
pub trait CommandRunner {
    /// Execute a command specification and capture its bounded outcome.
    fn run(&self, spec: &CommandSpec) -> Result<CommandExecution, VerifyError>;
}

/// Bounded local OS subprocess runner using `/bin/sh -c` (Unix) / `cmd /C` (Windows)
/// with scrubbed child environments (removing inherited test-runner, interpreter,
/// shell-startup, dynamic-linker, and unsafe git overrides), isolated process groups
/// (`process_group(0)` on Unix), hard wall-clock timeouts, bounded output capture, and
/// leak-free process-tree termination.
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalCommandRunner;

impl LocalCommandRunner {
    /// Execute `spec` using `verify.rs`'s full environment scrubbing, bounded output, hard
    /// deadline, and process-group (`PGID`) cleanup, with explicit env removals (for example,
    /// inherited `CARGO_TARGET_DIR`) and overrides (for example, the isolated build directory).
    pub fn run_with_env_overrides(
        &self,
        spec: &CommandSpec,
        overrides: &[(OsString, OsString)],
        remove_keys: &[&str],
    ) -> Result<CommandExecution, VerifyError> {
        validate_command_string(&spec.command)?;
        validate_timeout(spec.timeout)?;
        validate_existing_cwd(&spec.cwd)?;

        let start = Instant::now();
        let Some(deadline) = start.checked_add(spec.timeout) else {
            return Err(VerifyError::InvalidTimeout {
                reason: "command timeout overflowed monotonic clock".to_owned(),
            });
        };

        for (key, _) in overrides {
            if is_scrubbed_verification_env_key(key) {
                return Err(VerifyError::InvalidCommand {
                    reason: format!(
                        "env override key `{}` is blocked by verification env scrubbing",
                        key.to_string_lossy()
                    ),
                });
            }
        }

        let sanitized_env = sanitize_verification_env(std::env::vars_os());
        let mut cmd = build_shell_command(&spec.command);
        cmd.env_clear().envs(sanitized_env);
        for key in remove_keys {
            cmd.env_remove(key);
        }
        for (key, value) in overrides {
            cmd.env(key, value);
        }
        cmd.current_dir(&spec.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|source| VerifyError::CommandIo {
            command: redact_text(&spec.command),
            source,
        })?;
        let pgid = child.id();

        let max_bytes = spec.max_output_bytes.min(MAX_OUTPUT_BYTES);
        let mut stdout_reader = child
            .stdout
            .take()
            .map(|reader| spawn_bounded_reader(reader, max_bytes));
        let mut stderr_reader = child
            .stderr
            .take()
            .map(|reader| spawn_bounded_reader(reader, max_bytes));

        let mut timed_out = false;
        let mut poll_interval = INITIAL_POLL_INTERVAL;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        terminate_process_tree(&mut child, pgid);
                        break child.wait().ok();
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    thread::sleep(remaining.min(poll_interval));
                    poll_interval = poll_interval.saturating_mul(2).min(POLL_INTERVAL);
                }
                Err(source) => {
                    terminate_process_tree(&mut child, pgid);
                    let _ = child.wait();
                    wait_for_process_group_exit(pgid);
                    return Err(VerifyError::CommandIo {
                        command: redact_text(&spec.command),
                        source,
                    });
                }
            }
        };

        let mut stdout_out: Option<BoundedOutput> = None;
        let mut stderr_out: Option<BoundedOutput> = None;

        // Collect output streams within the remaining wall-clock deadline. If a background
        // descendant still holds stdout/stderr open after the direct child exits, hitting
        // `deadline` triggers process-group termination and marks `timed_out = true`.
        if !timed_out {
            if let Some(reader) = stdout_reader.take() {
                match collect_reader_until(reader, deadline, &spec.command)? {
                    ReaderWait::Done(out) => stdout_out = Some(out),
                    ReaderWait::TimedOut(pending) => {
                        stdout_reader = Some(pending);
                        timed_out = true;
                        terminate_process_group(pgid);
                    }
                }
            }
            if !timed_out && let Some(reader) = stderr_reader.take() {
                match collect_reader_until(reader, deadline, &spec.command)? {
                    ReaderWait::Done(out) => stderr_out = Some(out),
                    ReaderWait::TimedOut(pending) => {
                        stderr_reader = Some(pending);
                        timed_out = true;
                        terminate_process_group(pgid);
                    }
                }
            }
        }

        // After timeout SIGKILL, drain readers within a short bounded grace window so
        // captured output flushes cleanly while detached `setsid` survivors can never hang us.
        if timed_out {
            let drain_deadline = Instant::now()
                .checked_add(READER_DRAIN_GRACE)
                .unwrap_or_else(Instant::now);
            if stdout_out.is_none()
                && let Some(reader) = stdout_reader.take()
            {
                stdout_out = Some(drain_reader_after_kill(
                    reader,
                    drain_deadline,
                    &spec.command,
                )?);
            }
            if stderr_out.is_none()
                && let Some(reader) = stderr_reader.take()
            {
                stderr_out = Some(drain_reader_after_kill(
                    reader,
                    drain_deadline,
                    &spec.command,
                )?);
            }
            wait_for_process_group_exit(pgid);
        }

        let (stdout, stdout_truncated) = stdout_out.unwrap_or_else(|| (Vec::new(), false));
        let (stderr, stderr_truncated) = stderr_out.unwrap_or_else(|| (Vec::new(), false));

        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let exit_code = if timed_out {
            -1
        } else {
            exit_status.and_then(|s| s.code()).unwrap_or(-1)
        };

        Ok(CommandExecution {
            exit_code,
            stdout,
            stderr,
            duration_ms,
            timed_out,
            truncated: stdout_truncated || stderr_truncated,
        })
    }
}

impl CommandRunner for LocalCommandRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandExecution, VerifyError> {
        self.run_with_env_overrides(spec, &[], &[])
    }
}

enum ReaderWait {
    Done(BoundedOutput),
    TimedOut(PipeReader),
}

fn spawn_bounded_reader<R: Read + Send + 'static>(reader: R, max_bytes: usize) -> PipeReader {
    let (tx, rx) = mpsc::sync_channel(1);
    let handle = thread::spawn(move || {
        let _ = tx.send(read_bounded(reader, max_bytes));
    });
    PipeReader { rx, handle }
}

fn collect_reader_until(
    reader: PipeReader,
    deadline: Instant,
    command: &str,
) -> Result<ReaderWait, VerifyError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match reader.rx.recv_timeout(remaining) {
        Ok(Ok(out)) => {
            let _ = reader.handle.join();
            Ok(ReaderWait::Done(out))
        }
        Ok(Err(source)) => {
            let _ = reader.handle.join();
            Err(VerifyError::CommandIo {
                command: redact_text(command),
                source,
            })
        }
        Err(mpsc::RecvTimeoutError::Timeout) => Ok(ReaderWait::TimedOut(reader)),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = reader.handle.join();
            Err(reader_panic_error(command))
        }
    }
}

fn drain_reader_after_kill(
    reader: PipeReader,
    drain_deadline: Instant,
    command: &str,
) -> Result<BoundedOutput, VerifyError> {
    let remaining = drain_deadline.saturating_duration_since(Instant::now());
    match reader.rx.recv_timeout(remaining) {
        Ok(Ok(out)) => {
            let _ = reader.handle.join();
            Ok(out)
        }
        Ok(Err(source)) => {
            let _ = reader.handle.join();
            Err(VerifyError::CommandIo {
                command: redact_text(command),
                source,
            })
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // Detach the blocked reader handle (e.g. a hostile `setsid` survivor holding
            // the write end of the pipe) so verification never hangs indefinitely.
            Ok((Vec::new(), true))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = reader.handle.join();
            Err(reader_panic_error(command))
        }
    }
}

fn reader_panic_error(command: &str) -> VerifyError {
    VerifyError::CommandIo {
        command: redact_text(command),
        source: std::io::Error::other("output reader thread terminated unexpectedly"),
    }
}

fn terminate_process_tree(child: &mut Child, pgid: u32) {
    // Signal the entire process group BEFORE `child.wait()` reaps the leader so `pgid`
    // is guaranteed unrecycled by the OS.
    terminate_process_group(pgid);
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
/// to reap `SIGKILL`'d zombie grandchildren before `run()` returns. Never sends extra kill signals.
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

fn build_shell_command(command: &str) -> Command {
    #[cfg(unix)]
    {
        let shell = if Path::new("/bin/sh").is_file() {
            "/bin/sh"
        } else {
            "sh"
        };
        let mut cmd = Command::new(shell);
        cmd.arg("-c").arg(command);
        cmd
    }
    #[cfg(not(unix))]
    {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").arg(command);
        cmd
    }
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> std::io::Result<BoundedOutput> {
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(captured.len());
        if remaining > 0 {
            let take = remaining.min(n);
            captured.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    Ok((captured, truncated))
}

fn validate_command_string(command: &str) -> Result<(), VerifyError> {
    if command.trim().is_empty() {
        return Err(VerifyError::InvalidCommand {
            reason: "command cannot be empty or whitespace-only".to_owned(),
        });
    }
    if command.contains('\0') {
        return Err(VerifyError::InvalidCommand {
            reason: "command cannot contain NUL bytes".to_owned(),
        });
    }
    if command.len() > MAX_COMMAND_BYTES {
        return Err(VerifyError::InvalidCommand {
            reason: format!(
                "command length {} bytes exceeds maximum {MAX_COMMAND_BYTES} bytes",
                command.len()
            ),
        });
    }
    Ok(())
}

fn validate_timeout(timeout: Duration) -> Result<(), VerifyError> {
    if timeout.is_zero() {
        return Err(VerifyError::InvalidTimeout {
            reason: "timeout must be greater than zero".to_owned(),
        });
    }
    let max_timeout = Duration::from_secs(MAX_COMMAND_TIMEOUT_SECS);
    if timeout > max_timeout {
        return Err(VerifyError::InvalidTimeout {
            reason: format!("timeout exceeds maximum {MAX_COMMAND_TIMEOUT_SECS} seconds"),
        });
    }
    Ok(())
}

fn validate_existing_cwd(cwd: &Path) -> Result<(), VerifyError> {
    if cwd.as_os_str().is_empty() {
        return Err(VerifyError::InvalidWorkingDir {
            path: String::new(),
            reason: "working directory cannot be empty".to_owned(),
        });
    }
    let meta = std::fs::metadata(cwd).map_err(|source| VerifyError::InvalidWorkingDir {
        path: redact_text(&cwd.display().to_string()),
        reason: format!("working directory does not exist or is inaccessible: {source}"),
    })?;
    if !meta.is_dir() {
        return Err(VerifyError::InvalidWorkingDir {
            path: redact_text(&cwd.display().to_string()),
            reason: "working directory path is not a directory".to_owned(),
        });
    }
    Ok(())
}

fn resolve_relative_working_dir(
    root: &Path,
    raw: &str,
) -> Result<(Option<String>, PathBuf), VerifyError> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(VerifyError::InvalidWorkingDir {
            path: redact_text(raw),
            reason: "working_dir_rel cannot be empty or whitespace-only".to_owned(),
        });
    }
    if raw == "." || raw == "./" {
        return Ok((None, root.to_path_buf()));
    }
    if raw.starts_with('/') {
        return Err(VerifyError::InvalidWorkingDir {
            path: redact_text(raw),
            reason: "working_dir_rel cannot be an absolute path".to_owned(),
        });
    }
    if raw.contains('\\') {
        return Err(VerifyError::InvalidWorkingDir {
            path: redact_text(raw),
            reason: "working_dir_rel cannot contain backslashes; use forward slashes".to_owned(),
        });
    }
    let candidate = raw.strip_suffix('/').unwrap_or(raw);
    let normalized =
        normalize_conflict_path(candidate).map_err(|err| VerifyError::InvalidWorkingDir {
            path: redact_text(raw),
            reason: redact_text(&err.to_string()),
        })?;
    let joined = root.join(&normalized);

    // When `root` exists on disk, enforce canonical symlink containment inside `root`.
    if let Ok(canonical_root) = std::fs::canonicalize(root) {
        let canonical_joined =
            std::fs::canonicalize(&joined).map_err(|source| VerifyError::InvalidWorkingDir {
                path: redact_text(&normalized),
                reason: format!("working_dir_rel could not be resolved under root: {source}"),
            })?;
        if !canonical_joined.starts_with(&canonical_root) {
            return Err(VerifyError::InvalidWorkingDir {
                path: redact_text(&normalized),
                reason: "working_dir_rel escapes project root via symlink".to_owned(),
            });
        }
        if !canonical_joined.is_dir() {
            return Err(VerifyError::InvalidWorkingDir {
                path: redact_text(&normalized),
                reason: "working_dir_rel does not refer to a directory".to_owned(),
            });
        }
        return Ok((Some(normalized), canonical_joined));
    }

    Ok((Some(normalized), joined))
}

fn combined_sha256_hex(stdout: &[u8], stderr: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(stdout);
    hasher.update(stderr);
    hex::encode(hasher.finalize())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let suffix = "...";
    if max_bytes <= suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s.get(..end).unwrap_or("").to_owned();
    }
    let mut end = max_bytes - suffix.len();
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(s.get(..end).unwrap_or(""));
    out.push_str(suffix);
    out
}

/// Inputs required to independently verify a task's commands and produce a countersigned receipt.
#[derive(Debug)]
pub struct VerificationRequest<'a> {
    /// Unique proof ID to assign to the generated `VerifiedProof`.
    pub proof_id: ProofId,
    /// Task being verified.
    pub task_id: TaskId,
    /// Claim bound to the submitted work.
    pub claim_id: ClaimId,
    /// Actor identity of the independent verifier.
    pub verifier_id: ActorId,
    /// Verification timestamp.
    pub verified_at: Timestamp,
    /// Working directory where verification commands run.
    pub cwd: PathBuf,
    /// Task's declarative verification contract.
    pub contract: &'a VerificationContract,
    /// Author-recorded command proofs to re-verify alongside required contract commands.
    pub recorded_proofs: &'a [CommandProof],
    /// Ed25519 key used to countersign the resulting `VerifiedProof`.
    pub signer: &'a SignerKey,
}

struct PlannedCommand<'a> {
    command: String,
    working_dir_rel: Option<String>,
    resolved_cwd: PathBuf,
    recorded_proofs: Vec<&'a CommandProof>,
}

struct VerificationExecution {
    results: Vec<VerifiedCommandResult>,
    mismatches: Vec<CommandMismatch>,
}

fn plan_verification_commands<'a>(
    request: &'a VerificationRequest<'a>,
) -> Result<Vec<PlannedCommand<'a>>, VerifyError> {
    if request.cwd.as_os_str().is_empty() {
        return Err(VerifyError::InvalidWorkingDir {
            path: String::new(),
            reason: "verification cwd cannot be empty".to_owned(),
        });
    }

    let mut index_by_key: BTreeMap<(String, Option<String>), usize> = BTreeMap::new();
    let mut planned: Vec<PlannedCommand<'a>> = Vec::new();

    for cmd in &request.contract.required_commands {
        validate_command_string(cmd)?;
        let key = (cmd.clone(), None);
        if let std::collections::btree_map::Entry::Vacant(slot) = index_by_key.entry(key) {
            slot.insert(planned.len());
            planned.push(PlannedCommand {
                command: cmd.clone(),
                working_dir_rel: None,
                resolved_cwd: request.cwd.clone(),
                recorded_proofs: Vec::new(),
            });
        }
    }

    for recorded in request.recorded_proofs {
        validate_command_string(&recorded.command)?;
        let (rel_key, resolved_cwd) = match recorded.working_dir_rel.as_deref() {
            Some(rel) => resolve_relative_working_dir(&request.cwd, rel)?,
            None => (None, request.cwd.clone()),
        };
        let key = (recorded.command.clone(), rel_key.clone());
        if let Some(&idx) = index_by_key.get(&key) {
            if let Some(entry) = planned.get_mut(idx) {
                entry.recorded_proofs.push(recorded);
            }
        } else {
            index_by_key.insert(key, planned.len());
            planned.push(PlannedCommand {
                command: recorded.command.clone(),
                working_dir_rel: rel_key,
                resolved_cwd,
                recorded_proofs: vec![recorded],
            });
        }
    }

    if planned.is_empty() {
        return Err(VerifyError::NoCommands);
    }
    if planned.len() > MAX_VERIFICATION_COMMANDS {
        return Err(VerifyError::TooManyCommands {
            count: planned.len(),
            limit: MAX_VERIFICATION_COMMANDS,
        });
    }

    Ok(planned)
}

fn select_primary_recorded<'a>(
    proofs: &[&'a CommandProof],
    expected_exit_code: i32,
) -> (Option<&'a CommandProof>, Option<&'a CommandProof>) {
    let failing = proofs
        .iter()
        .copied()
        .filter(|p| p.exit_code != expected_exit_code)
        .min_by(|a, b| a.id.cmp(&b.id));
    let latest = proofs.iter().copied().max_by(|a, b| {
        a.recorded_at
            .cmp(&b.recorded_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    let primary = failing.or(latest);
    (failing, primary)
}

fn format_mismatch_detail(
    command: &str,
    kind: CommandMismatchKind,
    expected_exit_code: i32,
    actual_exit_code: i32,
    recorded_exit_code: Option<i32>,
    timeout_secs: u64,
) -> String {
    let redacted_cmd = redact_text(command);
    let raw = match kind {
        CommandMismatchKind::TimedOut => format!(
            "command {redacted_cmd:?} timed out after {timeout_secs}s and its process group was terminated"
        ),
        CommandMismatchKind::ExitCodeMismatch => match recorded_exit_code {
            Some(rec) => format!(
                "command {redacted_cmd:?} exited with code {actual_exit_code} (expected {expected_exit_code}; author recorded exit code {rec})"
            ),
            None => format!(
                "command {redacted_cmd:?} exited with code {actual_exit_code} (expected {expected_exit_code})"
            ),
        },
        CommandMismatchKind::RecordedExitCodeMismatch => {
            let rec = recorded_exit_code.unwrap_or(-1);
            format!(
                "author-recorded proof for {redacted_cmd:?} declared failing exit code {rec} (expected {expected_exit_code}; independent re-execution observed {actual_exit_code})"
            )
        }
    };
    truncate_utf8_bytes(&redact_text(&raw), MAX_DIAGNOSTIC_DETAIL_BYTES)
}

fn format_failure_summary(total: usize, mismatches: &[CommandMismatch]) -> String {
    let timed_out = mismatches
        .iter()
        .filter(|m| m.kind == CommandMismatchKind::TimedOut)
        .count();
    let exit_mismatch = mismatches
        .iter()
        .filter(|m| m.kind == CommandMismatchKind::ExitCodeMismatch)
        .count();
    let recorded_mismatch = mismatches
        .iter()
        .filter(|m| m.kind == CommandMismatchKind::RecordedExitCodeMismatch)
        .count();

    let mut parts = Vec::with_capacity(3);
    if timed_out > 0 {
        parts.push(format!("{timed_out} timed out"));
    }
    if exit_mismatch > 0 {
        parts.push(format!("{exit_mismatch} exit-code mismatch"));
    }
    if recorded_mismatch > 0 {
        parts.push(format!("{recorded_mismatch} recorded-proof exit mismatch"));
    }

    let raw = format!(
        "{} of {total} verification command(s) failed ({})",
        mismatches.len(),
        parts.join(", ")
    );
    truncate_utf8_bytes(&redact_text(&raw), MAX_DIAGNOSTIC_DETAIL_BYTES)
}

fn execute_verification_plan(
    request: &VerificationRequest<'_>,
    runner: &dyn CommandRunner,
) -> Result<VerificationExecution, VerifyError> {
    let planned = plan_verification_commands(request)?;
    let timeout_secs = request
        .contract
        .max_command_timeout_secs
        .clamp(MIN_COMMAND_TIMEOUT_SECS, MAX_COMMAND_TIMEOUT_SECS);
    let timeout = Duration::from_secs(timeout_secs);
    let max_output_bytes = request
        .contract
        .max_output_bytes
        .clamp(MIN_CONTRACT_OUTPUT_BYTES, MAX_OUTPUT_BYTES);

    let mut results = Vec::with_capacity(planned.len());
    let mut mismatches = Vec::new();

    for entry in planned {
        let spec = CommandSpec {
            command: entry.command.clone(),
            cwd: entry.resolved_cwd,
            timeout,
            max_output_bytes,
        };
        let exec = runner.run(&spec)?;

        // Enforce output byte ceiling even if a custom/mock runner returned oversized slices.
        let stdout_slice = &exec.stdout[..exec.stdout.len().min(max_output_bytes)];
        let stderr_slice = &exec.stderr[..exec.stderr.len().min(max_output_bytes)];
        let truncated = exec.truncated
            || exec.stdout.len() > max_output_bytes
            || exec.stderr.len() > max_output_bytes;

        let stdout_sha256 = sha256_hex(stdout_slice);
        let stderr_sha256 = sha256_hex(stderr_slice);
        let output_sha256 = combined_sha256_hex(stdout_slice, stderr_slice);

        let expected_exit_code = 0;
        let actual_exit_code = if exec.timed_out { -1 } else { exec.exit_code };
        let (failing_recorded, primary_recorded) =
            select_primary_recorded(&entry.recorded_proofs, expected_exit_code);

        let mismatch_kind = if exec.timed_out {
            Some(CommandMismatchKind::TimedOut)
        } else if actual_exit_code != expected_exit_code {
            Some(CommandMismatchKind::ExitCodeMismatch)
        } else if failing_recorded.is_some() {
            Some(CommandMismatchKind::RecordedExitCodeMismatch)
        } else {
            None
        };

        let passed = mismatch_kind.is_none();

        if let Some(kind) = mismatch_kind {
            let recorded_exit_code = primary_recorded.map(|p| p.exit_code);
            let detail = format_mismatch_detail(
                &entry.command,
                kind,
                expected_exit_code,
                actual_exit_code,
                recorded_exit_code,
                timeout_secs,
            );
            mismatches.push(CommandMismatch {
                command: entry.command.clone(),
                working_dir_rel: entry.working_dir_rel,
                kind,
                expected_exit_code,
                actual_exit_code,
                recorded_exit_code,
                recorded_proof_id: primary_recorded.map(|p| p.id.clone()),
                timed_out: exec.timed_out,
                truncated,
                duration_ms: exec.duration_ms,
                actual_stdout_sha256: stdout_sha256.clone(),
                actual_stderr_sha256: stderr_sha256.clone(),
                actual_output_sha256: output_sha256.clone(),
                recorded_stdout_sha256: primary_recorded.map(|p| p.stdout_sha256.clone()),
                recorded_stderr_sha256: primary_recorded.map(|p| p.stderr_sha256.clone()),
                detail,
            });
        }

        results.push(VerifiedCommandResult {
            command: entry.command,
            expected_exit_code,
            actual_exit_code,
            stdout_sha256,
            stderr_sha256,
            output_sha256,
            duration_ms: exec.duration_ms,
            timed_out: exec.timed_out,
            truncated,
            passed,
        });
    }

    Ok(VerificationExecution {
        results,
        mismatches,
    })
}

fn all_results_passed(results: &[VerifiedCommandResult], mismatches: &[CommandMismatch]) -> bool {
    !results.is_empty()
        && mismatches.is_empty()
        && results
            .iter()
            .all(|r| r.passed && !r.timed_out && r.actual_exit_code == r.expected_exit_code)
}

/// Independently re-execute verification commands and return either a countersigned
/// passing [`VerifiedProof`] or a structured [`VerificationFailureReport`].
///
/// Failing or timed-out commands **never** mint a `VerifiedProof`; instead they return
/// [`VerificationOutcome::Failed`] carrying per-command mismatch diagnostics suitable for
/// emitting an additive `task.verification_failed` event.
pub fn verify_task_commands_outcome(
    request: &VerificationRequest<'_>,
    runner: &dyn CommandRunner,
) -> Result<VerificationOutcome, VerifyError> {
    let execution = execute_verification_plan(request, runner)?;

    if all_results_passed(&execution.results, &execution.mismatches) {
        let mut proof = VerifiedProof {
            id: request.proof_id.clone(),
            task_id: request.task_id.clone(),
            claim_id: request.claim_id.clone(),
            verifier_id: request.verifier_id.clone(),
            verified_at: request.verified_at,
            results: execution.results,
            all_passed: true,
            algorithm: String::new(),
            public_key: String::new(),
            signer_id: String::new(),
            signature: String::new(),
        };
        sign_verified_proof(request.signer, &mut proof)?;
        Ok(VerificationOutcome::Passed { proof })
    } else {
        let summary = format_failure_summary(execution.results.len(), &execution.mismatches);
        Ok(VerificationOutcome::Failed {
            report: VerificationFailureReport {
                task_id: request.task_id.clone(),
                claim_id: request.claim_id.clone(),
                verifier_id: request.verifier_id.clone(),
                verified_at: request.verified_at,
                results: execution.results,
                mismatches: execution.mismatches,
                summary,
            },
        })
    }
}

/// Independently re-execute verification commands and return a countersigned [`VerifiedProof`].
///
/// Guarantees `proof.all_passed == false` whenever any command fails, times out, or mismatches
/// declared passing exit codes (never mints a passing `VerifiedProof` on failure). Callers that
/// require structured per-command mismatch diagnostics without signing a failing proof (for
/// example, to emit an additive `task.verification_failed` event) should prefer
/// [`verify_task_commands_outcome`].
pub fn verify_task_commands(
    request: &VerificationRequest<'_>,
    runner: &dyn CommandRunner,
) -> Result<VerifiedProof, VerifyError> {
    let execution = execute_verification_plan(request, runner)?;
    let all_passed = all_results_passed(&execution.results, &execution.mismatches);

    let mut proof = VerifiedProof {
        id: request.proof_id.clone(),
        task_id: request.task_id.clone(),
        claim_id: request.claim_id.clone(),
        verifier_id: request.verifier_id.clone(),
        verified_at: request.verified_at,
        results: execution.results,
        all_passed,
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_verified_proof(request.signer, &mut proof)?;
    Ok(proof)
}
