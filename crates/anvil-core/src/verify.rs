//! Local command execution engine for Anvil State-RS.
//!
//! Executes pinned local check commands inside isolated process groups with
//! scrubbed child environments, hard wall-clock timeouts, and bounded output capture.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Child;
use std::process::{ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use process_wrap::std::{ChildWrapper, CommandWrap, JobObject, KillOnDrop};

use crate::error::VerifyError;
use crate::redact::redact_text;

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

/// Pure abstraction over command execution for deterministic unit testing and bounded OS runs.
pub trait CommandRunner {
    /// Execute a command specification and capture its bounded outcome.
    fn run(&self, spec: &CommandSpec) -> Result<CommandExecution, VerifyError>;
}

/// Bounded local OS subprocess runner using `/bin/sh -c` (Unix) / `cmd /C` (Windows)
/// with scrubbed child environments (removing inherited test-runner, interpreter,
/// shell-startup, dynamic-linker, and unsafe git overrides), isolated process trees
/// (`process_group(0)` on Unix; Windows Job Objects with `KILL_ON_JOB_CLOSE` on Windows),
/// hard wall-clock timeouts, bounded output capture, and leak-free process-tree termination.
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

        let mut child = ManagedChild::spawn(cmd).map_err(|source| VerifyError::CommandIo {
            command: redact_text(&spec.command),
            source,
        })?;
        let pgid = child.id();

        let max_bytes = spec.max_output_bytes.min(MAX_OUTPUT_BYTES);
        let mut stdout_reader = child
            .take_stdout()
            .map(|reader| spawn_bounded_reader(reader, max_bytes));
        let mut stderr_reader = child
            .take_stderr()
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
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort reap after kill while returning original try_wait IO error"
                    )]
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
                        terminate_process_tree(&mut child, pgid);
                        #[cfg(windows)]
                        {
                            #[allow(
                                clippy::let_underscore_must_use,
                                reason = "best-effort job-object reap after stdout-reader timeout termination"
                            )]
                            let _ = child.wait();
                        }
                    }
                }
            }
            if !timed_out && let Some(reader) = stderr_reader.take() {
                match collect_reader_until(reader, deadline, &spec.command)? {
                    ReaderWait::Done(out) => stderr_out = Some(out),
                    ReaderWait::TimedOut(pending) => {
                        stderr_reader = Some(pending);
                        timed_out = true;
                        terminate_process_tree(&mut child, pgid);
                        #[cfg(windows)]
                        {
                            #[allow(
                                clippy::let_underscore_must_use,
                                reason = "best-effort job-object reap after stderr-reader timeout termination"
                            )]
                            let _ = child.wait();
                        }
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
        #[allow(
            clippy::let_underscore_must_use,
            reason = "receiver may already be dropped after timeout drain grace window"
        )]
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
            #[allow(
                clippy::let_underscore_must_use,
                reason = "reader thread already sent output; join only reaps thread handle"
            )]
            let _ = reader.handle.join();
            Ok(ReaderWait::Done(out))
        }
        Ok(Err(source)) => {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "reader thread already sent IO error; join only reaps thread handle"
            )]
            let _ = reader.handle.join();
            Err(VerifyError::CommandIo {
                command: redact_text(command),
                source,
            })
        }
        Err(mpsc::RecvTimeoutError::Timeout) => Ok(ReaderWait::TimedOut(reader)),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "reader channel disconnected; returning reader_panic_error after reaping thread"
            )]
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
            #[allow(
                clippy::let_underscore_must_use,
                reason = "reader thread already sent drained output; join only reaps thread handle"
            )]
            let _ = reader.handle.join();
            Ok(out)
        }
        Ok(Err(source)) => {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "reader thread already sent IO error; join only reaps thread handle"
            )]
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
            #[allow(
                clippy::let_underscore_must_use,
                reason = "reader channel disconnected; returning reader_panic_error after reaping thread"
            )]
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

#[cfg(windows)]
struct ManagedChild(Box<dyn ChildWrapper>);

#[cfg(not(windows))]
struct ManagedChild(Child);

impl ManagedChild {
    fn spawn(cmd: Command) -> std::io::Result<Self> {
        #[cfg(windows)]
        {
            let mut wrapped = CommandWrap::from(cmd);
            wrapped.wrap(JobObject);
            wrapped.wrap(KillOnDrop);
            wrapped.spawn().map(Self)
        }
        #[cfg(not(windows))]
        {
            let mut cmd = cmd;
            cmd.spawn().map(Self)
        }
    }

    fn id(&self) -> u32 {
        self.0.id()
    }

    fn take_stdout(&mut self) -> Option<ChildStdout> {
        #[cfg(windows)]
        {
            self.0.stdout().take()
        }
        #[cfg(not(windows))]
        {
            self.0.stdout.take()
        }
    }

    fn take_stderr(&mut self) -> Option<ChildStderr> {
        #[cfg(windows)]
        {
            self.0.stderr().take()
        }
        #[cfg(not(windows))]
        {
            self.0.stderr.take()
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.0.try_wait()
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.0.wait()
    }

    #[cfg(windows)]
    fn start_kill(&mut self) -> std::io::Result<()> {
        self.0.start_kill()
    }

    #[cfg(not(windows))]
    fn kill(&mut self) -> std::io::Result<()> {
        self.0.kill()
    }
}

fn terminate_process_tree(child: &mut ManagedChild, pgid: u32) {
    #[cfg(windows)]
    {
        // Terminate the entire Windows Job Object (leader + all descendants, even if the
        // direct child already exited). Fall back to `%SystemRoot%\System32\taskkill.exe`
        // only if `TerminateJobObject` fails while the leader handle is still open.
        if child.start_kill().is_err() {
            terminate_process_group(pgid);
        }
    }
    #[cfg(not(windows))]
    {
        // Signal the entire process group BEFORE `child.wait()` reaps the leader so `pgid`
        // is guaranteed unrecycled by the OS.
        terminate_process_group(pgid);
        #[allow(
            clippy::let_underscore_must_use,
            reason = "child may already have exited after process-group SIGKILL"
        )]
        let _ = child.kill();
    }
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

#[cfg(windows)]
fn resolve_taskkill_binary() -> PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let candidate = PathBuf::from(root).join("System32").join("taskkill.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("taskkill.exe")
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
                reason = "best-effort Windows process-tree kill; process may already have exited"
            )]
            let _ = Command::new(resolve_taskkill_binary())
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
