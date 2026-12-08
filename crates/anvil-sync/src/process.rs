//! Hardened, zero-`unsafe` subprocess execution for external sync CLI transports (`bd`, `gh`).
//!
//! Security invariants:
//! - Absolute-`PATH`-only binary resolution (rejects relative/empty `PATH` entries like `.`).
//! - Strict allowlisted environment (`env_clear()` + explicit allowlist; never leaks ambient
//!   unrelated secrets or dynamic-loader / shell-hook variables).
//! - Hard wall-clock deadline (`Instant::now().checked_add`) with Unix `process_group(0)`
//!   isolation and `-pgid` `SIGKILL` before `child.wait()` (plus `taskkill /PID /T /F` on Windows).
//! - Bounded non-deadlocking stdout/stderr reader threads and stdin writer thread.
//! - Automatic secret redaction via `anvil_core::redact_text` on every error path.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::redact_text;

use crate::error::SyncError;
use crate::provider::sanitize_sync_text;

/// Default hard wall-clock timeout in seconds for external sync CLI commands.
pub const DEFAULT_CLI_TIMEOUT_SECS: u64 = 30;
/// Maximum permitted wall-clock timeout in seconds for external sync CLI commands.
pub const MAX_CLI_TIMEOUT_SECS: u64 = 120;
/// Maximum captured stdout bytes per CLI invocation (`4 MiB`).
pub const MAX_CLI_STDOUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum captured stderr bytes per CLI invocation (`256 KiB`).
pub const MAX_CLI_STDERR_BYTES: usize = 256 * 1024;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(250);
#[cfg(unix)]
const PGID_REAP_GRACE: Duration = Duration::from_millis(250);

/// Baseline non-secret environment variables safe to forward to CLI subprocesses.
pub const BASE_SAFE_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "SYSTEMROOT",
    "COMSPEC",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
];

/// Bounded result of one external CLI command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliCommandOutput {
    /// Exit code (`-1` if terminated by signal).
    pub exit_code: i32,
    /// UTF-8 stdout capture (bounded at [`MAX_CLI_STDOUT_BYTES`]).
    pub stdout: String,
    /// UTF-8 stderr capture (bounded at [`MAX_CLI_STDERR_BYTES`]).
    pub stderr: String,
    /// Whether stdout exceeded the capture cap and was truncated.
    pub stdout_truncated: bool,
    /// Whether stderr exceeded the capture cap and was truncated.
    pub stderr_truncated: bool,
    /// Observed wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// Configuration for running an external sync CLI binary (`bd` or `gh`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliExecSpec<'a> {
    /// Owning sync provider ID (for error diagnostics).
    pub provider_id: &'a str,
    /// Safe command label used in errors (never contains secret values).
    pub command_label: &'a str,
    /// Binary path or bare program name (`"bd"`, `"gh"`, or an absolute path).
    pub program: &'a Path,
    /// Explicit argv slice (passed directly via `Command::args`, never via shell).
    pub args: &'a [String],
    /// Optional stdin payload written safely on a worker thread.
    pub stdin_bytes: Option<&'a [u8]>,
    /// Optional working directory.
    pub working_dir: Option<&'a Path>,
    /// Additional provider-specific env var names allowed from the parent environment.
    pub extra_env_allowlist: &'a [&'a str],
    /// Hard wall-clock timeout in seconds (`1..=MAX_CLI_TIMEOUT_SECS`).
    pub timeout_secs: u64,
}

/// Resolve an explicit absolute executable path or look up a bare binary name in absolute `PATH`
/// directories only (ignoring empty or relative `PATH` entries like `.`).
pub fn resolve_safe_executable(program: &Path, provider_id: &str) -> Result<PathBuf, SyncError> {
    if program.as_os_str().is_empty() {
        return Err(SyncError::InvalidInput {
            field: "binary",
            reason: "executable path cannot be empty".to_owned(),
        });
    }

    if program.components().count() > 1 || program.is_absolute() {
        if !program.is_absolute() {
            return Err(SyncError::InvalidInput {
                field: "binary",
                reason: "explicit binary path must be absolute (relative paths are rejected)"
                    .to_owned(),
            });
        }
        verify_executable_file(program, provider_id)?;
        return Ok(program.to_path_buf());
    }

    let Some(name) = program.file_name() else {
        return Err(SyncError::InvalidInput {
            field: "binary",
            reason: "invalid executable name".to_owned(),
        });
    };

    let Some(path_var) = env::var_os("PATH") else {
        return Err(SyncError::ProviderUnavailable {
            provider_id: provider_id.to_owned(),
            detail: format!("PATH is unset; cannot locate '{}'", name.to_string_lossy()),
        });
    };

    for dir in env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        if let Some(candidate) = find_executable_in_dir(&dir, name) {
            return Ok(candidate);
        }
    }

    Err(SyncError::ProviderUnavailable {
        provider_id: provider_id.to_owned(),
        detail: format!(
            "executable '{}' not found on absolute PATH",
            name.to_string_lossy()
        ),
    })
}

fn find_executable_in_dir(dir: &Path, name: &OsStr) -> Option<PathBuf> {
    let direct = dir.join(name);
    if is_usable_executable(&direct) {
        return Some(direct);
    }
    #[cfg(windows)]
    {
        for ext in ["exe", "cmd", "bat"] {
            let mut candidate = direct.as_os_str().to_os_string();
            candidate.push(".");
            candidate.push(ext);
            let path = PathBuf::from(candidate);
            if is_usable_executable(&path) {
                return Some(path);
            }
        }
    }
    None
}

fn is_usable_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn verify_executable_file(path: &Path, provider_id: &str) -> Result<(), SyncError> {
    let meta = fs::metadata(path).map_err(|err| SyncError::ProviderUnavailable {
        provider_id: provider_id.to_owned(),
        detail: format!("cannot inspect executable '{}': {err}", path.display()),
    })?;
    if !meta.is_file() {
        return Err(SyncError::ProviderUnavailable {
            provider_id: provider_id.to_owned(),
            detail: format!("'{}' is not a regular executable file", path.display()),
        });
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(SyncError::ProviderUnavailable {
            provider_id: provider_id.to_owned(),
            detail: format!("'{}' is not executable", path.display()),
        });
    }
    Ok(())
}

/// Execute an external CLI command with timeout, process-group kill, scrubbed env, and bounded pipes.
pub fn run_cli_command(spec: &CliExecSpec<'_>) -> Result<CliCommandOutput, SyncError> {
    if spec.timeout_secs == 0 || spec.timeout_secs > MAX_CLI_TIMEOUT_SECS {
        return Err(SyncError::InvalidInput {
            field: "timeout_secs",
            reason: format!(
                "timeout_secs ({}) must be within 1..={MAX_CLI_TIMEOUT_SECS}",
                spec.timeout_secs
            ),
        });
    }

    let resolved = resolve_safe_executable(spec.program, spec.provider_id)?;
    let timeout = Duration::from_secs(spec.timeout_secs);
    let start = Instant::now();
    let Some(deadline) = start.checked_add(timeout) else {
        return Err(SyncError::InvalidInput {
            field: "timeout_secs",
            reason: "timeout overflowed monotonic clock".to_owned(),
        });
    };

    let mut cmd = Command::new(&resolved);
    cmd.args(spec.args)
        .env_clear()
        .stdin(if spec.stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for var in BASE_SAFE_ENV_VARS
        .iter()
        .chain(spec.extra_env_allowlist.iter())
    {
        if let Some(val) = env::var_os(var) {
            cmd.env(var, val);
        }
    }

    if let Some(cwd) = spec.working_dir {
        cmd.current_dir(cwd);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|err| SyncError::ProviderUnavailable {
        provider_id: spec.provider_id.to_owned(),
        detail: redact_text(&format!("failed to spawn '{}': {err}", spec.command_label)),
    })?;
    let pgid = child.id();

    let stdin_writer = if let Some(bytes) = spec.stdin_bytes {
        let owned = bytes.to_vec();
        child.stdin.take().map(|mut stdin| {
            thread::spawn(move || {
                let _ = stdin.write_all(&owned);
                let _ = stdin.flush();
            })
        })
    } else {
        None
    };

    let mut stdout_reader = child
        .stdout
        .take()
        .map(|pipe| spawn_bounded_reader(pipe, MAX_CLI_STDOUT_BYTES));
    let mut stderr_reader = child
        .stderr
        .take()
        .map(|pipe| spawn_bounded_reader(pipe, MAX_CLI_STDERR_BYTES));

    let mut timed_out = false;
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
                thread::sleep(remaining.min(POLL_INTERVAL));
            }
            Err(err) => {
                terminate_process_tree(&mut child, pgid);
                let _ = child.wait();
                wait_for_process_group_exit(pgid);
                if let Some(handle) = stdin_writer {
                    let _ = handle.join();
                }
                return Err(SyncError::ProviderUnavailable {
                    provider_id: spec.provider_id.to_owned(),
                    detail: redact_text(&format!(
                        "failed while waiting for '{}': {err}",
                        spec.command_label
                    )),
                });
            }
        }
    };

    if timed_out {
        wait_for_process_group_exit(pgid);
    }

    let drain_deadline = Instant::now()
        .checked_add(PIPE_DRAIN_GRACE)
        .unwrap_or(deadline);
    let (stdout_bytes, stdout_truncated) =
        collect_reader_bounded(stdout_reader.take(), drain_deadline, pgid);
    let (stderr_bytes, stderr_truncated) =
        collect_reader_bounded(stderr_reader.take(), drain_deadline, pgid);

    if let Some(handle) = stdin_writer {
        // Only join if not timed out (a killed/blocked stdin writer exits promptly once pipe closes).
        if !timed_out {
            let _ = handle.join();
        }
    }

    if timed_out {
        return Err(SyncError::ProviderCommandTimedOut {
            provider_id: spec.provider_id.to_owned(),
            command: spec.command_label.to_owned(),
            timeout_secs: spec.timeout_secs,
        });
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let exit_code = exit_status.and_then(|s| s.code()).unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    Ok(CliCommandOutput {
        exit_code,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        duration_ms,
    })
}

/// Format a redacted, bounded failure detail string from CLI stderr/stdout.
#[must_use]
pub fn format_cli_failure_detail(output: &CliCommandOutput) -> String {
    let raw = if !output.stderr.trim().is_empty() {
        output.stderr.as_str()
    } else {
        output.stdout.as_str()
    };
    let cleaned = sanitize_sync_text(raw, 512);
    if cleaned.is_empty() {
        format!("exit code {}", output.exit_code)
    } else {
        cleaned
    }
}

struct PipeReader {
    rx: mpsc::Receiver<Result<(Vec<u8>, bool), std::io::Error>>,
    handle: thread::JoinHandle<()>,
}

fn spawn_bounded_reader<R>(mut reader: R, max_bytes: usize) -> PipeReader
where
    R: Read + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => {
                    let _ = tx.send(Ok((buf, truncated)));
                    return;
                }
                Ok(n) => {
                    if buf.len() < max_bytes {
                        let keep = n.min(max_bytes - buf.len());
                        buf.extend_from_slice(&chunk[..keep]);
                        if keep < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = tx.send(Err(err));
                    return;
                }
            }
        }
    });
    PipeReader { rx, handle }
}

fn collect_reader_bounded(
    reader: Option<PipeReader>,
    drain_deadline: Instant,
    pgid: u32,
) -> (Vec<u8>, bool) {
    let Some(reader) = reader else {
        return (Vec::new(), false);
    };
    let remaining = drain_deadline.saturating_duration_since(Instant::now());
    match reader.rx.recv_timeout(remaining) {
        Ok(Ok(out)) => {
            let _ = reader.handle.join();
            out
        }
        Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = reader.handle.join();
            (Vec::new(), false)
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // A detached grandchild may still hold the pipe open; kill the process group
            // again and wait briefly, then detach rather than hanging forever.
            terminate_process_group(pgid);
            match reader.rx.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok(out)) => {
                    let _ = reader.handle.join();
                    out
                }
                _ => (Vec::new(), true),
            }
        }
    }
}

fn terminate_process_tree(child: &mut Child, pgid: u32) {
    // Kill the process group BEFORE `child.wait()` reaps the leader so PGID is never recycled.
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
    // Never signal PGID 0 (caller's process group) or PGID 1 (`-1` signals all user processes).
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
}

fn wait_for_process_group_exit(pgid: u32) {
    #[cfg(unix)]
    {
        let Some(deadline) = Instant::now().checked_add(PGID_REAP_GRACE) else {
            return;
        };
        while Instant::now() < deadline {
            match signal_process_group(pgid, "0") {
                Some(true) => thread::sleep(POLL_INTERVAL),
                Some(false) | None => break,
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}
