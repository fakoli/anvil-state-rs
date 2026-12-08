//! Independent command re-execution verification engine (`S1` moat).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::canonical::sha256_hex;
use crate::error::VerifyError;
use crate::ids::{ActorId, ClaimId, ProofId, TaskId};
use crate::models::{CommandProof, VerificationContract, VerifiedCommandResult, VerifiedProof};
use crate::signing::{SignerKey, sign_verified_proof};
use crate::time::Timestamp;

type BoundedOutput = (Vec<u8>, bool);
type ReaderHandle = thread::JoinHandle<std::io::Result<BoundedOutput>>;

/// Bounded command execution request passed to a [`CommandRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Literal shell command string.
    pub command: String,
    /// Working directory for execution.
    pub cwd: PathBuf,
    /// Wall-clock timeout before forcibly terminating the subprocess.
    pub timeout: Duration,
    /// Maximum bytes captured per stream (`stdout` / `stderr`).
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

/// Bounded local OS subprocess runner using `sh -c` (Unix) / `cmd /C` (Windows).
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalCommandRunner;

impl CommandRunner for LocalCommandRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandExecution, VerifyError> {
        let start = Instant::now();
        let mut cmd = build_shell_command(&spec.command);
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
            command: spec.command.clone(),
            source,
        })?;

        let max_bytes = spec.max_output_bytes;
        let stdout_handle = child
            .stdout
            .take()
            .map(|reader| thread::spawn(move || read_bounded(reader, max_bytes)));
        let stderr_handle = child
            .stderr
            .take()
            .map(|reader| thread::spawn(move || read_bounded(reader, max_bytes)));

        let deadline = start + spec.timeout;
        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        terminate_process_tree(&mut child);
                        break child.wait().ok();
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(source) => {
                    terminate_process_tree(&mut child);
                    let _ = child.wait();
                    return Err(VerifyError::CommandIo {
                        command: spec.command.clone(),
                        source,
                    });
                }
            }
        };

        let (stdout, stdout_truncated) = join_reader(stdout_handle, &spec.command)?;
        let (stderr, stderr_truncated) = join_reader(stderr_handle, &spec.command)?;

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

fn terminate_process_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let pgid = format!("-{}", child.id());
        let _ = Command::new("kill")
            .args(["-s", "KILL", "--", &pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

fn build_shell_command(command: &str) -> Command {
    #[cfg(unix)]
    {
        let mut cmd = Command::new("sh");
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

fn join_reader(
    handle: Option<ReaderHandle>,
    command: &str,
) -> Result<BoundedOutput, VerifyError> {
    let Some(h) = handle else {
        return Ok((Vec::new(), false));
    };
    match h.join() {
        Ok(Ok(res)) => Ok(res),
        Ok(Err(source)) => Err(VerifyError::CommandIo {
            command: command.to_owned(),
            source,
        }),
        Err(_) => Err(VerifyError::CommandIo {
            command: command.to_owned(),
            source: std::io::Error::other("output reader thread terminated unexpectedly"),
        }),
    }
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

/// Independently re-execute verification commands and return a countersigned `VerifiedProof`.
pub fn verify_task_commands(
    request: &VerificationRequest<'_>,
    runner: &dyn CommandRunner,
) -> Result<VerifiedProof, VerifyError> {
    let mut seen = BTreeSet::new();
    let mut ordered_commands = Vec::new();

    for cmd in &request.contract.required_commands {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() && seen.insert(cmd.clone()) {
            ordered_commands.push(cmd.clone());
        }
    }
    for recorded in request.recorded_proofs {
        let trimmed = recorded.command.trim();
        if !trimmed.is_empty() && seen.insert(recorded.command.clone()) {
            ordered_commands.push(recorded.command.clone());
        }
    }

    if ordered_commands.is_empty() {
        return Err(VerifyError::NoCommands);
    }

    let timeout = Duration::from_secs(request.contract.max_command_timeout_secs.max(1));
    let max_output_bytes = request.contract.max_output_bytes.max(1024);

    let mut results = Vec::with_capacity(ordered_commands.len());
    for command in ordered_commands {
        let spec = CommandSpec {
            command: command.clone(),
            cwd: request.cwd.clone(),
            timeout,
            max_output_bytes,
        };
        let exec = runner.run(&spec)?;
        let stdout_sha256 = sha256_hex(&exec.stdout);
        let stderr_sha256 = sha256_hex(&exec.stderr);
        let mut combined = Vec::with_capacity(exec.stdout.len() + exec.stderr.len());
        combined.extend_from_slice(&exec.stdout);
        combined.extend_from_slice(&exec.stderr);
        let output_sha256 = sha256_hex(&combined);
        let passed = !exec.timed_out && exec.exit_code == 0;

        results.push(VerifiedCommandResult {
            command,
            expected_exit_code: 0,
            actual_exit_code: exec.exit_code,
            stdout_sha256,
            stderr_sha256,
            output_sha256,
            duration_ms: exec.duration_ms,
            timed_out: exec.timed_out,
            truncated: exec.truncated,
            passed,
        });
    }

    let all_passed = !results.is_empty() && results.iter().all(|r| r.passed);
    let mut proof = VerifiedProof {
        id: request.proof_id.clone(),
        task_id: request.task_id.clone(),
        claim_id: request.claim_id.clone(),
        verifier_id: request.verifier_id.clone(),
        verified_at: request.verified_at,
        results,
        all_passed,
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_verified_proof(request.signer, &mut proof)?;
    Ok(proof)
}
