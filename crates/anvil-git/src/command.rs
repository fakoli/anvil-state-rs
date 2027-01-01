use crate::{Checked, GitError};
use anvil_core::redact_text;
use std::{
    fmt, io,
    process::{Command, ExitStatus, Output},
};

pub(super) fn clear_repository_overrides(command: &mut Command) {
    for name in [
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_DIR",
    ] {
        command.env_remove(name);
    }
    command.env("GIT_TERMINAL_PROMPT", "0");
}

pub(super) fn arguments(args: &[&str]) -> Vec<String> {
    args.iter().map(ToString::to_string).collect()
}
pub(super) fn failure(args: &[&str], exit_code: i32, error: impl fmt::Display) -> GitError {
    GitError::GitCommandFailed {
        exit_code,
        args: arguments(args),
        stderr: redact_text(&error.to_string()),
    }
}
pub(super) fn success(args: &[&str], status: ExitStatus, stderr: &[u8]) -> Checked<()> {
    if status.success() {
        Ok(())
    } else {
        Err(failure(
            args,
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(stderr),
        ))
    }
}
pub(super) fn checked_stdout(args: &[&str], result: io::Result<Output>) -> Checked<Vec<u8>> {
    let output = result.map_err(|e| failure(args, -1, e))?;
    success(args, output.status, &output.stderr)?;
    Ok(output.stdout)
}
