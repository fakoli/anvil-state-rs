use crate::{Checked, GitError};
use anvil_core::{config::GIT_REDIRECTING_ENV, redact_text};
use std::{
    ffi::OsString,
    fmt, io,
    process::{Command, ExitStatus, Output},
};

pub(super) fn clear_repository_overrides(command: &mut Command) {
    clear_repository_overrides_with_keys(command, std::env::vars_os().map(|(key, _)| key));
}

pub(super) fn clear_repository_overrides_with_keys(
    command: &mut Command,
    keys: impl IntoIterator<Item = OsString>,
) {
    command.env("GIT_TERMINAL_PROMPT", "0");
    for name in GIT_REDIRECTING_ENV {
        command.env_remove(name);
    }
    for name in keys {
        let key = name.as_encoded_bytes();
        if key.starts_with(b"GIT_CONFIG_KEY_") || key.starts_with(b"GIT_CONFIG_VALUE_") {
            command.env_remove(name);
        }
    }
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
