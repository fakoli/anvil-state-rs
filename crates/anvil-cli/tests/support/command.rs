//! Build a fresh subprocess for every invocation so a test can override its
//! environment without changing the next command or another parallel test.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

pub fn isolate_cli(cmd: &mut Command) {
    let prefixes = [
        "GIT_",
        "ANVIL_",
        "CLAUDE",
        "CODEX_",
        "ANTIGRAVITY_",
        "AGY_",
        "PI_",
        "XDG_",
    ];
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if prefixes.iter().any(|prefix| name.starts_with(prefix)) {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1").env(
        "GIT_CONFIG_GLOBAL",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
    );
}

pub fn isolated_command(program: &str, cwd: &Path, home: &Path) -> Command {
    let mut cmd = Command::new(program);
    isolate_cli(&mut cmd);
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home);
    cmd
}

pub trait CliCommand: Sized {
    fn with_env(self, env: &[(&str, &str)]) -> Self;

    fn run(self, args: &[&str]) -> (bool, Value, String, String);

    #[track_caller]
    fn json(self, args: &[&str]) -> Value;

    #[track_caller]
    fn refused(self, args: &[&str]) -> Value;
}

impl CliCommand for Command {
    fn with_env(mut self, env: &[(&str, &str)]) -> Self {
        self.envs(env.iter().copied());
        self
    }

    fn run(mut self, args: &[&str]) -> (bool, Value, String, String) {
        let output = self.args(args).output().expect("spawn anvil-rs");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let parsed = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
        (output.status.success(), parsed, stdout, stderr)
    }

    fn json(self, args: &[&str]) -> Value {
        checked_json(self, args, true)
    }

    fn refused(self, args: &[&str]) -> Value {
        checked_json(self, args, false)
    }
}

#[track_caller]
pub fn checked_json(mut cmd: Command, args: &[&str], expected_success: bool) -> Value {
    cmd.arg("--json");
    let (success, json, stdout, stderr) = cmd.run(args);
    assert_eq!(
        success, expected_success,
        "anvil-rs {args:?}\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        json["ok"], expected_success,
        "anvil-rs {args:?}\nstdout: {stdout}\nstderr: {stderr}"
    );
    json
}
