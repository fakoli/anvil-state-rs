//! CLI and MCP must read the same disposable repository and state directory.
use std::fs;
use std::process::Command;

use anvil_core::{ActorId, Timestamp};
use tempfile::TempDir;

pub fn actor(name: &str) -> ActorId {
    ActorId::new(name).unwrap()
}

pub fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
}

pub struct TimelineWorkspace {
    pub root: TempDir,
}

impl TimelineWorkspace {
    pub fn new() -> Self {
        let root = TempDir::new().unwrap();
        for dir in ["repo", "state", "home"] {
            fs::create_dir(root.path().join(dir)).unwrap();
        }
        let workspace = Self { root };
        let repo = workspace.root.path().join("repo");
        let git = |args: &[&str]| {
            let out = workspace
                .isolated("git")
                .current_dir(&repo)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@example.test"]);
        git(&["config", "user.name", "Timeline CLI Test"]);
        fs::write(repo.join("README.md"), "# Timeline CLI Fixture\n").unwrap();
        git(&["add", "README.md"]);
        git(&["commit", "-q", "-m", "init"]);
        workspace
    }

    fn isolated(&self, program: &str) -> Command {
        let home = self.root.path().join("home");
        let mut cmd = Command::new(program);
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &home)
            .env("USERPROFILE", &home);
        cmd
    }

    pub fn command(&self) -> Command {
        let mut cmd = self.isolated(env!("CARGO_BIN_EXE_anvil-rs"));
        cmd.arg("--cwd")
            .arg(self.root.path().join("repo"))
            .arg("--state-dir")
            .arg(self.root.path().join("state"));
        cmd
    }

    pub fn run(&self, args: &[&str]) -> (bool, String, String) {
        let output = self.command().args(args).output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}
