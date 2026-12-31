use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

use crate::command::{CliCommand, isolated_command};

pub fn cli(repo: &Path, home: &Path) -> Command {
    let mut cmd = isolated_command(env!("CARGO_BIN_EXE_anvil-rs"), repo, home);
    cmd.arg("--cwd").arg(repo);
    cmd
}

#[track_caller]
pub fn with_stdin(cmd: &mut Command, input: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[track_caller]
pub fn unhealthy_report(repo: &Path, home: &Path) -> Value {
    // A successful diagnosis of an unhealthy store returns a data envelope
    // and exits nonzero. A command error would not exercise the checks.
    let (ok, report, stdout, stderr) = cli(repo, home).run(&["--json", "doctor"]);
    assert!(!ok, "expected unhealthy state: {stdout} {stderr}");
    assert_eq!(report["ok"], true, "{stdout} {stderr}");
    assert_eq!(report["data"]["healthy"], false, "{report}");
    report
}

#[track_caller]
pub fn finding<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["check"] == name)
        .unwrap_or_else(|| panic!("missing {name} finding: {report}"))
}

pub fn sample_prd_markdown(title: &str) -> String {
    format!(
        r#"# {title}

## Summary

Deterministic local state management.

## Goals

- Keep state recovery safe and explicit.

## Requirements

- **R001:** Deterministic local state management.

## Features

### F001: Core

## Tasks

### T001: Implement feature
**Feature:** F001
**Acceptance Criteria:**
- Feature passes tests
**Likely Files:** `src/lib.rs`
**Verification:**
- `test -f README.md`
"#
    )
}

pub fn setup_workspace(title: &str) -> (TempDir, PathBuf, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("README.md"), "# Test Repo\n").unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "dev@example.test"],
        &["config", "user.name", "Dev User"],
        &["add", "README.md"],
        &["commit", "-m", "init"],
    ] {
        let out = isolated_command("git", &repo, &home)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let init = cli(&repo, &home).json(&["--actor", "lead", "init"]);
    let state_dir = PathBuf::from(init["data"]["state_dir"].as_str().unwrap());
    fs::write(repo.join("prd.md"), sample_prd_markdown(title)).unwrap();
    for args in [
        &["--actor", "lead", "prd", "parse"][..],
        &["--actor", "lead", "prd", "approve"],
        &["--actor", "lead", "plan"],
    ] {
        cli(&repo, &home).json(args);
    }
    (tmp, home, repo, state_dir)
}
