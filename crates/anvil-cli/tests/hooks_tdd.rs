#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use anvil_core::{ActorId, ClaimId, TaskId, Timestamp};
use anvil_store::{ClaimIdentity, ClaimTaskInput, ClaimView, RecordProgressInput, Store};
use serde_json::{Value, json};

fn anvil_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_anvil-rs"))
}

fn run_cli_with_env_and_stdin(
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
    args: &[&str],
    stdin_payload: Option<&str>,
) -> (Option<i32>, Value, String, String) {
    let mut cmd = anvil_bin();
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for key in [
        "ANVIL_ROOT",
        "ANVIL_RS_STATE_DIR",
        "ANVIL_STATE_LAYOUT",
        "ANVIL_PRD",
        "ANVIL_ACTOR",
        "ANVIL_GATE_ACTOR",
        "ANVIL_HARNESS",
        "ANVIL_CLAIM_ID",
        "ANVIL_SESSION_ID",
        "ANVIL_SESSION_TAG",
        "CLAUDE_CODE",
        "CLAUDECODE",
        "CLAUDE_CODE_SESSION_ID",
        "CODEX_SESSION_ID",
        "CODEX_CLI",
        "ANTIGRAVITY_SESSION_ID",
        "AGY_SESSION_ID",
        "PI_SESSION_ID",
        "PI_CODING_AGENT",
    ] {
        cmd.env_remove(key);
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input.as_bytes()).unwrap();
    } else {
        drop(child.stdin.take());
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    (output.status.code(), parsed, stdout, stderr)
}

fn sample_prd_markdown(title: &str) -> String {
    format!(
        r#"# Project: {title}

## Summary

Clean-slate sample PRD for T013 hook, gate-check, describe, and doctor TDD tests.

## Goals

- Deliver deterministic sub-10ms native hooks and read-only gates.

## Non-Goals

- No external network calls.

## Assumptions

### A001: Hooks remain non-blocking and silent outside initialized projects.

**Rationale:** Zero noise and zero cross-workspace leakage.

**Requirements:** R001

## Requirements

- R001: Implement coalesced native hooks, read-only gate-check, describe, and doctor.

## Acceptance Criteria

- All verification commands pass cleanly.

## Features

### F001: Native Hooks & Diagnostics

Coalesced hooks and health diagnostics.

**Requirements:** R001

## Tasks

### T001: Implement core hook engine

**Feature:** F001
**Priority:** high
**Likely files:** src/core.rs

Implement core hook engine.

**Acceptance criteria:**

- Verification commands pass cleanly.

**Verification:**

- `printf 'core-ok'`
"#
    )
}

fn init_project_with_ready_task(home: &str, repo: &Path, name: &str) -> String {
    let repo_s = repo.to_str().unwrap();
    let (code, init_json, stdout, stderr) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "init", "--name", name,
        ],
        None,
    );
    assert_eq!(code, Some(0), "init failed: {stdout} / {stderr}");
    let state_dir = init_json["data"]["state_dir"].as_str().unwrap().to_owned();

    fs::write(repo.join("prd.md"), sample_prd_markdown(name)).unwrap();
    for step in [
        &["prd", "parse"][..],
        &["prd", "review"][..],
        &["prd", "review", "--approve"][..],
        &["plan"][..],
        &["review", "tasks", "--ready"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(step);
        let (c, _, out, err) = run_cli_with_env_and_stdin(None, &[("HOME", home)], &full, None);
        assert_eq!(c, Some(0), "setup {step:?} failed: {out} / {err}");
    }
    state_dir
}

#[test]
fn hooks_uninitialized_directory_exits_zero_with_zero_bytes_stdout_and_stderr() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let untracked = temp.path().join("untracked-dir");
    let tracked_other = temp.path().join("tracked-other");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&untracked).unwrap();
    fs::create_dir_all(&tracked_other).unwrap();
    let home = fake_home.to_str().unwrap();
    let _ = init_project_with_ready_task(home, &tracked_other, "Other Repo");

    let untracked_s = untracked.to_str().unwrap();
    let tracked_other_s = tracked_other.to_str().unwrap();
    let untracked_file = untracked.join("notes.rs");

    // Claude/Codex snake_case payloads in uninitialized dir (even with stale ANVIL_ROOT set!).
    let claude_session = json!({ "cwd": untracked_s, "session_id": "sess-uninit" }).to_string();
    let claude_edit = json!({
        "cwd": untracked_s,
        "session_id": "sess-uninit",
        "tool_name": "Edit",
        "tool_input": { "file_path": untracked_file.to_str().unwrap() }
    })
    .to_string();
    let claude_bash = json!({
        "cwd": untracked_s,
        "session_id": "sess-uninit",
        "tool_name": "Bash",
        "tool_input": { "command": "cargo test -p foo" },
        "tool_response": { "exit_code": 0, "stdout": "ok", "stderr": "" }
    })
    .to_string();

    // Antigravity camelCase payloads targeting the uninitialized dir.
    let agy_session = json!({
        "conversationId": "conv-uninit",
        "workspacePaths": [untracked_s]
    })
    .to_string();
    let agy_edit = json!({
        "conversationId": "conv-uninit",
        "workspacePaths": [untracked_s],
        "toolCall": {
            "name": "edit_file",
            "args": { "Path": untracked_file.to_str().unwrap() }
        }
    })
    .to_string();
    let agy_bash = json!({
        "conversationId": "conv-uninit",
        "workspacePaths": [untracked_s],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "pytest -q", "Cwd": untracked_s }
        }
    })
    .to_string();

    for (sub, payload) in [
        ("session-start", claude_session.as_str()),
        ("post-edit", claude_edit.as_str()),
        ("post-bash", claude_bash.as_str()),
        ("pre-edit", claude_edit.as_str()),
        ("heartbeat", claude_session.as_str()),
        ("session-start", agy_session.as_str()),
        ("post-edit", agy_edit.as_str()),
        ("post-bash", agy_bash.as_str()),
    ] {
        let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
            Some(&untracked),
            &[("HOME", home), ("ANVIL_ROOT", tracked_other_s)],
            &["hook", sub],
            Some(payload),
        );
        assert_eq!(
            code,
            Some(0),
            "hook {sub} in uninitialized dir must exit 0; stdout={stdout:?} stderr={stderr:?}"
        );
        assert!(
            stdout.is_empty(),
            "hook {sub} in uninitialized dir must emit 0 stdout bytes, got: {stdout:?}"
        );
        assert!(
            stderr.is_empty(),
            "hook {sub} in uninitialized dir must emit 0 stderr bytes, got: {stderr:?}"
        );
    }
}

#[test]
fn hooks_session_start_speaks_claude_and_antigravity_envelopes_without_install_skew() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let rust_repo = temp.path().join("rust-proj");
    let py_repo = temp.path().join("py-proj");
    let scratch = temp.path().join("unrelated-cwd");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&rust_repo).unwrap();
    fs::create_dir_all(&py_repo).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    fs::write(rust_repo.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
    fs::write(py_repo.join("pyproject.toml"), "[project]\nname=\"demo\"\n").unwrap();

    let home = fake_home.to_str().unwrap();
    let rust_state = init_project_with_ready_task(home, &rust_repo, "Rust Engine");
    let _py_state = init_project_with_ready_task(home, &py_repo, "Python Service");

    // 1. Claude/Codex SessionStart targeting rust_repo even when CWD is scratch and ANVIL_ROOT is py_repo!
    let claude_payload = json!({
        "cwd": rust_repo.to_str().unwrap(),
        "session_id": "claude-sess-1"
    })
    .to_string();
    let (code, parsed, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&scratch),
        &[("HOME", home), ("ANVIL_ROOT", py_repo.to_str().unwrap())],
        &["hook", "session-start"],
        Some(&claude_payload),
    );
    assert_eq!(code, Some(0), "stdout={stdout} stderr={stderr}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(
        parsed["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let ctx = parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or_default();
    assert!(ctx.contains("Rust Engine"), "missing project name: {ctx}");
    assert!(
        ctx.contains("Rust"),
        "missing detected Rust language: {ctx}"
    );
    assert!(
        !ctx.to_ascii_lowercase().contains("install-skew") && !ctx.contains("plugin.json"),
        "native hook must never emit install-skew / plugin manifest warnings: {ctx}"
    );

    // 2. Antigravity SessionStart targeting py_repo!
    let agy_payload = json!({
        "conversationId": "agy-conv-42",
        "workspacePaths": [py_repo.to_str().unwrap()]
    })
    .to_string();
    let (code, parsed, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&scratch),
        &[("HOME", home), ("ANVIL_ROOT", rust_repo.to_str().unwrap())],
        &["hook", "session-start"],
        Some(&agy_payload),
    );
    assert_eq!(code, Some(0), "stdout={stdout} stderr={stderr}");
    assert!(stderr.is_empty());
    let agy_msg = parsed["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap_or_default();
    assert!(
        agy_msg.contains("Python Service"),
        "missing project name in Antigravity envelope: {agy_msg}"
    );
    assert!(
        agy_msg.contains("Python"),
        "missing detected Python language: {agy_msg}"
    );
    assert!(!agy_msg.to_ascii_lowercase().contains("install-skew"));

    // 3. Corrupt DB / malformed stdin MUST still exit 0 (strict non-blocking)!
    fs::write(Path::new(&rust_state).join("state.db"), b"not-a-sqlite-db").unwrap();
    let (code, _, _, stderr) = run_cli_with_env_and_stdin(
        Some(&rust_repo),
        &[("HOME", home)],
        &["hook", "session-start"],
        Some("{invalid-json"),
    );
    assert_eq!(code, Some(0), "hook must stay non-blocking on errors");
    assert!(stderr.is_empty(), "hook error must not pollute stderr");
}

#[test]
fn hooks_post_edit_coalesces_file_change_and_heartbeat_scoped_to_target_path() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo_a = temp.path().join("repo-a");
    let repo_b = temp.path().join("repo-b");
    let scratch = temp.path().join("scratch");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();
    fs::create_dir_all(&scratch).unwrap();
    fs::write(repo_b.join("Cargo.toml"), "[package]\nname=\"b\"\n").unwrap();
    fs::create_dir_all(repo_b.join("src")).unwrap();
    let target_file = repo_b.join("src").join("core.rs");
    fs::write(&target_file, "pub fn ok() {}\n").unwrap();

    let home = fake_home.to_str().unwrap();
    let state_a = init_project_with_ready_task(home, &repo_a, "Repo A");
    let _state_b = init_project_with_ready_task(home, &repo_b, "Repo B");

    // Claim T001 in repo_b as `builder-b` with session_id `sess-b-1`.
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home), ("ANVIL_SESSION_ID", "sess-b-1")],
        &[
            "--cwd",
            repo_b.to_str().unwrap(),
            "--json",
            "--actor",
            "builder-b",
            "claim",
            "T001",
            "--claim-id",
            "CLM-EDIT1",
        ],
        None,
    );
    assert_eq!(code, Some(0), "claim failed: {out} / {err}");

    let events_a_before = fs::read_to_string(Path::new(&state_a).join("events.jsonl")).unwrap();

    // Run coalesced `hook post-edit` from unrelated CWD with ANVIL_ROOT pointing to repo_a!
    // Target path points into repo_b -> MUST resolve repo_b, record file progress, AND renew lease!
    let edit_payload = json!({
        "cwd": scratch.to_str().unwrap(),
        "session_id": "sess-b-1",
        "tool_name": "Edit",
        "tool_input": { "file_path": target_file.to_str().unwrap() }
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&scratch),
        &[
            ("HOME", home),
            ("ANVIL_ROOT", repo_a.to_str().unwrap()),
            ("ANVIL_ACTOR", "builder-b"),
            ("ANVIL_CLAIM_ID", "CLM-EDIT1"),
        ],
        &["hook", "post-edit"],
        Some(&edit_payload),
    );
    assert_eq!(code, Some(0), "post-edit failed: {stdout} / {stderr}");
    assert!(
        stdout.is_empty(),
        "Claude post-edit should stay silent: {stdout}"
    );
    assert!(
        stderr.is_empty(),
        "post-edit stderr must stay empty: {stderr}"
    );

    // repo_a MUST be completely untouched!
    let events_a_after = fs::read_to_string(Path::new(&state_a).join("events.jsonl")).unwrap();
    assert_eq!(
        events_a_before, events_a_after,
        "repo_a must never be polluted"
    );

    // repo_b T001 MUST now be `in_progress` AND claim renewed_count >= 1 from the single invocation!
    let (code, show_json, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_b.to_str().unwrap(),
            "--json",
            "--full",
            "show",
            "T001",
        ],
        None,
    );
    assert_eq!(code, Some(0));
    assert_eq!(show_json["data"]["status"], "in_progress");
    let renewed_count = show_json["data"]["active_claim"]["renewed_count"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        renewed_count >= 1,
        "coalesced post-edit must record progress + renew lease in one call: {show_json}"
    );

    // Antigravity post-edit envelope ALSO resolves target path cleanly and emits `{}` on initialized repo!
    let agy_edit = json!({
        "conversationId": "sess-b-1",
        "workspacePaths": [repo_a.to_str().unwrap()],
        "toolCall": {
            "name": "edit_file",
            "args": { "TargetFile": target_file.to_str().unwrap() }
        }
    })
    .to_string();
    let (code, parsed, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&scratch),
        &[
            ("HOME", home),
            ("ANVIL_ACTOR", "builder-b"),
            ("ANVIL_CLAIM_ID", "CLM-EDIT1"),
        ],
        &["hook", "post-edit"],
        Some(&agy_edit),
    );
    assert_eq!(code, Some(0), "agy post-edit failed: {stdout} / {stderr}");
    assert_eq!(parsed, json!({}));
    assert!(stderr.is_empty());

    // Mismatched session_id MUST NOT mutate the other session's claim!
    let (code, show_before_mismatch, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_b.to_str().unwrap(),
            "--json",
            "--full",
            "show",
            "T001",
        ],
        None,
    );
    assert_eq!(code, Some(0));
    let renewals_before = show_before_mismatch["data"]["active_claim"]["renewed_count"]
        .as_u64()
        .unwrap();

    let wrong_session_payload = json!({
        "cwd": repo_b.to_str().unwrap(),
        "session_id": "different-session-999",
        "tool_name": "Edit",
        "tool_input": { "file_path": target_file.to_str().unwrap() }
    })
    .to_string();
    let (code, _, _, _) = run_cli_with_env_and_stdin(
        Some(&repo_b),
        &[
            ("HOME", home),
            ("ANVIL_ACTOR", "builder-b"),
            ("ANVIL_CLAIM_ID", "CLM-EDIT1"),
        ],
        &["hook", "post-edit"],
        Some(&wrong_session_payload),
    );
    assert_eq!(code, Some(0));

    let (code, show_after_mismatch, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_b.to_str().unwrap(),
            "--json",
            "--full",
            "show",
            "T001",
        ],
        None,
    );
    assert_eq!(code, Some(0));
    assert_eq!(
        show_after_mismatch["data"]["active_claim"]["renewed_count"].as_u64(),
        Some(renewals_before),
        "mismatched session_id must never mutate another session's claim"
    );
}

#[test]
fn hooks_post_bash_shares_verification_matcher_rejects_gaming_and_redacts_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-bash");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let state_dir = init_project_with_ready_task(home, &repo, "Bash Capture");

    let (code, _, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo.to_str().unwrap(),
            "--json",
            "--actor",
            "worker-1",
            "claim",
            "T001",
            "--claim-id",
            "CLM-BASH1",
        ],
        None,
    );
    assert_eq!(code, Some(0));

    let repo_s = repo.to_str().unwrap();
    let env_common = [
        ("HOME", home),
        ("ANVIL_ACTOR", "worker-1"),
        ("ANVIL_CLAIM_ID", "CLM-BASH1"),
    ];

    // 1. Non-verification commands & collect-only gaming & float exit_code MUST NOT be captured!
    for payload in [
        json!({
            "cwd": repo_s,
            "tool_name": "Bash",
            "tool_input": { "command": "ls -la && echo pytest_notes" },
            "tool_response": { "exit_code": 0, "stdout": "files", "stderr": "" }
        }),
        json!({
            "cwd": repo_s,
            "tool_name": "Bash",
            "tool_input": { "command": "pytest --collect-only tests/" },
            "tool_response": { "exit_code": 0, "stdout": "collected 5 items", "stderr": "" }
        }),
        json!({
            "cwd": repo_s,
            "tool_name": "Bash",
            "tool_input": { "command": "pytest --co -q" },
            "tool_response": { "exit_code": 0, "stdout": "collected 5 items", "stderr": "" }
        }),
        json!({
            "cwd": repo_s,
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test -p anvil-cli" },
            "tool_response": { "exit_code": 0.5, "stdout": "bad float", "stderr": "" }
        }),
    ] {
        let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
            Some(&repo),
            &env_common,
            &["hook", "post-bash"],
            Some(&payload.to_string()),
        );
        assert_eq!(code, Some(0));
        assert!(stdout.is_empty());
        assert!(stderr.is_empty());
    }

    let (code, show_0, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--full", "show", "T001"],
        None,
    );
    assert_eq!(code, Some(0));
    assert_eq!(
        show_0["data"]["evidence_attempts"]
            .as_array()
            .map_or(0, Vec::len),
        0,
        "non-verification, collect-only, and float exit_code commands must not be captured: {show_0}"
    );

    // 2. Legitimate verification command with secret token -> captured AND secret redacted!
    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let secret_cmd = format!("TOKEN={secret} cargo test -p anvil-cli");
    let legit_payload = json!({
        "cwd": repo_s,
        "tool_name": "Bash",
        "tool_input": { "command": secret_cmd },
        "tool_response": { "exit_code": 0, "stdout": "13 passed", "stderr": "", "duration_ms": 42 }
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &env_common,
        &["hook", "post-bash"],
        Some(&legit_payload),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());

    // 3. Antigravity `run_command` failing verification payload (`exit status 101`)!
    let agy_fail_payload = json!({
        "conversationId": "conv-bash-1",
        "workspacePaths": [repo_s],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "bun test", "Cwd": repo_s }
        },
        "error": "command failed with exit status 101"
    })
    .to_string();
    let (code, parsed, _, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &env_common,
        &["hook", "post-bash"],
        Some(&agy_fail_payload),
    );
    assert_eq!(code, Some(0));
    assert_eq!(parsed, json!({}));
    assert!(stderr.is_empty());

    // Verify both attempts were recorded losslessly and secret never touched events.jsonl!
    let events_raw = fs::read_to_string(Path::new(&state_dir).join("events.jsonl")).unwrap();
    assert!(
        !events_raw.contains(secret),
        "raw secret leaked into events.jsonl via post-bash!"
    );

    let (code, show_2, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--full", "show", "T001"],
        None,
    );
    assert_eq!(code, Some(0));
    let attempts = show_2["data"]["evidence_attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 2, "expected 2 captured attempts: {show_2}");
    assert_eq!(attempts[0]["exit_code"], 0);
    assert_eq!(attempts[0]["passed"], true);
    assert_eq!(attempts[0]["duration_ms"], 42);
    assert!(
        attempts[0]["command"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );
    assert_eq!(attempts[1]["exit_code"], 101);
    assert_eq!(attempts[1]["passed"], false);
    assert_eq!(attempts[1]["command"], "bun test");
}

#[test]
fn hooks_gate_check_and_stop_gate_are_strictly_readonly_and_enforce_shared_evidence_gate() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let uninit = temp.path().join("uninit");
    let repo = temp.path().join("repo-gate");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&uninit).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // 1. Uninitialized dir -> default-OPEN (exit 0)!
    let (code, j, _, _) = run_cli_with_env_and_stdin(
        Some(&uninit),
        &[("HOME", home)],
        &["gate-check", "--json", "--actor", "worker-1"],
        None,
    );
    assert_eq!(code, Some(0));
    assert_eq!(j["data"]["block"], false);
    assert_eq!(j["data"]["action"], "continue");

    let (code, _, out, err) = run_cli_with_env_and_stdin(
        Some(&uninit),
        &[("HOME", home)],
        &["hook", "stop-gate", "--actor", "worker-1"],
        Some(&json!({ "cwd": uninit.to_str().unwrap() }).to_string()),
    );
    assert_eq!(code, Some(0));
    assert!(out.is_empty());
    assert!(err.is_empty());

    // 2. Invalid explicit --cwd -> exit 1 (`invalid_state_root`), while inherited ANVIL_ROOT is ignored!
    let (code, bad_j, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            "/nonexistent/anvil/path/xyz",
            "gate-check",
            "--json",
            "--actor",
            "worker-1",
        ],
        None,
    );
    assert_eq!(code, Some(1));
    assert_eq!(bad_j["ok"], false);
    assert_eq!(bad_j["error"]["code"], "invalid_state_root");

    // 3. Initialized repo with NO active claim -> exit 0 (`continue`).
    let state_dir = init_project_with_ready_task(home, &repo, "Gate Repo");
    let (code, j, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-1",
            "gate-check",
        ],
        None,
    );
    assert_eq!(code, Some(0));
    assert_eq!(j["data"]["block"], false);

    // 4. Claim T001 as worker-1 WITHOUT submitting evidence -> MUST BLOCK (exit 2) strictly read-only!
    let (code, _, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-1",
            "claim",
            "T001",
            "--claim-id",
            "CLM-GC1",
        ],
        None,
    );
    assert_eq!(code, Some(0));

    let events_path = Path::new(&state_dir).join("events.jsonl");
    let db_path = Path::new(&state_dir).join("state.db");
    let events_before = fs::read(&events_path).unwrap();

    // Make `state.db` read-only (0o444 on Unix) to prove at OS level that SQLite opens `SQLITE_OPEN_READ_ONLY`!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
    }

    let (code, block_json, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-1",
            "gate-check",
        ],
        None,
    );
    assert_eq!(
        code,
        Some(2),
        "incomplete active claim MUST exit 2: {block_json}"
    );
    assert_eq!(block_json["ok"], true);
    assert_eq!(block_json["command"], "gate-check");
    assert_eq!(block_json["data"]["block"], true);
    assert_eq!(block_json["data"]["action"], "revise");
    assert_eq!(block_json["data"]["task"], "T001");
    assert_eq!(block_json["data"]["claim"], "CLM-GC1");
    assert_eq!(block_json["data"]["evidence_gate"]["passed"], false);

    // Quiet mode exits 2 with 0 bytes stdout/stderr!
    let (code, _, q_out, q_err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--actor",
            "worker-1",
            "gate-check",
            "--quiet",
        ],
        None,
    );
    assert_eq!(code, Some(2));
    assert!(q_out.is_empty());
    assert!(q_err.is_empty());

    // Opt-in `hook stop-gate` blocks with exit 2 + JSON stdout + stderr reason!
    let (code, sg_json, _, sg_err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["hook", "stop-gate", "--actor", "worker-1"],
        Some(&json!({ "cwd": repo_s }).to_string()),
    );
    assert_eq!(code, Some(2), "stop-gate must exit 2: {sg_json}");
    assert_eq!(sg_json["decision"], "block");
    assert!(!sg_err.trim().is_empty());

    // Loop guard: `stop_hook_active: true` MUST immediately allow (exit 0, 0 bytes)!
    let (code, _, lg_out, lg_err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["hook", "stop-gate", "--actor", "worker-1"],
        Some(&json!({ "cwd": repo_s, "stop_hook_active": true }).to_string()),
    );
    assert_eq!(code, Some(0));
    assert!(lg_out.is_empty());
    assert!(lg_err.is_empty());

    // Verify ZERO bytes written to events.jsonl during read-only gate checks!
    assert_eq!(fs::read(&events_path).unwrap(), events_before);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["state.db", "state.db-wal", "state.db-shm"] {
            let p = Path::new(&state_dir).join(name);
            if p.exists() {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
    }

    // 5. Complete progress + submit + independent verify -> `gate-check` & `stop-gate` exit 0!
    let (code, pj, pout, perr) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-1",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "done",
            "--file",
            "src/core.rs",
        ],
        None,
    );
    assert_eq!(code, Some(0), "progress failed: {pj} / {pout} / {perr}");
    let (code, _, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-1",
            "submit",
            "T001",
            "--cmd",
            "printf 'core-ok'",
        ],
        None,
    );
    assert_eq!(code, Some(0));

    let v_keys = temp.path().join("gc-v-keys");
    let (code, vk, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["keygen", "--keys-dir", v_keys.to_str().unwrap(), "--json"],
        None,
    );
    assert_eq!(code, Some(0));
    let v_trust = temp.path().join("gc_v_trust.txt");
    fs::write(
        &v_trust,
        format!("{}\n", vk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "verifier-1",
            "verify",
            "T001",
            "--keys-dir",
            v_keys.to_str().unwrap(),
            "--trust-list",
            v_trust.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code, Some(0), "verify failed: {out} / {err}");

    let (code, pass_json, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-1",
            "gate-check",
        ],
        None,
    );
    assert_eq!(
        code,
        Some(0),
        "verified active claim must pass gate-check: {pass_json}"
    );
    assert_eq!(pass_json["data"]["block"], false);
    assert_eq!(pass_json["data"]["action"], "continue");

    let (code, _, sg_ok_out, sg_ok_err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["hook", "stop-gate", "--actor", "worker-1"],
        Some(&json!({ "cwd": repo_s }).to_string()),
    );
    assert_eq!(code, Some(0));
    assert!(sg_ok_out.is_empty());
    assert!(sg_ok_err.is_empty());
}

#[test]
fn hooks_describe_introspects_live_clap_surface_offline_without_home() {
    let temp = tempfile::tempdir().unwrap();

    // Run `describe` with HOME and USERPROFILE completely removed in an uninitialized directory!
    let out = anvil_bin()
        .current_dir(temp.path())
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .env_remove("ANVIL_ROOT")
        .args(["describe", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "describe failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["command"], "describe");
    assert_eq!(parsed["data"]["engine"], "anvil-rs");
    assert_eq!(parsed["data"]["schema_version"], 2);
    assert!(
        parsed["data"]["api_version"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let global_flags: Vec<&str> = parsed["data"]["global_flags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["long"].as_str())
        .collect();
    for expected in ["cwd", "json", "prd", "actor", "state-dir", "full"] {
        assert!(
            global_flags.contains(&expected),
            "describe missing global flag --{expected}: {global_flags:?}"
        );
    }

    let commands: Vec<&str> = parsed["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["path"].as_str())
        .collect();
    for expected in [
        "init",
        "status",
        "prd parse",
        "plan",
        "claim",
        "submit",
        "verify",
        "apply",
        "gate-check",
        "describe",
        "doctor",
        "hook session-start",
        "hook post-edit",
        "hook post-bash",
        "hook stop-gate",
    ] {
        assert!(
            commands.contains(&expected),
            "describe missing live clap command '{expected}': {commands:?}"
        );
    }

    // Human mode succeeds offline too.
    let human_out = anvil_bin()
        .current_dir(temp.path())
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .args(["describe", "--human"])
        .output()
        .unwrap();
    assert!(human_out.status.success());
    let human_text = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_text.contains("anvil-rs"));
}

#[test]
fn hooks_doctor_runs_readonly_probes_detects_stale_claims_replay_tamper_and_preflight() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let uninit = temp.path().join("uninit");
    let repo = temp.path().join("repo-doc");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&uninit).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // 1. Uninitialized dir -> exit 1 (`not_initialized`).
    let (code, uninit_j, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", uninit.to_str().unwrap(), "--json", "doctor"],
        None,
    );
    assert_eq!(code, Some(1));
    assert_eq!(uninit_j["ok"], false);
    assert_eq!(uninit_j["error"]["code"], "not_initialized");

    // 2. Healthy initialized repo -> exit 0, `healthy: true`, `preflight --json` -> `go: true`!
    let state_dir = init_project_with_ready_task(home, &repo, "Doctor Repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src").join("core.rs"), "pub fn healthy() {}\n").unwrap();

    let (code, ok_doc, stdout, stderr) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "doctor", "--preflight"],
        None,
    );
    assert_eq!(code, Some(0), "healthy doctor failed: {stdout} / {stderr}");
    assert_eq!(ok_doc["ok"], true);
    assert_eq!(ok_doc["command"], "doctor");
    assert_eq!(ok_doc["data"]["healthy"], true);
    assert_eq!(ok_doc["data"]["preflight"], true);
    assert_eq!(ok_doc["data"]["go"], true);
    let checks: Vec<&str> = ok_doc["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["check"].as_str())
        .collect();
    for expected in [
        "state_db",
        "config",
        "claims",
        "head_parity",
        "replay",
        "reconciliation",
        "prd_parse",
    ] {
        assert!(
            checks.contains(&expected),
            "doctor missing check '{expected}': {checks:?}"
        );
    }

    // 3. Stale expired claim -> `doctor` reports ERROR (exit 1) and does NOT reap the claim (read-only)!
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-stale",
            "claim",
            "T001",
            "--claim-id",
            "CLM-STALE1",
            "--ttl-secs",
            "1",
        ],
        None,
    );
    assert_eq!(code, Some(0), "short-ttl claim failed: {out} / {err}");
    std::thread::sleep(std::time::Duration::from_millis(1200));

    let events_before = fs::read(Path::new(&state_dir).join("events.jsonl")).unwrap();
    let (code, stale_doc, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "doctor"],
        None,
    );
    assert_eq!(
        code,
        Some(1),
        "expired claim must fail doctor gate: {stale_doc}"
    );
    assert_eq!(stale_doc["data"]["healthy"], false);
    assert_eq!(stale_doc["data"]["worst_severity"], "error");
    assert!(
        stale_doc["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "claims" && f["severity"] == "error"),
        "expected claims error finding: {stale_doc}"
    );
    assert_eq!(
        fs::read(Path::new(&state_dir).join("events.jsonl")).unwrap(),
        events_before,
        "doctor MUST remain strictly read-only and never reap stale claims"
    );

    // 4. Tamper `events.jsonl` -> `doctor` detects replay / head_parity error (exit 1)!
    let events_path = Path::new(&state_dir).join("events.jsonl");
    let mut raw_events = fs::read_to_string(&events_path).unwrap();
    raw_events.push_str("{\"corrupt\":true}\n");
    fs::write(&events_path, raw_events).unwrap();

    let (code, tamper_doc, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "doctor"],
        None,
    );
    assert_eq!(code, Some(1));
    assert_eq!(tamper_doc["data"]["healthy"], false);
    assert!(
        tamper_doc["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "replay" && f["severity"] == "error"),
        "tampered events.jsonl must trigger replay ERROR finding: {tamper_doc}"
    );
}

fn expired_hook_lease(
    age_secs: i64,
    observed_progress: bool,
) -> (tempfile::TempDir, Store, ClaimView) {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/core.rs"), "pub fn edited() {}").unwrap();
    let state_dir =
        init_project_with_ready_task(temp.path().to_str().unwrap(), &repo, "Hook leases");
    let store = Store::open(state_dir).unwrap();
    let claimed_at = Timestamp::now().checked_add_secs(-age_secs).unwrap();
    let input = ClaimTaskInput {
        task_id: TaskId::new("T001").unwrap(),
        claim_id: ClaimId::new("CLM-HOOK").unwrap(),
        holder: ActorId::new("worker").unwrap(),
        lease_ttl_secs: 600,
        max_claim_age_secs: 2400,
        identity: ClaimIdentity {
            session_id: Some("worker-session".to_owned()),
            ..Default::default()
        },
        now: claimed_at,
    };
    store.claim_task(input.clone()).unwrap();
    if observed_progress {
        store
            .record_progress(RecordProgressInput {
                task_id: input.task_id,
                claim_id: input.claim_id.clone(),
                actor: input.holder,
                phase: "edit".to_owned(),
                summary: "edited core".to_owned(),
                files_touched: vec!["src/core.rs".to_owned()],
                expected_generation: Some(1),
                session_id: input.identity.session_id,
                now: claimed_at.checked_add_secs(10).unwrap(),
            })
            .unwrap();
    }
    let claim = store.get_claim(&input.claim_id).unwrap();
    assert!(claim.lease_expires_at < Timestamp::now());
    (temp, store, claim)
}

fn invoke_lease_hook(
    temp: &tempfile::TempDir,
    hook: &str,
    actor: &str,
    session: &str,
    claim_id: &str,
) {
    let repo = temp.path().join("repo");
    let payload = json!({
        "cwd": repo,
        "session_id": session,
        "tool_input": { "file_path": repo.join("src/core.rs"), "command": "cargo test" },
        "tool_response": { "exit_code": 0 }
    });
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[
            ("HOME", temp.path().to_str().unwrap()),
            ("ANVIL_ACTOR", actor),
            ("ANVIL_CLAIM_ID", claim_id),
        ],
        &["hook", hook],
        Some(&payload.to_string()),
    );
    assert_eq!(code, Some(0), "{hook}: {stdout} / {stderr}");
    assert!(
        stdout.is_empty() && stderr.is_empty(),
        "{hook}: {stdout} / {stderr}"
    );
}

#[test]
fn hooks_recover_an_explicit_reaped_lease_only_for_its_original_session() {
    for hook in ["heartbeat", "post-bash", "post-edit"] {
        let (temp, store, claim) = expired_hook_lease(900, hook != "post-edit");
        store
            .reap_stale_claims(ActorId::new("other").unwrap(), Timestamp::now())
            .unwrap();
        let before = store.canonical_snapshot().unwrap();
        invoke_lease_hook(&temp, hook, "worker", "other-session", "CLM-HOOK");
        assert_eq!(store.canonical_snapshot().unwrap(), before);
        invoke_lease_hook(&temp, hook, "worker", "worker-session", "CLM-HOOK");
        let resumed = store.get_claim(&claim.claim_id).unwrap();
        assert!(resumed.lease_expires_at > Timestamp::now(), "{hook}");
        assert_eq!(resumed.generation, claim.generation);
        assert_eq!(resumed.renewed_count, 1);
    }
}

#[test]
fn hooks_heartbeat_and_post_bash_resume_only_with_pending_progress() {
    for hook in ["heartbeat", "post-bash"] {
        let (temp, store, claim) = expired_hook_lease(900, true);
        invoke_lease_hook(&temp, hook, "worker", "worker-session", "CLM-HOOK");
        let resumed = store.get_claim(&claim.claim_id).unwrap();
        assert!(resumed.lease_expires_at > Timestamp::now(), "{hook}");
        assert_eq!(resumed.generation, claim.generation);
        assert_eq!(resumed.renewed_count, 1);
        assert_eq!(resumed.last_renewed_progress_seq, claim.last_progress_seq);
        assert_eq!(
            store.list_all_evidence_attempts().unwrap().len(),
            usize::from(hook == "post-bash")
        );
        invoke_lease_hook(&temp, "heartbeat", "worker", "worker-session", "CLM-HOOK");
        assert_eq!(store.get_claim(&claim.claim_id).unwrap(), resumed);
    }
}

#[test]
fn hooks_post_edit_resumes_before_recording_live_file_progress() {
    let (temp, store, claim) = expired_hook_lease(900, false);
    for hook in ["heartbeat", "post-bash"] {
        invoke_lease_hook(&temp, hook, "worker", "worker-session", "CLM-HOOK");
        assert_eq!(store.get_claim(&claim.claim_id).unwrap(), claim);
        assert!(store.list_all_evidence_attempts().unwrap().is_empty());
    }
    invoke_lease_hook(&temp, "post-edit", "worker", "worker-session", "CLM-HOOK");
    let resumed = store.get_claim(&claim.claim_id).unwrap();
    assert!(resumed.lease_expires_at > Timestamp::now());
    assert_eq!(resumed.renewed_count, 1);
    assert_eq!(resumed.generation, claim.generation);
    assert!(resumed.last_progress_seq > claim.last_progress_seq);
}

#[test]
fn hooks_refuse_stale_identity_and_hard_expiry_silently() {
    for age_secs in [900, 2500] {
        let (temp, store, claim) = expired_hook_lease(age_secs, true);
        for hook in ["heartbeat", "post-edit", "post-bash"] {
            if age_secs == 900 {
                invoke_lease_hook(&temp, hook, "other", "worker-session", "CLM-HOOK");
                invoke_lease_hook(&temp, hook, "worker", "other-session", "CLM-HOOK");
                invoke_lease_hook(&temp, hook, "worker", "worker-session", "CLM-STALE");
            } else {
                invoke_lease_hook(&temp, hook, "worker", "worker-session", "CLM-HOOK");
            }
            assert_eq!(store.get_claim(&claim.claim_id).unwrap(), claim, "{hook}");
            assert!(store.list_all_evidence_attempts().unwrap().is_empty());
        }
    }
}

#[test]
fn hooks_skip_renewal_when_checkout_preparation_is_busy() {
    let (temp, store, claim) = expired_hook_lease(900, true);
    let guard = store.lock_claim_preparation(&claim.task_id).unwrap();
    // Release even on a regression so a blocking lock cannot hang the test.
    std::thread::scope(|scope| {
        let (finished, notified) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let _ = notified.recv_timeout(std::time::Duration::from_secs(5));
            drop(guard);
        });
        invoke_lease_hook(&temp, "heartbeat", "worker", "worker-session", "CLM-HOOK");
        finished.send(()).unwrap();
    });
    assert_eq!(store.get_claim(&claim.claim_id).unwrap(), claim);
}

#[test]
fn hooks_ignore_a_displaced_session_on_an_implicit_sessionless_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/core.rs"), "pub fn edited() {}").unwrap();
    let home = temp.path().to_str().unwrap();
    let store = Store::open(init_project_with_ready_task(home, &repo, "Hook handoff")).unwrap();
    for args in [
        &[
            "claim",
            "T001",
            "--claim-id",
            "CLM-A",
            "--session-id",
            "original",
        ][..],
        &["release", "CLM-A", "--force", "--reason", "handoff"],
        &["claim", "T001", "--acknowledge-release", "CLM-A"],
        &[
            "progress",
            "T001",
            "--phase",
            "edit",
            "--summary",
            "editing",
            "--file",
            "src/core.rs",
        ],
    ] {
        let (code, _, out, err) = run_cli_with_env_and_stdin(
            Some(&repo),
            &[("HOME", home), ("ANVIL_ACTOR", "worker")],
            args,
            None,
        );
        assert_eq!(code, Some(0), "{args:?}: {out} / {err}");
    }
    let before = store.canonical_snapshot().unwrap();
    for hook in ["heartbeat", "post-bash", "post-edit"] {
        invoke_lease_hook(&temp, hook, "worker", "original", "");
        assert_eq!(store.canonical_snapshot().unwrap(), before, "{hook}");
    }
    invoke_lease_hook(&temp, "post-edit", "worker", "unrelated", "");
    assert_ne!(store.canonical_snapshot().unwrap(), before);
}

#[test]
fn hooks_sessionless_claim_accepts_harness_session_and_post_bash_coalesces_heartbeat() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sessless");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    let core_rs = repo.join("src").join("core.rs");
    fs::write(&core_rs, "pub fn v1() {}\n").unwrap();

    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let _ = init_project_with_ready_task(home, &repo, "Sessionless Claim");

    // Claim WITHOUT ANVIL_SESSION_ID (`claim.session_id == None`).
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-s",
            "claim",
            "T001",
            "--claim-id",
            "CLM-SL1",
        ],
        None,
    );
    assert_eq!(code, Some(0), "claim failed: {out} / {err}");

    // Claude `post-edit` carries its own `session_id` -> MUST still succeed cleanly on sessionless claim!
    let edit_payload = json!({
        "cwd": repo_s,
        "session_id": "claude-live-77",
        "tool_name": "Edit",
        "tool_input": { "file_path": core_rs.to_str().unwrap() }
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "builder-s")],
        &["hook", "post-edit"],
        Some(&edit_payload),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());

    let (code, show_1, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--full", "show", "T001"],
        None,
    );
    assert_eq!(code, Some(0));
    assert_eq!(show_1["data"]["status"], "in_progress");
    assert_eq!(show_1["data"]["active_claim"]["renewed_count"], 1);

    // Record fresh file progress (unconsumed), then invoke `hook post-bash` -> MUST capture
    // evidence attempt AND coalesce lease renewal (`renewed_count == 2`) in ONE call!
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-s",
            "progress",
            "T001",
            "--phase",
            "test",
            "--summary",
            "updated core",
            "--file",
            "src/core.rs",
        ],
        None,
    );
    assert_eq!(code, Some(0), "progress failed: {out} / {err}");

    let bash_payload = json!({
        "cwd": repo_s,
        "session_id": "claude-live-77",
        "tool_name": "Bash",
        "tool_input": { "command": "cargo clippy --all-targets -- -D warnings" },
        "tool_response": { "exit_code": 0, "stdout": "", "stderr": "", "duration_ms": 15 }
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "builder-s")],
        &["hook", "post-bash"],
        Some(&bash_payload),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());

    let (code, show_2, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--full", "show", "T001"],
        None,
    );
    assert_eq!(code, Some(0));
    assert_eq!(
        show_2["data"]["active_claim"]["renewed_count"], 2,
        "post-bash must coalesce heartbeat when unconsumed progress exists: {show_2}"
    );
    assert_eq!(
        show_2["data"]["evidence_attempts"]
            .as_array()
            .map_or(0, Vec::len),
        1
    );
}

#[test]
fn hooks_gate_check_honors_prd_filter_and_doctor_reports_unsafe_config_without_aborting() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-prd-doc");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let state_dir = init_project_with_ready_task(home, &repo, "Multi PRD Gate");
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "create",
            "--id",
            "other",
            "--title",
            "Other PRD",
        ],
        None,
    );
    assert_eq!(code, Some(0), "prd create failed: {out} / {err}");

    let (code, _, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-1",
            "claim",
            "T001",
            "--claim-id",
            "CLM-PRD1",
        ],
        None,
    );
    assert_eq!(code, Some(0));

    // `--prd other` has no active claims -> continue (exit 0)!
    let (code, other_j, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "other",
            "--actor",
            "worker-1",
            "gate-check",
        ],
        None,
    );
    assert_eq!(code, Some(0), "other PRD has no active claim: {other_j}");
    assert_eq!(other_j["data"]["block"], false);

    // `--prd default` has unverified active claim -> block (exit 2)!
    let (code, def_j, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "default",
            "--actor",
            "worker-1",
            "gate-check",
        ],
        None,
    );
    assert_eq!(code, Some(2), "default PRD must block: {def_j}");
    assert_eq!(def_j["data"]["block"], true);

    // Place a non-regular directory at `<state_dir>/config.yaml`: `doctor` MUST classify `config`
    // as a security ERROR (exit 1) AND still complete all remaining probes cleanly!
    fs::create_dir(Path::new(&state_dir).join("config.yaml")).unwrap();
    let (code, doc_j, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "doctor"],
        None,
    );
    assert_eq!(
        code,
        Some(1),
        "unsafe config.yaml must fail doctor: {out} / {err}"
    );
    assert_eq!(doc_j["ok"], true);
    assert_eq!(doc_j["data"]["healthy"], false);
    let findings = doc_j["data"]["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            f["check"] == "config"
                && f["severity"] == "error"
                && f["detail"]["security_violation"] == true
        }),
        "expected config security_violation ERROR finding: {doc_j}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["check"] == "replay" && f["severity"] == "ok"),
        "doctor must continue running replay probe despite broken config: {doc_j}"
    );
}

#[test]
fn hooks_gate_check_fails_closed_on_invalid_prd_symlink_db_and_redacts_output() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sec-gate");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let state_dir = init_project_with_ready_task(home, &repo, "Sec Gate");

    // Add a task whose declared verification command embeds a token so missing-command diagnostics
    // prove `GateDecision` / `stop-gate` redact secrets on both stdout JSON and stderr.
    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let secret_cmd = format!("pytest -q --token {secret}");
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--id",
            "T002",
            "--title",
            "Secret Command Task",
            "--acceptance-criterion",
            "Redacted gate",
            "--verify-cmd",
            &secret_cmd,
        ],
        None,
    );
    assert_eq!(code, Some(0), "task create failed: {out} / {err}");
    let (code, _, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "review", "task", "T002", "--ready",
        ],
        None,
    );
    assert_eq!(code, Some(0));
    let (code, _, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-sec",
            "claim",
            "T002",
            "--claim-id",
            "CLM-SEC2",
        ],
        None,
    );
    assert_eq!(code, Some(0));

    // 1. Invalid `--prd` MUST fail with exit 1 (NEVER fail open as exit 0 / passed: true)!
    let (code, bad_prd_j, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "../evil",
            "--actor",
            "worker-sec",
            "gate-check",
        ],
        None,
    );
    assert_eq!(
        code,
        Some(1),
        "invalid --prd on gate-check must fail with exit 1: {bad_prd_j}"
    );
    assert_eq!(bad_prd_j["ok"], false);

    // 2. Blocking `gate-check` and `hook stop-gate` MUST redact secrets in stdout JSON and stderr!
    let (code, gc_j, gc_out, gc_err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-sec",
            "gate-check",
        ],
        None,
    );
    assert_eq!(code, Some(2));
    assert_eq!(gc_j["data"]["block"], true);
    assert!(
        !gc_out.contains(secret) && !gc_err.contains(secret),
        "gate-check leaked raw secret!\nstdout: {gc_out}\nstderr: {gc_err}"
    );
    assert!(gc_out.contains("[REDACTED]"));

    let (code, _, sg_out, sg_err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["hook", "stop-gate", "--actor", "worker-sec"],
        Some(&json!({ "cwd": repo_s }).to_string()),
    );
    assert_eq!(code, Some(2));
    assert!(
        !sg_out.contains(secret) && !sg_err.contains(secret),
        "stop-gate leaked raw secret!\nstdout: {sg_out}\nstderr: {sg_err}"
    );
    assert!(sg_out.contains("[REDACTED]") && sg_err.contains("[REDACTED]"));

    // 3. `doctor` classifies multi-document (`---`) YAML config attacks as security ERROR (exit 1)!
    let cfg_path = Path::new(&state_dir).join("config.yaml");
    fs::write(&cfg_path, "state_layout: home\n---\nstate_layout: local\n").unwrap();
    let (code, doc_multi, _, _) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "doctor"],
        None,
    );
    assert_eq!(
        code,
        Some(1),
        "multi-doc config.yaml must be ERROR in doctor: {doc_multi}"
    );
    assert!(
        doc_multi["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| {
                f["check"] == "config"
                    && f["severity"] == "error"
                    && f["detail"]["security_violation"] == true
            }),
        "expected config security_violation ERROR for multi-doc YAML: {doc_multi}"
    );
    fs::remove_file(&cfg_path).unwrap();

    // 4. Symlinked `state.db` -> `gate-check` fails closed (exit 1), while `hook stop-gate` stays default-open (exit 0)!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let db_path = Path::new(&state_dir).join("state.db");
        let moved_db = temp.path().join("moved_state.db");
        fs::rename(&db_path, &moved_db).unwrap();
        symlink(&moved_db, &db_path).unwrap();

        let (code, sym_gc, _, _) = run_cli_with_env_and_stdin(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "worker-sec",
                "gate-check",
            ],
            None,
        );
        assert_eq!(
            code,
            Some(1),
            "gate-check must fail closed on symlinked state.db: {sym_gc}"
        );
        assert_eq!(sym_gc["ok"], false);

        let (code, _, sg_out, sg_err) = run_cli_with_env_and_stdin(
            None,
            &[("HOME", home)],
            &["hook", "stop-gate", "--actor", "worker-sec"],
            Some(&json!({ "cwd": repo_s }).to_string()),
        );
        assert_eq!(code, Some(0), "stop-gate must remain default-open");
        assert!(sg_out.is_empty());
        assert!(sg_err.is_empty());

        // Restore real file and corrupt `state.db` -> `gate-check` fails closed (exit 1), `stop-gate` stays default-open (exit 0)!
        fs::remove_file(&db_path).unwrap();
        fs::write(&db_path, b"corrupt-sqlite-bytes").unwrap();
        let (code, corrupt_gc, _, _) = run_cli_with_env_and_stdin(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "worker-sec",
                "gate-check",
            ],
            None,
        );
        assert_eq!(
            code,
            Some(1),
            "gate-check must fail closed on corrupt state.db: {corrupt_gc}"
        );
        assert_eq!(corrupt_gc["ok"], false);

        let (code, _, sg_c_out, sg_c_err) = run_cli_with_env_and_stdin(
            None,
            &[("HOME", home)],
            &["hook", "stop-gate", "--actor", "worker-sec"],
            Some(&json!({ "cwd": repo_s }).to_string()),
        );
        assert_eq!(
            code,
            Some(0),
            "stop-gate must remain default-open on corrupt db"
        );
        assert!(sg_c_out.is_empty());
        assert!(sg_c_err.is_empty());
    }
}
