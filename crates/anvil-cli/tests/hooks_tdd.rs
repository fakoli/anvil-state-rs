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
        "ANVIL_RS_HOME",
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

Clean-slate sample PRD for T013 hook, stop-gate, and doctor TDD tests.

## Goals

- Deliver deterministic sub-10ms native hooks and read-only gates.

## Non-Goals

- No external network calls.

## Assumptions

### A001: Hooks remain non-blocking and silent outside initialized projects.

**Rationale:** Zero noise and zero cross-workspace leakage.

**Requirements:** R001

## Requirements

- R001: Implement coalesced native hooks, read-only stop-gate, and doctor.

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

- `test -f prd.md && printf 'core-ok'`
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
        &["prd", "approve"][..],
        &["plan"][..],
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

    for (sub, payload) in [
        ("session-start", claude_session.as_str()),
        ("post-edit", claude_edit.as_str()),
        ("pre-edit", claude_edit.as_str()),
        ("heartbeat", claude_session.as_str()),
        ("session-start", agy_session.as_str()),
        ("post-edit", agy_edit.as_str()),
        ("pre-edit", agy_edit.as_str()),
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
fn hooks_report_retired_global_settings_only_for_initialized_targets() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let tracked = temp.path().join("tracked");
    let unrelated = temp.path().join("unrelated");
    for dir in [&home, &tracked, &unrelated] {
        fs::create_dir_all(dir).unwrap();
    }
    let envs = [("HOME", home.to_str().unwrap())];
    let (code, _, stdout, stderr) =
        run_cli_with_env_and_stdin(Some(&tracked), &envs, &["init"], None);
    assert_eq!(code, Some(0), "{stdout} / {stderr}");
    fs::write(
        home.join(".anvil-rs/config.yaml"),
        "# fixture\nreview_tier_max_min: 3\n",
    )
    .unwrap();

    // The tool target controls diagnostics even if the process starts in the other directory.
    let payload = json!({"cwd": unrelated}).to_string();
    for hook in [
        "session-start",
        "pre-edit",
        "post-edit",
        "heartbeat",
        "stop-gate",
    ] {
        let (code, _, stdout, stderr) =
            run_cli_with_env_and_stdin(Some(&tracked), &envs, &["hook", hook], Some(&payload));
        assert_eq!(code, Some(0), "{hook}: {stdout} / {stderr}");
        assert!(
            stdout.is_empty() && stderr.is_empty(),
            "{hook}: {stdout} / {stderr}"
        );
    }

    let (code, response, _, _) = run_cli_with_env_and_stdin(
        Some(&unrelated),
        &envs,
        &["--json", "hook", "session-start"],
        Some(&json!({"cwd": tracked}).to_string()),
    );
    assert_ne!(code, Some(0));
    assert_eq!(response["error"]["code"], "config_error", "{response}");
    let message = response["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("review_tier_max_min") && message.contains("line 2"),
        "{message}"
    );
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
fn t002_no_hook_based_test_result_capture_remains() {
    let hooks_src =
        fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/hooks.rs")).unwrap();
    for retired in [
        "PostBash",
        "post-bash",
        "run_coalesced_post_bash",
        "record_live_evidence_attempts",
        "RecordEvidenceAttemptInput",
        "extract_bash_command",
    ] {
        assert!(
            !hooks_src.contains(retired),
            "retired hook-based test-result symbol `{retired}` must not remain in hooks.rs"
        );
    }

    let temp = tempfile::tempdir().unwrap();
    let (code, _, _, _) =
        run_cli_with_env_and_stdin(Some(temp.path()), &[], &["hook", "post-bash"], None);
    assert_ne!(
        code,
        Some(0),
        "retired `hook post-bash` subcommand must be rejected by CLI"
    );
}

#[test]
fn t106_hook_fixture_inventory_and_private_payload_guard() {
    let fixtures_dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/hooks"));
    let manifest_raw = fs::read_to_string(fixtures_dir.join("manifest.json")).unwrap();
    let manifest: Value = serde_json::from_str(&manifest_raw).unwrap();
    let agents = manifest["agents"].as_object().unwrap();

    for required_agent in ["claude-code", "antigravity", "codex", "pi"] {
        let entry = agents
            .get(required_agent)
            .unwrap_or_else(|| panic!("manifest missing agent `{required_agent}`"));
        assert!(
            !entry["source"].as_str().unwrap_or("").is_empty(),
            "{required_agent} must cite source"
        );
        assert!(
            !entry["agent_version"].as_str().unwrap_or("").is_empty(),
            "{required_agent} must cite agent_version"
        );
        assert!(
            !entry["unsupported_hooks"].as_object().unwrap().is_empty(),
            "{required_agent} must document unsupported hooks"
        );
    }

    let mut checked_files = Vec::new();
    for (_agent, entry) in agents {
        for (_kind, list) in entry["supported_hooks"].as_object().unwrap() {
            for item in list.as_array().unwrap() {
                checked_files.push(item.as_str().unwrap().to_owned());
            }
        }
    }
    for item in manifest["malformed_fixtures"].as_array().unwrap() {
        checked_files.push(item.as_str().unwrap().to_owned());
    }
    assert!(
        checked_files.len() >= 12,
        "expected comprehensive fixture inventory, got {}",
        checked_files.len()
    );

    let mut saw_relative = false;
    let mut saw_absolute = false;
    for filename in &checked_files {
        let raw = fs::read_to_string(fixtures_dir.join(filename))
            .unwrap_or_else(|e| panic!("missing fixture {filename}: {e}"));
        let parsed: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON fixture {filename}: {e}"));
        assert!(parsed.is_object(), "{filename} must be a JSON object");

        // Private-payload guard: zero personal home paths, tailnet addresses, or secret literals.
        for forbidden in [
            "/home/",
            "/Users/",
            "/data/workspaces",
            "100.64.",
            ".ts.net",
        ] {
            assert!(
                !raw.contains(forbidden),
                "fixture {filename} leaked private path/host `{forbidden}`"
            );
        }
        assert!(
            !anvil_core::contains_disallowed_secret_input(&raw),
            "fixture {filename} contains disallowed secret literal"
        );
        if filename.contains("relative") {
            saw_relative = true;
        }
        if filename.contains("absolute") {
            saw_absolute = true;
        }
    }
    assert!(saw_relative && saw_absolute);
}

#[test]
fn gap_trust_6_pre_edit_warns_on_active_claim_conflicts_for_relative_absolute_and_worktree_paths_without_blocking()
 {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-pre-edit");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    let target_file = repo.join("src").join("core.rs");
    fs::write(&target_file, "pub fn ok() {}\n").unwrap();
    let other_file = repo.join("src").join("other.rs");
    fs::write(&other_file, "pub fn other() {}\n").unwrap();

    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let _state = init_project_with_ready_task(home, &repo, "PreEdit Conflict");

    // Claim T001 (which owns `src/core.rs`) as `worker-owner`.
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-owner",
            "claim",
            "T001",
            "--claim-id",
            "CLM-OWN1",
        ],
        None,
    );
    assert_eq!(code, Some(0), "claim failed: {out} / {err}");

    // 1. Claude Code relative path -> emits PreToolUse additionalContext conflict warning, exit 0!
    let claude_rel = json!({
        "hook_event_name": "PreToolUse",
        "cwd": repo_s,
        "tool_name": "Edit",
        "tool_input": { "file_path": "src/core.rs" }
    })
    .to_string();
    let (code, parsed, _, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "worker-other")],
        &["hook", "pre-edit"],
        Some(&claude_rel),
    );
    assert_eq!(code, Some(0), "pre-edit must never block edits: {stderr}");
    assert!(stderr.is_empty());
    let ctx = parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert_eq!(parsed["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert!(
        ctx.contains("src/core.rs") && ctx.contains("worker-owner") && ctx.contains("T001"),
        "expected conflict details in Claude PreToolUse additionalContext: {parsed}"
    );

    // 2. Antigravity absolute path -> emits valid PreToolUse protojson decision="allow" + reason
    //    conflict warning (never SessionStart-only injectSteps), exit 0!
    let agy_abs = json!({
        "conversationId": "agy-conv-1",
        "workspacePaths": [repo_s],
        "toolCall": {
            "name": "write_to_file",
            "args": { "AbsolutePath": target_file.to_str().unwrap() }
        }
    })
    .to_string();
    let (code, parsed, _, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "worker-other")],
        &["hook", "pre-edit"],
        Some(&agy_abs),
    );
    assert_eq!(code, Some(0));
    assert!(stderr.is_empty());
    assert_eq!(parsed["decision"], "allow");
    assert!(
        parsed.get("injectSteps").is_none(),
        "PreToolUse output must not emit SessionStart-only injectSteps: {parsed}"
    );
    let msg = parsed["reason"].as_str().unwrap_or("");
    assert!(
        msg.contains("src/core.rs") && msg.contains("worker-owner") && msg.contains("CLM-OWN1"),
        "expected conflict details in Antigravity PreToolUse reason: {parsed}"
    );

    // 3. Same holder editing their own claimed file -> NO conflict warning!
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "worker-owner")],
        &["hook", "pre-edit"],
        Some(&claude_rel),
    );
    assert_eq!(code, Some(0));
    assert!(
        stdout.is_empty(),
        "owner must not get self-conflict: {stdout}"
    );
    assert!(stderr.is_empty());

    // 4. Editing an unconflicting file (`src/other.rs`) -> NO conflict warning!
    let claude_other = json!({
        "hook_event_name": "PreToolUse",
        "cwd": repo_s,
        "tool_name": "Edit",
        "tool_input": { "file_path": other_file.to_str().unwrap() }
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "worker-other")],
        &["hook", "pre-edit"],
        Some(&claude_other),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());

    // 5. Linked git worktree path (`F9`): initialize git + add a linked worktree and invoke
    //    `hook pre-edit` with the absolute path inside the linked worktree -> emits conflict!
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.test"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    let wt_dir = temp.path().join("linked-wt");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt_dir.to_str().unwrap(),
        ],
    );
    let wt_file = wt_dir.join("src").join("core.rs");
    let wt_payload = json!({
        "hook_event_name": "PreToolUse",
        "cwd": wt_dir.to_str().unwrap(),
        "tool_name": "Edit",
        "tool_input": { "file_path": wt_file.to_str().unwrap() }
    })
    .to_string();
    let (code, wt_parsed, _, wt_stderr) = run_cli_with_env_and_stdin(
        Some(&wt_dir),
        &[("HOME", home), ("ANVIL_ACTOR", "worker-other")],
        &["hook", "pre-edit"],
        Some(&wt_payload),
    );
    assert_eq!(code, Some(0), "worktree pre-edit failed: {wt_stderr}");
    assert!(wt_stderr.is_empty());
    let wt_ctx = wt_parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert!(
        wt_ctx.contains("src/core.rs") && wt_ctx.contains("worker-owner"),
        "expected conflict warning for linked worktree path: {wt_parsed}"
    );
}

#[test]
fn t002_malformed_and_missing_payloads_record_notice_and_fallback_to_stderr_while_exiting_zero() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-malformed");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let state_dir =
        std::path::PathBuf::from(init_project_with_ready_task(home, &repo, "Hook Notices"));

    // 1. Unknown payload shape on post-edit -> records notice naming agent & source, exits 0!
    let unknown_shape = json!({
        "cwd": repo_s,
        "event": "unknown_future_hook_v9"
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "agent-a")],
        &["hook", "post-edit"],
        Some(&unknown_shape),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());

    // 2. Invalid JSON on pre-edit -> records notice, exits 0!
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "agent-a")],
        &["hook", "pre-edit"],
        Some("{not-json"),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());

    let notices = anvil_core::inspect_open_notices(&state_dir, Some("agent-a"), false).unwrap();
    assert_eq!(
        notices.len(),
        2,
        "expected 2 recorded hook notices: {notices:?}"
    );
    assert!(
        notices
            .iter()
            .any(|n| n.code == "hook_missing_file_path" && n.source.starts_with("hook:post-edit:")),
        "{notices:?}"
    );
    assert!(
        notices
            .iter()
            .any(|n| n.code == "hook_malformed_payload" && n.source.starts_with("hook:pre-edit:")),
        "{notices:?}"
    );

    // 3. When state_dir is read-only (cannot write notices.jsonl), hook falls back to stderr warning
    //    and STILL exits 0 so the agent can continue!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig = fs::metadata(&state_dir).unwrap().permissions();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o500)).unwrap();
        if tempfile::tempfile_in(&state_dir).is_err() {
            let (code, _, _, stderr) = run_cli_with_env_and_stdin(
                Some(&repo),
                &[("HOME", home), ("ANVIL_ACTOR", "agent-a")],
                &["hook", "post-edit"],
                Some("{not-json"),
            );
            assert_eq!(
                code,
                Some(0),
                "hook must still exit 0 on notice write failure"
            );
            assert!(
                stderr.contains("hook:post-edit:") && stderr.contains("hook_malformed_payload"),
                "expected stderr fallback warning, got: {stderr:?}"
            );
        }
        fs::set_permissions(&state_dir, orig).unwrap();
    }
}

#[test]
fn hooks_stop_gate_is_strictly_readonly_and_enforces_shared_evidence_gate() {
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
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        Some(&uninit),
        &[("HOME", home)],
        &["hook", "stop-gate", "--actor", "worker-1"],
        Some(&json!({ "cwd": uninit.to_str().unwrap() }).to_string()),
    );
    assert_eq!(code, Some(0));
    assert!(out.is_empty());
    assert!(err.is_empty());

    // 3. Initialized repo with NO active claim -> exit 0 (`continue`).
    let state_dir = init_project_with_ready_task(home, &repo, "Gate Repo");
    let (code, _, output, err) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home)],
        &["hook", "stop-gate", "--actor", "worker-1"],
        None,
    );
    assert_eq!(code, Some(0));
    assert!(output.is_empty() && err.is_empty());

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
    #[cfg(unix)]
    let db_path = Path::new(&state_dir).join("state.db");
    let events_before = fs::read(&events_path).unwrap();

    // Make `state.db` read-only (0o444 on Unix) to prove at OS level that SQLite opens `SQLITE_OPEN_READ_ONLY`!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
    }

    // Opt-in `hook stop-gate` blocks with exit 2 + JSON stdout + stderr reason naming task and next command!
    let (code, sg_json, _, sg_err) = run_cli_with_env_and_stdin(
        None,
        &[("HOME", home)],
        &["hook", "stop-gate", "--actor", "worker-1"],
        Some(&json!({ "cwd": repo_s }).to_string()),
    );
    assert_eq!(code, Some(2), "stop-gate must exit 2: {sg_json}");
    assert_eq!(sg_json["decision"], "block");
    let reason = sg_json["reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("T001") && reason.contains("anvil-rs submit T001"),
        "expected task and next command in reminder: {reason}"
    );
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

    // After independent verification the stop hook allows completion.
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
            "test -f prd.md && printf 'core-ok'",
        ],
        None,
    );
    assert_eq!(code, Some(0));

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
    assert!(!stale_doc.to_string().contains("anvil-rs reap"));
    assert!(stale_doc.to_string().contains("anvil-rs claim"));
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

fn seed_file_progress(store: &Store, claim: &ClaimView, now: Timestamp) {
    store
        .record_progress(RecordProgressInput {
            task_id: claim.task_id.clone(),
            claim_id: claim.claim_id.clone(),
            actor: claim.holder.clone(),
            phase: "edit".into(),
            summary: "edited core".into(),
            files_touched: vec!["src/core.rs".into()],
            expected_generation: Some(claim.generation),
            session_id: claim.session_id.clone(),
            now,
        })
        .unwrap();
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
        seed_file_progress(
            &store,
            &store.get_claim(&input.claim_id).unwrap(),
            claimed_at.checked_add_secs(10).unwrap(),
        );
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
    for hook in ["heartbeat", "post-edit"] {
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
fn hooks_heartbeat_resumes_only_with_pending_progress() {
    let (temp, store, claim) = expired_hook_lease(900, true);
    invoke_lease_hook(&temp, "heartbeat", "worker", "worker-session", "CLM-HOOK");
    let resumed = store.get_claim(&claim.claim_id).unwrap();
    assert!(resumed.lease_expires_at > Timestamp::now());
    assert_eq!(resumed.generation, claim.generation);
    assert_eq!(resumed.renewed_count, 1);
    assert_eq!(resumed.last_renewed_progress_seq, claim.last_progress_seq);
    assert!(store.list_all_evidence_attempts().unwrap().is_empty());
    invoke_lease_hook(&temp, "heartbeat", "worker", "worker-session", "CLM-HOOK");
    assert_eq!(store.get_claim(&claim.claim_id).unwrap(), resumed);
}

#[test]
fn hooks_post_edit_resumes_before_recording_live_file_progress() {
    let (temp, store, claim) = expired_hook_lease(900, false);
    invoke_lease_hook(&temp, "heartbeat", "worker", "worker-session", "CLM-HOOK");
    assert_eq!(store.get_claim(&claim.claim_id).unwrap(), claim);
    assert!(store.list_all_evidence_attempts().unwrap().is_empty());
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
        for hook in ["heartbeat", "post-edit"] {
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
            #[allow(
                clippy::let_underscore_must_use,
                reason = "timeout fallback ensures lock guard drops even if test panics or blocks"
            )]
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
    ] {
        let (code, _, out, err) = run_cli_with_env_and_stdin(
            Some(&repo),
            &[("HOME", home), ("ANVIL_ACTOR", "worker")],
            args,
            None,
        );
        assert_eq!(code, Some(0), "{args:?}: {out} / {err}");
    }
    let replacement = store
        .latest_claim_for_task(&TaskId::new("T001").unwrap())
        .unwrap()
        .unwrap();
    seed_file_progress(&store, &replacement, Timestamp::now());
    let before = store.canonical_snapshot().unwrap();
    for hook in ["heartbeat", "post-edit"] {
        invoke_lease_hook(&temp, hook, "worker", "original", "");
        assert_eq!(store.canonical_snapshot().unwrap(), before, "{hook}");
    }
    invoke_lease_hook(&temp, "post-edit", "worker", "unrelated", "");
    assert_ne!(store.canonical_snapshot().unwrap(), before);
}

#[test]
fn hooks_sessionless_claim_accepts_harness_session_and_post_edit_renews_lease() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sessless");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    let core_rs = repo.join("src").join("core.rs");
    fs::write(&core_rs, "pub fn v1() {}\n").unwrap();

    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let _state = init_project_with_ready_task(home, &repo, "Sessionless Claim");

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
}

#[test]
fn hooks_stop_gate_honors_prd_filter_and_doctor_reports_unsafe_config_without_aborting() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-prd-doc");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let state_dir = init_project_with_ready_task(home, &repo, "Multi PRD Gate");
    fs::write(repo.join("other.md"), sample_prd_markdown("Other")).unwrap();
    let (code, _, out, err) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home)],
        &["prd", "parse", "--id", "other", "--file", "other.md"],
        None,
    );
    assert_eq!(code, Some(0), "{out} / {err}");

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

    // An incomplete claim blocks only its own PRD.
    for (prd, expected) in [("other", 0), ("default", 2)] {
        let (code, decision, stdout, stderr) = run_cli_with_env_and_stdin(
            Some(&repo),
            &[("HOME", home)],
            &["hook", "stop-gate", "--actor", "worker-1", "--prd", prd],
            None,
        );
        assert_eq!(code, Some(expected), "{prd}: {stdout} {stderr}");
        if expected == 2 {
            assert_eq!(decision["decision"], "block");
        } else {
            assert!(stdout.is_empty() && stderr.is_empty());
        }
    }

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
fn hooks_stop_gate_redacts_output_and_ignores_unreadable_state() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sec-gate");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let state_dir = init_project_with_ready_task(home, &repo, "Sec Gate");

    // Seed a legacy pre-D001 task whose declared verification command embeds a token so
    // missing-command diagnostics prove `GateDecision` / `stop-gate` still redact legacy
    // secrets on both stdout JSON and stderr even though new writes reject secret literals.
    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let secret_cmd = format!("pytest -q --token {secret}");
    use anvil_core::{PrdId, TaskStatus, VerificationContract};
    let store = Store::open(&state_dir).unwrap();
    let task = TaskId::new("T002").unwrap();
    let lead = ActorId::new("lead").unwrap();
    store
        .create_task(
            anvil_store::CreateTaskInput {
                task_id: task.clone(),
                prd_id: PrdId::new("PRD-default").unwrap(),
                title: "Missing check".into(),
                acceptance_criteria: vec!["Passes".into()],
                conflict_files: vec![],
                conflict_groups: vec![],
                depends_on: vec![],
                verification_contract: VerificationContract {
                    required_commands: vec!["pytest -q".into()],
                    require_independent_verification: true,
                    ..VerificationContract::default()
                },
            },
            lead.clone(),
            Timestamp::now(),
        )
        .unwrap();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&task, status, None, lead.clone(), Timestamp::now())
            .unwrap();
    }
    let legacy_contract = serde_json::to_string(&VerificationContract {
        required_commands: vec![secret_cmd],
        require_independent_verification: true,
        ..VerificationContract::default()
    })
    .unwrap();
    let conn = anvil_store::open_connection(&store.db_path(), false).unwrap();
    conn.execute(
        "UPDATE tasks SET verification_contract_json = ?1 WHERE task_id = ?2",
        [legacy_contract.as_str(), task.as_str()],
    )
    .unwrap();
    drop(conn);
    drop(store);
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

    // Hook output must redact the declared command on both channels.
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

    // A symlinked or corrupt database must not block a harness session.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let db_path = Path::new(&state_dir).join("state.db");
        let moved_db = temp.path().join("moved_state.db");
        fs::rename(&db_path, &moved_db).unwrap();
        symlink(&moved_db, &db_path).unwrap();

        let (code, _, sg_out, sg_err) = run_cli_with_env_and_stdin(
            None,
            &[("HOME", home)],
            &["hook", "stop-gate", "--actor", "worker-sec"],
            Some(&json!({ "cwd": repo_s }).to_string()),
        );
        assert_eq!(code, Some(0), "stop-gate must remain default-open");
        assert!(sg_out.is_empty());
        assert!(sg_err.is_empty());

        // Corrupt the database after removing the symlink.
        fs::remove_file(&db_path).unwrap();
        fs::write(&db_path, b"corrupt-sqlite-bytes").unwrap();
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

        // Missing/unreadable state must record a hook_store_unavailable notice.
        let notices =
            anvil_core::inspect_open_notices(Path::new(&state_dir), Some("worker-sec"), false)
                .unwrap();
        assert!(
            notices
                .iter()
                .any(|n| n.code == "hook_store_unavailable"
                    && n.source.starts_with("hook:stop-gate:")),
            "expected hook_store_unavailable notice for unreadable state: {notices:?}"
        );
    }
}

#[test]
fn t006_stop_gate_reminds_once_per_claim_allows_running_check_and_handles_agent_payloads() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-t006");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let state_dir = init_project_with_ready_task(home, &repo, "T006 Stop Gate");

    // Helper to claim T001 with a fresh claim ID after releasing any prior claim.
    let claim_task = |actor: &str, claim_id: &str| {
        let (code, _, out, err) = run_cli_with_env_and_stdin(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                actor,
                "claim",
                "T001",
                "--claim-id",
                claim_id,
            ],
            None,
        );
        assert_eq!(code, Some(0), "claim {claim_id} failed: {out} / {err}");
    };
    let release_claim = |actor: &str, claim_id: &str| {
        let (code, _, out, err) = run_cli_with_env_and_stdin(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", actor, "release", claim_id, "--reason",
                "handoff",
            ],
            None,
        );
        assert_eq!(code, Some(0), "release {claim_id} failed: {out} / {err}");
    };

    // 1. Claude Code recorded Stop message: reminds once (exit 2, decision=block), allows second stop
    //    on the same claim EVEN WITHOUT stop_hook_active: true!
    claim_task("claude-worker", "CLM-CC1");
    let claude_stop = json!({
        "hook_event_name": "Stop",
        "session_id": "claude-sess-t006",
        "cwd": repo_s,
        "stop_hook_active": false
    })
    .to_string();

    let (code, parsed, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "claude-worker")],
        &["hook", "stop-gate"],
        Some(&claude_stop),
    );
    assert_eq!(
        code,
        Some(2),
        "first Claude stop must remind: {stdout} / {stderr}"
    );
    assert_eq!(parsed["decision"], "block");
    let cc_reason = parsed["reason"].as_str().unwrap_or("");
    assert!(
        cc_reason.contains("T001")
            && cc_reason.contains("CLM-CC1")
            && cc_reason.contains("anvil-rs submit T001"),
        "Claude reminder must name task, claim, and next command: {cc_reason}"
    );
    assert_eq!(stderr.trim(), cc_reason);

    // Second stop (same claim, stop_hook_active still false) -> allowed silently!
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "claude-worker")],
        &["hook", "stop-gate"],
        Some(&claude_stop),
    );
    assert_eq!(
        code,
        Some(0),
        "second Claude stop must allow: {stdout} / {stderr}"
    );
    assert!(stdout.is_empty() && stderr.is_empty());

    // Continuation stop (stop_hook_active: true) -> allowed silently!
    let claude_cont = json!({
        "hook_event_name": "Stop",
        "session_id": "claude-sess-t006",
        "cwd": repo_s,
        "stop_hook_active": true
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "claude-worker")],
        &["hook", "stop-gate"],
        Some(&claude_cont),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.is_empty() && stderr.is_empty());

    release_claim("claude-worker", "CLM-CC1");

    // 2. Antigravity recorded Stop message: non-normal termination reasons allow without consuming
    //    the reminder; normal NO_TOOL_CALL reminds once (exit 0, decision=continue); second stop allows ({}).
    claim_task("agy-worker", "CLM-AGY1");
    for term_reason in ["USER_CANCELED", "ERROR", "MAX_INVOCATIONS"] {
        let agy_abort = json!({
            "conversationId": "agy-conv-t006",
            "workspacePaths": [repo_s],
            "executionNum": 0,
            "terminationReason": term_reason,
            "fullyIdle": true,
            "continuationActive": false
        })
        .to_string();
        let (code, parsed, stdout, stderr) = run_cli_with_env_and_stdin(
            Some(&repo),
            &[("HOME", home), ("ANVIL_ACTOR", "agy-worker")],
            &["hook", "stop-gate"],
            Some(&agy_abort),
        );
        assert_eq!(code, Some(0), "{term_reason}: {stdout} / {stderr}");
        assert_eq!(parsed, json!({}), "{term_reason} must allow stop");
        assert!(stderr.is_empty());
    }

    let agy_stop = json!({
        "conversationId": "agy-conv-t006",
        "workspacePaths": [repo_s],
        "executionNum": 0,
        "terminationReason": "NO_TOOL_CALL",
        "fullyIdle": true,
        "continuationActive": false
    })
    .to_string();
    let (code, parsed, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "agy-worker")],
        &["hook", "stop-gate"],
        Some(&agy_stop),
    );
    assert_eq!(
        code,
        Some(0),
        "Antigravity Stop must exit 0 with decision=continue: {stdout} / {stderr}"
    );
    assert_eq!(parsed["decision"], "continue");
    let agy_reason = parsed["reason"].as_str().unwrap_or("");
    assert!(
        agy_reason.contains("T001")
            && agy_reason.contains("CLM-AGY1")
            && agy_reason.contains("anvil-rs submit T001"),
        "Antigravity reminder must name task, claim, and next command: {agy_reason}"
    );
    assert!(stderr.is_empty());

    // Second Antigravity stop (same claim, continuationActive still false) -> allows with {}.
    let (code, parsed, _, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "agy-worker")],
        &["hook", "stop-gate"],
        Some(&agy_stop),
    );
    assert_eq!(code, Some(0));
    assert_eq!(parsed, json!({}));
    assert!(stderr.is_empty());

    // Antigravity continuationActive: true -> allows with {}.
    let agy_cont = json!({
        "conversationId": "agy-conv-t006",
        "workspacePaths": [repo_s],
        "executionNum": 1,
        "terminationReason": "NO_TOOL_CALL",
        "fullyIdle": true,
        "continuationActive": true
    })
    .to_string();
    let (code, parsed, _, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "agy-worker")],
        &["hook", "stop-gate"],
        Some(&agy_cont),
    );
    assert_eq!(code, Some(0));
    assert_eq!(parsed, json!({}));
    assert!(stderr.is_empty());

    release_claim("agy-worker", "CLM-AGY1");

    // 3. Queued or running check for the claim allows the stop without reminding!
    claim_task("check-worker", "CLM-CHK1");
    let store = Store::open(&state_dir).unwrap();
    let dummy_sha = "1".repeat(40);
    let dummy_tree = "2".repeat(40);
    store
        .record_check_queued(
            anvil_core::CheckQueuedData {
                check_id: "CHK-Q1".to_owned(),
                task_id: TaskId::new("T001").unwrap(),
                claim_id: Some(ClaimId::new("CLM-CHK1").unwrap()),
                commit_sha: dummy_sha.clone(),
                tree_sha: dummy_tree.clone(),
                commands: vec!["test -f prd.md && printf 'core-ok'".to_owned()],
                status: anvil_core::PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: false,
            },
            ActorId::new("check-worker").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    drop(store);

    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "check-worker")],
        &["hook", "stop-gate"],
        Some(&claude_stop),
    );
    assert_eq!(
        code,
        Some(0),
        "queued check must allow stop: {stdout} / {stderr}"
    );
    assert!(stdout.is_empty() && stderr.is_empty());

    let store = Store::open(&state_dir).unwrap();
    store
        .record_check_queued(
            anvil_core::CheckQueuedData {
                check_id: "CHK-Q1".to_owned(),
                task_id: TaskId::new("T001").unwrap(),
                claim_id: Some(ClaimId::new("CLM-CHK1").unwrap()),
                commit_sha: dummy_sha,
                tree_sha: dummy_tree,
                commands: vec!["test -f prd.md && printf 'core-ok'".to_owned()],
                status: anvil_core::PendingCheckStatus::Running,
                worker_attempts: 1,
                worker_pid: None,
                fresh: false,
            },
            ActorId::new("check-worker").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    drop(store);

    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "check-worker")],
        &["hook", "stop-gate"],
        Some(&claude_stop),
    );
    assert_eq!(
        code,
        Some(0),
        "running check must allow stop: {stdout} / {stderr}"
    );
    assert!(stdout.is_empty() && stderr.is_empty());

    release_claim("check-worker", "CLM-CHK1");

    // 4. Symlinked stop-reminders.json allows stop and records notice without following symlink.
    claim_task("sym-worker", "CLM-SYM1");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let reminder_path = Path::new(&state_dir).join("stop-reminders.json");
        let outside = temp.path().join("outside.json");
        fs::write(&outside, "{}").unwrap();
        if reminder_path.exists() {
            fs::remove_file(&reminder_path).unwrap();
        }
        symlink(&outside, &reminder_path).unwrap();

        let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
            Some(&repo),
            &[("HOME", home), ("ANVIL_ACTOR", "sym-worker")],
            &["hook", "stop-gate"],
            Some(&claude_stop),
        );
        assert_eq!(code, Some(0), "symlinked reminder state must fail open");
        assert!(stdout.is_empty() && stderr.is_empty());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "{}");
        let notices =
            anvil_core::inspect_open_notices(Path::new(&state_dir), Some("sym-worker"), false)
                .unwrap();
        assert!(
            notices
                .iter()
                .any(|n| n.code == "hook_stop_reminder_state_unreadable"),
            "expected symlink reminder notice: {notices:?}"
        );
        fs::remove_file(&reminder_path).unwrap();
    }

    // 5. Missing state.db (events.jsonl present) allows stop and records hook_store_unavailable notice.
    let db_path = Path::new(&state_dir).join("state.db");
    fs::remove_file(&db_path).unwrap();
    for (payload, expect_agy) in [(&claude_stop, false), (&agy_stop, true)] {
        let (code, parsed, stdout, stderr) = run_cli_with_env_and_stdin(
            Some(&repo),
            &[("HOME", home), ("ANVIL_ACTOR", "missing-db-worker")],
            &["hook", "stop-gate"],
            Some(payload),
        );
        assert_eq!(
            code,
            Some(0),
            "missing state.db must allow stop: {stdout} / {stderr}"
        );
        if expect_agy {
            assert_eq!(parsed, json!({}));
        } else {
            assert!(stdout.is_empty());
        }
        assert!(stderr.is_empty());
    }
    let notices =
        anvil_core::inspect_open_notices(Path::new(&state_dir), Some("missing-db-worker"), false)
            .unwrap();
    assert!(
        notices
            .iter()
            .any(|n| n.code == "hook_store_unavailable" && n.source.starts_with("hook:stop-gate:")),
        "expected hook_store_unavailable notice for missing state.db: {notices:?}"
    );
}

#[test]
fn t006_concurrent_stop_gate_and_inactive_pruning_preserve_active_reminders() {
    use anvil_core::{PrdId, TaskStatus, VerificationContract};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Barrier};

    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-t006-race");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let state_dir = init_project_with_ready_task(home, &repo, "T006 Race & Pruning");

    // Seed T002 and T003 as ready tasks alongside T001.
    let store = Store::open(&state_dir).unwrap();
    let lead = ActorId::new("lead").unwrap();
    for tid in ["T002", "T003"] {
        let task = TaskId::new(tid).unwrap();
        store
            .create_task(
                anvil_store::CreateTaskInput {
                    task_id: task.clone(),
                    prd_id: PrdId::new("PRD-default").unwrap(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Done".into()],
                    conflict_files: vec![],
                    conflict_groups: vec![],
                    depends_on: vec![],
                    verification_contract: VerificationContract {
                        required_commands: vec!["test -f prd.md".into()],
                        require_independent_verification: true,
                        ..VerificationContract::default()
                    },
                },
                lead.clone(),
                Timestamp::now(),
            )
            .unwrap();
        for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
            store
                .transition_task(&task, status, None, lead.clone(), Timestamp::now())
                .unwrap();
        }
    }
    drop(store);

    for (actor, task_id, claim_id) in [
        ("worker-a", "T001", "CLM-C1"),
        ("worker-b", "T002", "CLM-C2"),
        ("worker-c", "T003", "CLM-C3"),
    ] {
        let (code, _, out, err) = run_cli_with_env_and_stdin(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                actor,
                "claim",
                task_id,
                "--claim-id",
                claim_id,
            ],
            None,
        );
        assert_eq!(code, Some(0), "claim {claim_id} failed: {out} / {err}");
    }

    // 1. Concurrent stop-gate calls on worker-a and worker-b (4 threads each):
    //    exactly 1 reminder per claim and neither suppression entry is lost.
    let barrier = Arc::new(Barrier::new(8));
    let payload = Arc::new(
        json!({
            "hook_event_name": "Stop",
            "cwd": repo_s,
            "stop_hook_active": false
        })
        .to_string(),
    );
    let mut handles = Vec::new();
    for actor in ["worker-a", "worker-b"] {
        for _ in 0..4 {
            let b = Arc::clone(&barrier);
            let p = Arc::clone(&payload);
            let h = home.to_owned();
            let r = repo.clone();
            let a = actor.to_owned();
            handles.push(std::thread::spawn(move || {
                b.wait();
                let (code, _, _, _) = run_cli_with_env_and_stdin(
                    Some(&r),
                    &[("HOME", &h), ("ANVIL_ACTOR", &a)],
                    &["hook", "stop-gate"],
                    Some(&p),
                );
                (a, code)
            }));
        }
    }
    let mut reminded_a = 0usize;
    let mut reminded_b = 0usize;
    for handle in handles {
        let (actor, code) = handle.join().unwrap();
        match (actor.as_str(), code) {
            ("worker-a", Some(2)) => reminded_a += 1,
            ("worker-b", Some(2)) => reminded_b += 1,
            (_, Some(0)) => {}
            other => panic!("unexpected concurrent stop-gate outcome: {other:?}"),
        }
    }
    assert_eq!(reminded_a, 1, "worker-a must receive exactly 1 reminder");
    assert_eq!(reminded_b, 1, "worker-b must receive exactly 1 reminder");

    let reminder_path = Path::new(&state_dir).join("stop-reminders.json");
    let mut saved: BTreeMap<String, String> =
        serde_json::from_slice(&fs::read(&reminder_path).unwrap()).unwrap();
    assert!(saved.contains_key("CLM-C1:1"));
    assert!(saved.contains_key("CLM-C2:1"));

    // 2. Inactive pruning: add 300 stale inactive claims + backdate active CLM-C1:1.
    //    Triggering a save via worker-c (CLM-C3) must prune inactive claims while
    //    preserving ALL already-reminded active claims (including backdated CLM-C1:1).
    for i in 0..300 {
        saved.insert(
            format!("CLM-OLD-{i:03}:1"),
            "2020-01-01T00:00:00Z".to_owned(),
        );
    }
    saved.insert("CLM-C1:1".to_owned(), "2020-01-01T00:00:00Z".to_owned());
    fs::write(&reminder_path, serde_json::to_vec(&saved).unwrap()).unwrap();

    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "worker-c")],
        &["hook", "stop-gate"],
        Some(&payload),
    );
    assert_eq!(code, Some(2), "worker-c must remind: {stdout} / {stderr}");

    let after: BTreeMap<String, String> =
        serde_json::from_slice(&fs::read(&reminder_path).unwrap()).unwrap();
    assert_eq!(
        after.len(),
        3,
        "expected only the 3 active claims after pruning 300 inactive entries: {after:?}"
    );
    assert!(
        after.contains_key("CLM-C1:1"),
        "active CLM-C1:1 must not be evicted"
    );
    assert!(
        after.contains_key("CLM-C2:1"),
        "active CLM-C2:1 must not be evicted"
    );
    assert!(after.contains_key("CLM-C3:1"), "new CLM-C3:1 must be saved");

    // Confirm worker-a remains suppressed!
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&repo),
        &[("HOME", home), ("ANVIL_ACTOR", "worker-a")],
        &["hook", "stop-gate"],
        Some(&payload),
    );
    assert_eq!(
        code,
        Some(0),
        "backdated active CLM-C1:1 must stay suppressed: {stdout} / {stderr}"
    );
    assert!(stdout.is_empty() && stderr.is_empty());

    // 3. Uninitialized directory must emit zero bytes even for Antigravity continuationActive=true.
    let uninit = temp.path().join("uninit-stop-cont");
    fs::create_dir_all(&uninit).unwrap();
    let agy_uninit_cont = json!({
        "conversationId": "agy-uninit",
        "workspacePaths": [uninit.to_str().unwrap()],
        "continuationActive": true
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(&uninit),
        &[("HOME", home)],
        &["hook", "stop-gate"],
        Some(&agy_uninit_cont),
    );
    assert_eq!(code, Some(0));
    assert!(
        stdout.is_empty() && stderr.is_empty(),
        "uninitialized Antigravity continuation must emit 0 bytes: stdout={stdout:?} stderr={stderr:?}"
    );
}

#[test]
fn t109_closing_marker_hooks_exit_cleanly_without_state_change_or_nested_review() {
    let (temp, store, claim) = expired_hook_lease(900, false);
    let state_dir = store.state_dir().to_path_buf();
    let events_path = state_dir.join("events.jsonl");
    let notices_path = state_dir.join("notices.jsonl");
    let waiter_state_path = state_dir.join("closing-waiter.state");

    let before_snapshot = store.canonical_snapshot().unwrap();
    let before_events = fs::read_to_string(&events_path).unwrap().lines().count();
    let before_notices = fs::read_to_string(&notices_path).ok();

    let repo_str = temp.path().to_str().unwrap();
    let file_str = temp.path().join("src/a.rs").to_str().unwrap().to_owned();
    let base_env = [
        ("ANVIL_STATE_LAYOUT", "local"),
        ("ANVIL_ACTOR", "worker"),
        ("ANVIL_SESSION_ID", "worker-session"),
        ("ANVIL_CLAIM_ID", "CLM-HOOK"),
        ("ANVIL_RS_CLOSING", "1"),
    ];

    let standard_payload = json!({
        "cwd": repo_str,
        "tool_input": { "file_path": file_str },
    })
    .to_string();

    for hook in [
        "session-start",
        "pre-edit",
        "post-edit",
        "heartbeat",
        "stop-gate",
    ] {
        let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
            Some(temp.path()),
            &base_env,
            &["hook", hook],
            Some(&standard_payload),
        );
        assert_eq!(code, Some(0), "{hook}: {stdout} / {stderr}");
        assert!(
            stdout.is_empty() && stderr.is_empty(),
            "{hook} under ANVIL_RS_CLOSING must be silent: {stdout:?} / {stderr:?}"
        );
    }

    // Antigravity pre-edit must still allow writing tests/report in the review copy.
    let agy_pre_edit = json!({
        "conversationId": "conv-closing-1",
        "toolCall": { "args": { "file_path": file_str } },
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(temp.path()),
        &base_env,
        &["hook", "pre-edit"],
        Some(&agy_pre_edit),
    );
    assert_eq!(code, Some(0), "agy pre-edit: {stdout} / {stderr}");
    let agy_json: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(agy_json["decision"], "allow");
    assert!(stderr.is_empty());

    // Antigravity post-edit acknowledges cleanly without mutating state.
    let agy_post_edit = json!({
        "conversationId": "conv-closing-1",
        "toolCall": { "args": { "file_path": file_str } },
    })
    .to_string();
    let (code, _, stdout, stderr) = run_cli_with_env_and_stdin(
        Some(temp.path()),
        &base_env,
        &["hook", "post-edit"],
        Some(&agy_post_edit),
    );
    assert_eq!(code, Some(0), "agy post-edit: {stdout} / {stderr}");
    assert_eq!(stdout.trim(), "{}");
    assert!(stderr.is_empty());

    // Zero state mutations, zero notice mutations, and zero nested closing waiter started.
    assert_eq!(store.canonical_snapshot().unwrap(), before_snapshot);
    assert_eq!(
        fs::read_to_string(&events_path).unwrap().lines().count(),
        before_events
    );
    assert_eq!(fs::read_to_string(&notices_path).ok(), before_notices);
    assert!(!waiter_state_path.exists());

    // Ordinary author hook without ANVIL_RS_CLOSING remains available and renews the lease.
    invoke_lease_hook(&temp, "post-edit", "worker", "worker-session", "CLM-HOOK");
    let resumed = store.get_claim(&claim.claim_id).unwrap();
    assert_eq!(resumed.renewed_count, 1);
    assert!(resumed.last_progress_seq > claim.last_progress_seq);
}
