#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anvil_actions::RefusalKind;
use serde_json::Value;

fn anvil_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_anvil-rs"))
}

fn run_json(state_dir: &Path, args: &[&str]) -> (bool, Value) {
    // Keep state-only lifecycle tests outside the source checkout. A Git
    // claim would otherwise create a real branch and linked worktree.
    let root = state_dir.parent().unwrap();
    let output = anvil_bin()
        .current_dir(root)
        .env("HOME", root)
        .env("ANVIL_RS_HOME", root.join("home"))
        .env_remove("ANVIL_RS_STATE_DIR")
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let raw = if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let parsed: Value = serde_json::from_str(raw).unwrap_or_else(|e| {
        panic!("expected JSON from anvil-rs {args:?}, parse err: {e}\nstdout: {stdout}\nstderr: {stderr}")
    });
    (output.status.success(), parsed)
}

#[test]
fn cli_version_and_hook_smoke_work() {
    let ver = anvil_bin().arg("--version").output().unwrap();
    assert!(ver.status.success());
    let text = String::from_utf8_lossy(&ver.stdout);
    assert!(
        text.contains("anvil-rs"),
        "unexpected --version output: {text}"
    );

    let dir = tempfile::tempdir().unwrap();
    let (ok, payload) = run_json(&dir.path().join("state"), &["hook", "smoke"]);
    assert!(ok, "hook smoke failed: {payload}");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["command"], "hook");
    assert_eq!(payload["data"]["hook"], "smoke");
}

#[test]
fn cli_end_to_end_strict_lifecycle_verify_apply_and_replay() {
    let root = tempfile::tempdir().unwrap();
    let state_dir = root.path().join("state");
    let work_dir = root.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();

    let verifier_keys = root.path().join("verifier-keys");
    let reviewer_keys = root.path().join("reviewer-keys");
    let untrusted_keys = root.path().join("untrusted-keys");

    // 1. Keygen for independent verifier, trusted reviewer, and untrusted signer
    let (ok, v_key_json) = run_json(
        &state_dir,
        &["keygen", "--keys-dir", verifier_keys.to_str().unwrap()],
    );
    assert!(ok, "verifier keygen failed: {v_key_json}");
    let v_pub = v_key_json["data"]["public_key"]
        .as_str()
        .unwrap()
        .to_owned();

    let (ok, r_key_json) = run_json(
        &state_dir,
        &["keygen", "--keys-dir", reviewer_keys.to_str().unwrap()],
    );
    assert!(ok, "reviewer keygen failed: {r_key_json}");
    let r_fp = r_key_json["data"]["signer_id"].as_str().unwrap().to_owned();

    let (ok, _) = run_json(
        &state_dir,
        &["keygen", "--keys-dir", untrusted_keys.to_str().unwrap()],
    );
    assert!(ok);

    let v_trust_file = root.path().join("trusted_verifiers.txt");
    let r_trust_file = root.path().join("trusted_reviewers.txt");
    fs::write(&v_trust_file, format!("# verifiers\n{v_pub}\n")).unwrap();
    fs::write(&r_trust_file, format!("# reviewers\n{r_fp} primary\n")).unwrap();

    // 2. Init + Status
    let (ok, init_json) = run_json(
        &state_dir,
        &["init", "--name", "CLI E2E", "--project-id", "cli-e2e"],
    );
    assert!(ok, "init failed: {init_json}");
    assert_eq!(init_json["data"]["project_id"], "cli-e2e");

    let (ok, status_json) = run_json(&state_dir, &["status"]);
    assert!(ok, "status failed: {status_json}");
    assert_eq!(status_json["data"]["schema_version"], 2);
    let reason = status_json["data"]["state_reason"].as_str().unwrap();
    assert!(reason.contains("explicit"));
    let human = anvil_bin()
        .current_dir(root.path())
        .env("HOME", root.path())
        .env("ANVIL_RS_HOME", root.path().join("home"))
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("status")
        .output()
        .unwrap();
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(
        human.status.success()
            && text.contains(reason)
            && text.contains(state_dir.to_str().unwrap()),
        "{text}"
    );
    assert_eq!(status_json["data"]["policy"]["strict_evidence_gate"], true);

    // 3. PRD create -> review -> approve
    let (ok, _) = run_json(
        &state_dir,
        &["prd", "create", "--id", "PRD-001", "--title", "CLI Core"],
    );
    assert!(ok);
    let (ok, _) = run_json(&state_dir, &["prd", "review", "--id", "PRD-001"]);
    assert!(ok);
    let (ok, _) = run_json(
        &state_dir,
        &["prd", "review", "--id", "PRD-001", "--approve"],
    );
    assert!(ok);

    // 4. Task create -> review -> ready (with 2 verification commands to exercise multi-cmd digest parity)
    let verify_cmd_1 = "printf 'cli-e2e-ok-1'";
    let verify_cmd_2 = "printf 'cli-e2e-ok-2'";
    let (ok, _) = run_json(
        &state_dir,
        &[
            "task",
            "create",
            "--id",
            "T001",
            "--prd",
            "PRD-001",
            "--title",
            "Ship fast CLI",
            "--acceptance-criterion",
            "CLI executes full strict lifecycle cleanly",
            "--verify-cmd",
            verify_cmd_1,
            "--verify-cmd",
            verify_cmd_2,
            "--conflict-file",
            "crates/anvil-cli/src/main.rs",
        ],
    );
    assert!(ok);
    let (ok, _) = run_json(&state_dir, &["task", "review", "--id", "T001"]);
    assert!(ok);
    let (ok, _) = run_json(&state_dir, &["task", "ready", "--id", "T001"]);
    assert!(ok);

    // A manually created PRD and task have no managed source.
    let (ok, packet) = run_json(&state_dir, &["packet", "T001"]);
    assert!(ok, "{packet}");
    assert_eq!(packet["data"]["packet"]["packet_context_bytes"], 0);
    assert_eq!(
        packet["data"]["packet"]["required_proofs"][1]["command"],
        verify_cmd_2
    );

    // 5. Claim -> Progress-gated Renew -> Submit
    let (ok, claim) = run_json(
        &state_dir,
        &[
            "claim",
            "T001",
            "--claim-id",
            "CLM-0001",
            "--actor",
            "agent:worker",
        ],
    );
    assert!(ok, "{claim}");
    assert_eq!(claim["data"]["isolation_action"], "non_git");

    // Renew without observed file progress MUST no-op without extending lease
    let (ok_renew_early, renew_early_json) = run_json(
        &state_dir,
        &[
            "renew",
            "CLM-0001",
            "--actor",
            "agent:worker",
            "--ttl-secs",
            "1800",
        ],
    );
    assert!(ok_renew_early, "renew without progress should return no-op");
    assert_eq!(renew_early_json["data"]["renewed"], false);
    assert_eq!(renew_early_json["data"]["noop"], true);
    assert_eq!(renew_early_json["data"]["claim"]["renewed_count"], 0);

    let (ok, _) = run_json(
        &state_dir,
        &[
            "progress",
            "T001",
            "--claim",
            "CLM-0001",
            "--actor",
            "agent:worker",
            "--phase",
            "impl",
            "--summary",
            "Wired CLI commands",
            "--file",
            "crates/anvil-cli/src/main.rs",
        ],
    );
    assert!(ok);

    // Renew AFTER observed file progress succeeds
    let (ok_renew, renew_json) = run_json(
        &state_dir,
        &[
            "renew",
            "CLM-0001",
            "--actor",
            "agent:worker",
            "--ttl-secs",
            "1800",
        ],
    );
    assert!(ok_renew, "renew after progress should succeed");
    assert_eq!(renew_json["data"]["renewed"], true);
    assert_eq!(renew_json["data"]["claim"]["renewed_count"], 1);

    // Reap smoke check (0 expired claims)
    let (ok_reap, reap_json) = run_json(&state_dir, &["reap"]);
    assert!(ok_reap);
    assert_eq!(reap_json["data"]["reaped_count"], 0);

    let (ok, submit_json) = run_json(
        &state_dir,
        &[
            "submit",
            "T001",
            "--claim",
            "CLM-0001",
            "--actor",
            "agent:worker",
            "--cwd",
            work_dir.to_str().unwrap(),
            "--cmd",
            verify_cmd_1,
            "--cmd",
            verify_cmd_2,
        ],
    );
    assert!(ok, "submit failed: {submit_json}");
    let submit_digest = submit_json["data"]["evidence_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let store_check = anvil_store::Store::open(&state_dir).unwrap();
    let loaded_digest = store_check
        .get_evidence_bundle(
            &anvil_core::TaskId::new("T001").unwrap(),
            &anvil_core::ClaimId::new("CLM-0001").unwrap(),
        )
        .unwrap()
        .digest()
        .unwrap();
    assert_eq!(submit_digest, loaded_digest);

    // 6. Apply BEFORE verify MUST FAIL (strict evidence gate ON by default)
    let (ok_early, _) = run_json(
        &state_dir,
        &[
            "apply",
            "T001",
            "--claim",
            "CLM-0001",
            "--reviewer",
            "human:reviewer",
            "--decision",
            "approved",
            "--keys-dir",
            reviewer_keys.to_str().unwrap(),
            "--trust-list",
            r_trust_file.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust_file.to_str().unwrap(),
        ],
    );
    assert!(!ok_early, "apply before independent verification must fail");

    // 7. Run independent verify (S1 moat)
    let (ok, ver_json) = run_json(
        &state_dir,
        &[
            "verify",
            "T001",
            "--claim",
            "CLM-0001",
            "--verifier",
            "agent:verifier",
            "--keys-dir",
            verifier_keys.to_str().unwrap(),
            "--trust-list",
            v_trust_file.to_str().unwrap(),
            "--cwd",
            work_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "verify failed: {ver_json}");
    assert_eq!(ver_json["data"]["all_passed"], true);

    // 8. Apply with untrusted key MUST FAIL (fail-closed)
    let (ok_untrusted, _) = run_json(
        &state_dir,
        &[
            "apply",
            "T001",
            "--claim",
            "CLM-0001",
            "--reviewer",
            "human:reviewer",
            "--decision",
            "approved",
            "--keys-dir",
            untrusted_keys.to_str().unwrap(),
            "--trust-list",
            r_trust_file.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust_file.to_str().unwrap(),
        ],
    );
    assert!(!ok_untrusted, "untrusted signer must fail closed");

    // 9. Self-review MUST FAIL
    let (ok_self, _) = run_json(
        &state_dir,
        &[
            "apply",
            "T001",
            "--claim",
            "CLM-0001",
            "--reviewer",
            "agent:worker",
            "--decision",
            "approved",
            "--keys-dir",
            reviewer_keys.to_str().unwrap(),
            "--trust-list",
            r_trust_file.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust_file.to_str().unwrap(),
        ],
    );
    assert!(!ok_self, "self-review must be rejected");

    // 10. Trusted independent apply -> Done!
    let (ok, apply_json) = run_json(
        &state_dir,
        &[
            "apply",
            "T001",
            "--claim",
            "CLM-0001",
            "--reviewer",
            "human:reviewer",
            "--decision",
            "approved",
            "--keys-dir",
            reviewer_keys.to_str().unwrap(),
            "--trust-list",
            r_trust_file.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust_file.to_str().unwrap(),
            "--rationale",
            "Independently verified",
        ],
    );
    assert!(ok, "apply failed: {apply_json}");
    assert_eq!(apply_json["data"]["task_status"], "done");

    // 11. Wipe SQLite projection and verify `anvil-rs replay --json`
    for suffix in ["", "-wal", "-shm"] {
        let p = state_dir.join(format!("state.db{suffix}"));
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    let (ok, replay_json) = run_json(&state_dir, &["replay"]);
    assert!(ok, "replay failed: {replay_json}");
    assert!(replay_json["data"]["events_replayed"].as_u64().unwrap() >= 12);

    let (ok, task_json) = run_json(&state_dir, &["task", "show", "--id", "T001"]);
    assert!(ok, "task show after replay failed: {task_json}");
    assert_eq!(task_json["data"]["status"], "done");
}

fn run_cli_with_env(
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
    args: &[&str],
) -> (bool, Value, String, String) {
    run_cli_command_with_env(anvil_bin(), cwd, envs, args)
}

fn run_cli_command_with_env(
    mut cmd: Command,
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
    args: &[&str],
) -> (bool, Value, String, String) {
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    // Isolate from any ambient ANVIL_* / harness env vars in the host test runner.
    for key in [
        "ANVIL_ROOT",
        "ANVIL_HOME",
        "ANVIL_RS_HOME",
        "ANVIL_RS_MOUNTINFO_PATH",
        "ANVIL_PRD",
        "ANVIL_ACTOR",
        "ANVIL_GATE_ACTOR",
        "ANVIL_RS_STATE_DIR",
        "ANVIL_STATE_LAYOUT",
        "ANVIL_HARNESS",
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
    let output = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let raw = if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let parsed: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
    (output.status.success(), parsed, stdout, stderr)
}

fn sample_prd_markdown(title: &str) -> String {
    format!(
        r#"# Project: {title}

## Summary

Clean-slate sample PRD for CLI integration tests.

## Goals

- Deliver deterministic planning and verification.

## Non-Goals

- No external network calls.

## Assumptions

### A001: Local verification runs offline.

**Rationale:** Deterministic execution keeps tests fast.

**Requirements:** R001

## Requirements

- R001: Implement deterministic CLI workflow commands with strict proof verification.

## Acceptance Criteria

- All verification commands pass cleanly.

## Features

### F001: Core Workflow

End-to-end CLI workflow.

**Requirements:** R001

## Tasks

### T001: Build core module

**Feature:** F001
**Priority:** high
**Likely files:** src/core.rs

Implement core functionality.

**Acceptance criteria:**

- Core module passes deterministic verification.

**Verification:**

- `printf 'core-ok'`

### T002: Wire CLI consumer

**Feature:** F001
**Priority:** medium
**Likely files:** src/cli.rs
**Dependencies:** T001

Wire CLI command into consumer.

**Acceptance criteria:**

- CLI consumer passes deterministic verification.

**Verification:**

- `printf 'cli-ok'`
"#
    )
}

#[test]
fn cli_smart_anvil_root_maps_repo_and_worktree_to_canonical_home_workspace() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let clone_a_parent = temp.path().join("parent-a");
    let clone_b_parent = temp.path().join("parent-b");
    let repo_a = clone_a_parent.join("same-name");
    let repo_b = clone_b_parent.join("same-name");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();

    // Initialize git repo in repo_a + linked worktree wt_a
    let status = Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    assert!(status.status.success());
    let _ = Command::new("git")
        .args(["config", "user.email", "ci@example.test"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["config", "user.name", "CI"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    fs::write(repo_a.join("README.md"), "# repo-a\n").unwrap();
    let _ = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    let wt_a = temp.path().join("wt-t001");
    let wt_out = Command::new("git")
        .args([
            "worktree",
            "add",
            "-b",
            "agent/t001-test",
            wt_a.to_str().unwrap(),
        ])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    assert!(
        wt_out.status.success(),
        "git worktree add failed: {}",
        String::from_utf8_lossy(&wt_out.stderr)
    );

    let home_str = fake_home.to_str().unwrap();
    let repo_a_str = repo_a.to_str().unwrap();
    let repo_b_str = repo_b.to_str().unwrap();
    let wt_a_str = wt_a.to_str().unwrap();

    // 1. Initialize repo_a via --cwd (HOME layout by default; NO repo_a/.anvil created!)
    let (ok, init_a, _, stderr) = run_cli_with_env(
        None,
        &[("HOME", home_str)],
        &[
            "--cwd",
            repo_a_str,
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--name",
            "Repo A",
        ],
    );
    assert!(ok, "init repo_a failed: {init_a} / {stderr}");
    assert_eq!(init_a["ok"], true);
    assert_eq!(init_a["command"], "init");
    assert!(!repo_a.join(".anvil").exists());
    assert!(!repo_a.join(".anvil-rs").exists());
    let state_dir_a = init_a["data"]["state_dir"].as_str().unwrap().to_owned();
    let prd_path_a = init_a["data"]["prd_path"].as_str().unwrap().to_owned();
    assert!(state_dir_a.starts_with(home_str));
    assert!(
        state_dir_a.contains(".anvil-rs"),
        "home workspace must live under ~/.anvil-rs: {state_dir_a}"
    );
    assert!(prd_path_a.ends_with("PRD-default.md"));

    // 2. Passing `--cwd <repo_a>` maps to canonical HOME workspace even if legacy ANVIL_ROOT / ANVIL_HOME are inherited!
    let (ok, status_root, _, stderr) = run_cli_with_env(
        Some(temp.path()),
        &[
            ("HOME", home_str),
            ("ANVIL_ROOT", repo_b_str),
            ("ANVIL_HOME", temp.path().to_str().unwrap()),
        ],
        &["--cwd", repo_a_str, "status", "--json"],
    );
    assert!(
        ok,
        "--cwd canonical HOME resolution failed: {status_root} / {stderr}"
    );
    assert_eq!(status_root["ok"], true);
    assert_eq!(status_root["data"]["project_id"], "repo-a");
    assert_eq!(status_root["data"]["state_dir"], state_dir_a);
    assert_eq!(status_root["data"]["prd_path"], prd_path_a);

    // 3. Running from linked git worktree wt_a maps to the EXACT SAME canonical HOME workspace!
    let (ok, status_wt, _, _) = run_cli_with_env(
        Some(&wt_a),
        &[("HOME", home_str), ("ANVIL_ROOT", repo_b_str)],
        &["--root", wt_a_str, "--json", "status"],
    );
    assert!(ok, "worktree status failed: {status_wt}");
    assert_eq!(status_wt["data"]["state_dir"], state_dir_a);

    // 4. Separate repo with identical basename (`parent-b/same-name`) maps to a DISTINCT workspace!
    let (ok, init_b, _, _) = run_cli_with_env(
        None,
        &[("HOME", home_str)],
        &["--cwd", repo_b_str, "--json", "init", "--name", "Repo B"],
    );
    assert!(ok, "init repo_b failed: {init_b}");
    let state_dir_b = init_b["data"]["state_dir"].as_str().unwrap().to_owned();
    assert_ne!(state_dir_a, state_dir_b);

    // 5. Nonexistent --cwd fails closed with `invalid_state_root`
    let missing_root = temp.path().join("does-not-exist");
    let (ok_bad, bad_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home_str)],
        &["--cwd", missing_root.to_str().unwrap(), "status", "--json"],
    );
    assert!(!ok_bad);
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["error"]["code"], "invalid_state_root");
}

#[test]
fn cli_prd_qualification_and_bare_id_disambiguation_never_cross_targets_default() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "init", "--name", "Multi PRD"],
    );
    assert!(ok);

    // Create & approve PRD-default and PRD-feature-x
    for (prd, title) in [
        ("PRD-default", "Default PRD"),
        ("PRD-feature-x", "Feature X PRD"),
    ] {
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "prd", "create", "--id", prd,
                "--title", title,
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "prd", "review", "--id", prd,
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "lead",
                "prd",
                "review",
                "--id",
                prd,
                "--approve",
            ],
        );
        assert!(ok);
    }

    // Create default:T001, feature-x:T001, and unique feature-x:T002
    for (tid, prd, title, file) in [
        ("default:T001", "PRD-default", "Default task 1", "src/a.rs"),
        (
            "feature-x:T001",
            "PRD-feature-x",
            "Feature X task 1",
            "src/b.rs",
        ),
        (
            "feature-x:T002",
            "PRD-feature-x",
            "Feature X unique task 2",
            "src/c.rs",
        ),
    ] {
        let (ok, created, _, err) = run_cli_with_env(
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
                tid,
                "--prd",
                prd,
                "--title",
                title,
                "--acceptance-criterion",
                "Passes verify",
                "--verify-cmd",
                "printf 'ok'",
                "--conflict-file",
                file,
            ],
        );
        assert!(ok, "create {tid} failed: {created} / {err}");
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "task", "review", "--id", tid,
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "task", "ready", "--id", tid,
            ],
        );
        assert!(ok);
    }

    // 1. Bare `show T001` WITHOUT `--prd` MUST fail with `ambiguous_task_id` listing candidates!
    let (ok_amb, amb_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "show", "T001"],
    );
    assert!(!ok_amb, "bare T001 must be ambiguous: {amb_json}");
    assert_eq!(amb_json["error"]["code"], "ambiguous_task_id");
    let candidates = amb_json["error"]["candidates"].as_array().unwrap();
    assert_eq!(
        candidates,
        &[
            "default:T001 (prd=PRD-default)",
            "feature-x:T001 (prd=PRD-feature-x)",
        ]
    );
    for command in [["proof", "export"], ["conflicts", "--task"]] {
        let (ok, result, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", command[0], command[1], "T001"],
        );
        assert!(!ok);
        assert_eq!(
            result["error"]["candidates"],
            serde_json::json!(["default:T001", "feature-x:T001"])
        );
        for candidate in result["error"]["candidates"].as_array().unwrap() {
            let (ok, resolved, _, _) = run_cli_with_env(
                None,
                &[("HOME", home)],
                &[
                    "--cwd",
                    repo_s,
                    "--json",
                    "show",
                    candidate.as_str().unwrap(),
                ],
            );
            assert!(ok);
            assert_eq!(&resolved["data"]["task_id"], candidate);
        }
    }

    // 2. Bare `show T002` WITHOUT `--prd` resolves uniquely to `feature-x:T002`!
    let (ok_uniq, uniq_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "show", "T002"],
    );
    assert!(ok_uniq, "unique bare T002 should resolve: {uniq_json}");
    assert_eq!(uniq_json["data"]["task_id"], "feature-x:T002");

    // 3. `claim T001 --prd feature-x` resolves `feature-x:T001` (NEVER silently targeting default:T001!)
    let (ok_claim, claim_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "feature-x",
            "--actor",
            "worker-1",
            "claim",
            "T001",
        ],
    );
    assert!(
        ok_claim,
        "claim T001 --prd feature-x failed: {claim_json} / {err}"
    );
    assert_eq!(claim_json["data"]["claim"]["task_id"], "feature-x:T001");

    // Verify default:T001 is STILL untouched (`ready`)!
    let (ok_def, def_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--prd", "default", "show", "T001",
        ],
    );
    assert!(ok_def);
    assert_eq!(def_json["data"]["task_id"], "default:T001");
    assert_eq!(def_json["data"]["status"], "ready");

    // 4. `show T001 --prd nonexistent` MUST fail closed (NEVER fallback to default:T001!)
    let (ok_miss, miss_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "feature-y",
            "show",
            "T001",
        ],
    );
    assert!(
        !ok_miss,
        "missing PRD must not fall back to default:T001: {miss_json}"
    );
}

fn lease_command(repo: &Path, actor: &str, args: &[&str], expected_success: bool) -> Value {
    let mut command = vec!["--actor", actor, "--json"];
    command.extend_from_slice(args);
    let (ok, response, _, stderr) =
        run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], &command);
    assert_eq!(ok, expected_success, "{args:?} {response} {stderr}");
    assert_eq!(response["ok"], ok, "{args:?} {response} {stderr}");
    response
}

fn ready_project() -> tempfile::TempDir {
    prepare_project(&sample_prd_markdown("Leases"))
}

fn prepare_project(source: &str) -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("prd.md"), source).unwrap();
    for args in [
        &["init"][..],
        &["prd", "parse"],
        &["prd", "review"],
        &["prd", "review", "--approve"],
        &["plan"],
        &["review", "tasks", "--ready"],
    ] {
        lease_command(repo.path(), "lead", args, true);
    }
    repo
}

fn claimed_project() -> tempfile::TempDir {
    let repo = ready_project();
    let claim = lease_command(
        repo.path(),
        "worker-a",
        &["claim", "T001", "--claim-id", "CLM-A"],
        true,
    );
    assert_eq!(claim["data"]["claim"]["holder"], "worker-a");
    repo
}

fn assert_lease_refusal(repo: &Path, home: &Path, result: &Value, kind: RefusalKind, holder: &str) {
    let error = &result["error"];
    assert_eq!(error["code"], kind.code(), "{result}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with(kind.message()),
        "{result}"
    );
    assert_eq!(error["holder"], holder, "{result}");
    let next = error["next_command"].as_str().unwrap();
    assert_eq!(Some(next), kind.next_command());
    let mut words = next.split_whitespace();
    assert_eq!(words.next(), Some("anvil-rs"));
    let mut command = vec!["--json"];
    command.extend(words);
    let (ok, listed, _, stderr) =
        run_cli_with_env(Some(repo), &[("HOME", home.to_str().unwrap())], &command);
    assert!(ok, "remedy {next} failed: {listed} {stderr}");
    assert_eq!(listed["ok"], true);
}

#[test]
fn gap_trust_12_release_requires_ownership_or_explicit_force_and_reason() {
    let temp = claimed_project();
    let repo = temp.path();
    for (args, kind) in [
        (
            &["release", "CLM-A", "--reason", "handoff"][..],
            RefusalKind::ClaimNotHolder,
        ),
        (
            &["release", "CLM-A", "--force"][..],
            RefusalKind::ForceReasonRequired,
        ),
        (
            &["release", "CLM-A", "--force", "--reason", "  "][..],
            RefusalKind::ForceReasonRequired,
        ),
    ] {
        let result = lease_command(repo, "operator", args, false);
        assert_lease_refusal(repo, repo, &result, kind, "worker-a");
    }
    let task = lease_command(repo, "worker-a", &["show", "T001"], true);
    assert_eq!(task["data"]["active_claim_id"], "CLM-A");
    lease_command(repo, "worker-a", &["release", "CLM-A"], true);
}

#[test]
fn gap_surface_12_claim_and_renew_return_the_holder_and_a_runnable_remedy() {
    let temp = claimed_project();
    let repo = temp.path();
    for (args, kind) in [
        (["claim", "T001"], RefusalKind::ClaimConflict),
        (["renew", "CLM-A"], RefusalKind::ClaimNotHolder),
    ] {
        let result = lease_command(repo, "worker-b", &args, false);
        assert_lease_refusal(repo, repo, &result, kind, "worker-a");
    }
}

#[test]
fn active_session_rejects_same_actor_before_submission_or_release() {
    let temp = ready_project();
    let repo = temp.path();
    let run = |args: &[&str], success| lease_command(repo, "worker-a", args, success);
    run(
        &[
            "claim",
            "T001",
            "--claim-id",
            "CLM-A",
            "--session-id",
            "original",
        ],
        true,
    );
    let status = run(&["status"], true);
    let events = Path::new(status["data"]["state_dir"].as_str().unwrap()).join("events.jsonl");
    let before = fs::read(&events).unwrap();
    let submit = [
        "submit",
        "T001",
        "--cmd",
        "mkdir session-check-ran",
        "--cmd",
        "printf 'core-ok'",
    ];
    for session in [&[][..], &["--session-id", "unrelated"]] {
        for command in [
            &submit[..],
            &[
                "progress",
                "T001",
                "--phase",
                "build",
                "--summary",
                "editing",
            ],
            &["renew", "CLM-A"],
            &["release", "CLM-A"],
        ] {
            let mut args = command.to_vec();
            args.extend_from_slice(session);
            let refusal = run(&args, false);
            assert!(!repo.join("session-check-ran").exists());
            assert_eq!(refusal["error"]["code"], "stale_claim", "{refusal}");
            assert_eq!(fs::read(&events).unwrap(), before);
        }
    }
    let mut authorized = submit.to_vec();
    authorized.extend(["--session-id", "original"]);
    run(&authorized, true);
    assert!(repo.join("session-check-ran").is_dir());
    run(&["release", "CLM-A", "--session-id", "original"], true);
}

#[test]
fn active_sessionless_claim_remains_usable_from_a_harness() {
    let temp = claimed_project();
    let repo = temp.path();
    let context = anvil_core::sha256_hex(b"source review");
    for args in [
        &[
            "progress",
            "T001",
            "--phase",
            "build",
            "--summary",
            "edited core",
            "--file",
            "src/core.rs",
        ][..],
        &["renew", "CLM-A"],
        &[
            "progress",
            "T001",
            "--phase",
            "review",
            "--summary",
            "reviewed core",
            "--attest",
            "--context-sha256",
            &context,
        ],
        &["renew", "CLM-A"],
        &["submit", "T001", "--cmd", "printf 'core-ok'"],
        &["release", "CLM-A"],
    ] {
        let mut command = vec!["--json", "--actor", "worker-a"];
        command.extend_from_slice(args);
        let (ok, result, _, stderr) = run_cli_with_env(
            Some(repo),
            &[
                ("HOME", repo.to_str().unwrap()),
                ("ANVIL_SESSION_ID", "later-harness"),
            ],
            &command,
        );
        assert!(ok, "{args:?} {result} {stderr}");
        if args[0] == "renew" {
            assert_eq!(result["data"]["renewed"], true, "{result}");
            assert!(result["data"]["claim"]["session_id"].is_null());
        }
        if args.contains(&"--attest") {
            assert_eq!(result["data"]["attested"], true, "{result}");
        }
    }
}

#[test]
fn active_session_force_release_requires_a_reason_even_for_the_same_actor() {
    let temp = ready_project();
    let run = |args: &[&str], success| lease_command(temp.path(), "worker-a", args, success);
    run(
        &[
            "claim",
            "T001",
            "--claim-id",
            "CLM-A",
            "--session-id",
            "original",
        ],
        true,
    );
    let missing = run(&["release", "CLM-A", "--force"], false);
    assert_eq!(missing["error"]["code"], "force_reason_required");
    run(
        &["release", "CLM-A", "--force", "--reason", "session ended"],
        true,
    );
    let status = run(&["status"], true);
    let state = status["data"]["state_dir"].as_str().unwrap();
    anvil_store::Store::replay_from_empty(state).unwrap();
    let stale = run(&["renew", "CLM-A", "--session-id", "original"], false);
    assert_eq!(stale["error"]["code"], "stale_claim", "{stale}");
    assert!(stale.to_string().contains("session ended"), "{stale}");
    let reclaimed = run(&["claim", "T001", "--session-id", "original"], false);
    assert!(
        reclaimed
            .to_string()
            .contains("--acknowledge-release CLM-A"),
        "{reclaimed}"
    );
    run(
        &[
            "claim",
            "T001",
            "--session-id",
            "original",
            "--acknowledge-release",
            "CLM-A",
        ],
        true,
    );
}

#[test]
fn progress_only_revives_an_expired_lease_for_the_same_holder_generation_and_session() {
    use anvil_core::{ActorId, ClaimId, TaskId, Timestamp};
    use anvil_store::{ClaimIdentity, ClaimTaskInput, Store};

    let temp = ready_project();
    let repo = temp.path();
    let status = lease_command(repo, "worker-a", &["status"], true);
    let store = Store::open(status["data"]["state_dir"].as_str().unwrap()).unwrap();
    let claim_id = ClaimId::new("CLM-OLD").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim_id.clone(),
            task_id: TaskId::new("T001").unwrap(),
            holder: ActorId::new("worker-a").unwrap(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity {
                session_id: Some("test-worker".to_owned()),
                ..Default::default()
            },
            now: Timestamp::now().checked_add_secs(-900).unwrap(),
        })
        .unwrap();
    let expired = store.get_claim(&claim_id).unwrap();
    assert!(expired.lease_expires_at < Timestamp::now());
    let lookup = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    assert_eq!(
        lookup(&["list"])["tasks"][0].get("holder"),
        Some(&Value::Null)
    );
    assert_eq!(
        lookup(&["prd", "list"])["prds"][0]["holders"],
        serde_json::json!([])
    );
    let progress = |actor: &str, generation: &str, session: &str, success| {
        lease_command(
            repo,
            actor,
            &[
                "progress",
                "T001",
                "--phase",
                "build",
                "--summary",
                "checkpoint",
                "--expected-generation",
                generation,
                "--session-id",
                session,
            ],
            success,
        )
    };
    progress("worker-b", "1", "test-worker", false);
    progress("worker-a", "2", "test-worker", false);
    progress("worker-a", "1", "wrong-worker", false);
    assert_eq!(store.get_claim(&claim_id).unwrap(), expired);
    store
        .reap_stale_claims(ActorId::new("other").unwrap(), Timestamp::now())
        .unwrap();
    let before = store.canonical_snapshot().unwrap();
    for args in [
        &["submit", "T001", "--session-id", "test-worker"][..],
        &[
            "submit",
            "T001",
            "--session-id",
            "test-worker",
            "--cmd",
            "pytest --collect-only",
        ],
        &[
            "progress",
            "T001",
            "--session-id",
            "test-worker",
            "--phase",
            "build",
            "--summary",
            "checkpoint",
            "--attest",
        ],
        &[
            "progress",
            "T001",
            "--session-id",
            "test-worker",
            "--phase",
            "build",
            "--summary",
            "checkpoint",
            "--attest",
            "--context-sha256",
            "bad",
        ],
    ] {
        lease_command(repo, "worker-a", args, false);
        assert_eq!(store.canonical_snapshot().unwrap(), before, "{args:?}");
    }
    progress("worker-a", "1", "test-worker", true);
    let renewed = store.get_claim(&claim_id).unwrap();
    assert!(renewed.lease_expires_at > Timestamp::now());
    assert_eq!(renewed.generation, expired.generation);
    assert_eq!(renewed.renewed_count, 1);
}

fn force_handoff(repo: &Path, claim_id: &str) -> String {
    let release = lease_command(
        repo,
        "operator",
        &[
            "release",
            claim_id,
            "--force",
            "--reason",
            "handoff to reviewer",
        ],
        true,
    );
    release["data"]["claim"]["updated_at"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn handoff_survives_an_intervening_holder_and_a_session_change() {
    for (replacement, session) in [
        ("worker-b", Some("replacement")),
        ("worker-a", Some("replacement")),
        ("worker-a", None),
    ] {
        let temp = ready_project();
        let repo = temp.path();
        lease_command(
            repo,
            "worker-a",
            &[
                "claim",
                "T001",
                "--claim-id",
                "CLM-A",
                "--session-id",
                "original",
            ],
            true,
        );
        let at = force_handoff(repo, "CLM-A");
        let mut args = vec!["claim", "T001", "--claim-id", "CLM-B"];
        if let Some(session) = session {
            args.extend(["--session-id", session]);
        }
        if replacement == "worker-a" {
            args.extend(["--acknowledge-release", "CLM-A"]);
        }
        lease_command(repo, replacement, &args, true);
        if replacement == "worker-b" {
            lease_command(
                repo,
                replacement,
                &["release", "CLM-B", "--session-id", "replacement"],
                true,
            );
        }
        for args in [
            &["claim", "T001", "--session-id", "original"][..],
            &[
                "progress",
                "T001",
                "--session-id",
                "original",
                "--phase",
                "build",
                "--summary",
                "checking",
            ],
            &[
                "submit",
                "T001",
                "--session-id",
                "original",
                "--cmd",
                "mkdir stale-command-ran",
            ],
        ] {
            let stale = lease_command(repo, "worker-a", args, false);
            assert_eq!(stale["error"]["code"], "stale_claim", "{stale}");
            let detail = stale["error"]["detail"].as_str().unwrap();
            assert!(
                detail.contains("handoff to reviewer") && detail.contains(&at),
                "{stale}"
            );
            assert!(!detail.contains("original") && !detail.contains("replacement"));
            assert_eq!(
                detail.contains("--acknowledge-release CLM-A"),
                replacement == "worker-b" && args[0] == "claim"
            );
        }
        assert!(!repo.join("stale-command-ran").exists());
        if session.is_none() {
            let progress = [
                "progress",
                "T001",
                "--phase",
                "build",
                "--summary",
                "checking",
            ];
            for identity in [
                &["--session-id", "unrelated"][..],
                &["--session-id", "original", "--claim", "CLM-B"],
            ] {
                lease_command(repo, "worker-a", &[&progress[..], identity].concat(), true);
            }
        }
    }
}

#[test]
fn gap_chk_23_immediate_reclaim_requires_the_latest_forced_release_id() {
    let temp = claimed_project();
    let repo = temp.path();
    let released_at = force_handoff(repo, "CLM-A");
    let claim = ["claim", "T001", "--claim-id", "CLM-NEW"];
    let stale = lease_command(repo, "worker-a", &claim, false);
    assert_lease_refusal(repo, repo, &stale, RefusalKind::StaleClaim, "operator");
    let detail = stale["error"]["detail"].as_str().unwrap();
    for required in [
        "handoff to reviewer",
        &released_at,
        "--acknowledge-release CLM-A",
    ] {
        assert!(detail.contains(required), "{stale}");
    }
    let mut acknowledged = claim.to_vec();
    acknowledged.extend(["--acknowledge-release", "CLM-A"]);
    lease_command(repo, "worker-a", &acknowledged, true);
    force_handoff(repo, "CLM-NEW");
    let stale = lease_command(
        repo,
        "worker-a",
        &["claim", "T001", "--acknowledge-release", "CLM-A"],
        false,
    );
    assert_lease_refusal(repo, repo, &stale, RefusalKind::StaleClaim, "operator");
    assert!(
        stale["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("--acknowledge-release CLM-NEW")
    );
}

#[test]
fn handoff_command_reclaims_the_correct_task_across_prds() {
    let temp = claimed_project();
    let repo = temp.path();
    force_handoff(repo, "CLM-A");
    lease_command(repo, "lead", &["plan", "--qualify"], true);
    let prd = "PRD-other";
    for args in [
        &["prd", "create", "--id", prd, "--title", "Other"][..],
        &["prd", "review", "--id", prd],
        &["prd", "review", "--id", prd, "--approve"],
        &[
            "task",
            "create",
            "--id",
            "other:T001",
            "--prd",
            prd,
            "--title",
            "Other task",
            "--acceptance-criterion",
            "Passes check",
            "--verify-cmd",
            "printf ok",
        ],
    ] {
        lease_command(repo, "lead", args, true);
    }
    let store = reclaim_using_store_remedy(repo, "T001", "PRD-default");
    let sibling = anvil_core::TaskId::new("default:T001").unwrap();
    assert!(store.get_task(&sibling).unwrap().active_claim_id.is_none());
}

#[test]
fn handoff_command_preserves_a_prd_slug_that_is_also_an_alias() {
    let temp = ready_project();
    let repo = temp.path();
    let prd = "PRD-prd";
    for args in [
        &["prd", "parse", "--id", prd, "--file", "prd.md"][..],
        &["prd", "review", "--id", prd],
        &["prd", "review", "--id", prd, "--approve"],
        &["plan", "--prd", prd],
        &["review", "tasks", "--ready", "--prd", prd],
    ] {
        lease_command(repo, "lead", args, true);
    }
    lease_command(
        repo,
        "worker-a",
        &["claim", "prd:T001", "--claim-id", "CLM-A"],
        true,
    );
    force_handoff(repo, "CLM-A");
    reclaim_using_store_remedy(repo, "prd:T001", prd);
}

fn reclaim_using_store_remedy(repo: &Path, id: &str, prd: &str) -> anvil_store::Store {
    let status = lease_command(repo, "lead", &["status"], true);
    let store = anvil_store::Store::open(status["data"]["state_dir"].as_str().unwrap()).unwrap();
    let task = anvil_core::TaskId::new(id).unwrap();
    let error = store
        .claim_task(anvil_store::ClaimTaskInput {
            task_id: task.clone(),
            holder: anvil_core::ActorId::new("worker-a").unwrap(),
            claim_id: anvil_core::ClaimId::new("CLM-RETRY").unwrap(),
            identity: Default::default(),
            lease_ttl_secs: 60,
            max_claim_age_secs: 240,
            now: anvil_core::Timestamp::now(),
        })
        .unwrap_err();
    let message = error.to_string();
    let remedy = message.split('`').nth(1).unwrap();
    assert!(remedy.contains(&format!("--prd {prd}")));
    let mut words = remedy.split_whitespace();
    assert_eq!(words.next(), Some("anvil-rs"));
    let args: Vec<_> = words.collect();
    let before = store.canonical_snapshot().unwrap();
    for (original, wrong) in [
        (id, "T002"),
        (prd, "PRD-missing"),
        ("worker-a", "different"),
    ] {
        let mismatched: Vec<_> = args
            .iter()
            .map(|&arg| if arg == original { wrong } else { arg })
            .collect();
        let (ok, _, _, _) =
            run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], &mismatched);
        assert!(!ok, "{mismatched:?}");
        assert_eq!(store.canonical_snapshot().unwrap(), before);
    }
    let (ok, _, _, stderr) = run_cli_with_env(
        Some(repo),
        &[("HOME", repo.to_str().unwrap()), ("ANVIL_PRD", "PRD-other")],
        &args,
    );
    assert!(ok, "{remedy}: {stderr}");
    let active = store.get_task(&task).unwrap().active_claim_id.unwrap();
    let shown = lease_command(repo, "worker-a", &["show", id, "--prd", prd], true);
    assert_eq!(shown["data"]["task_id"], id);
    if task.prd_prefix().is_none() {
        let unscoped = lease_command(repo, "worker-a", &["show", id], false);
        assert_eq!(unscoped["error"]["code"], "ambiguous_task_id");
        lease_command(
            repo,
            "worker-a",
            &[
                "progress",
                id,
                "--prd",
                prd,
                "--claim",
                active.as_str(),
                "--phase",
                "build",
                "--summary",
                "resumed work",
                "--file",
                "src/core.rs",
            ],
            true,
        );
        assert_eq!(
            store.get_task(&task).unwrap().status,
            anvil_core::TaskStatus::InProgress
        );
    }
    let submit = lease_command(
        repo,
        "worker-a",
        &[
            "submit",
            id,
            "--prd",
            prd,
            "--claim",
            active.as_str(),
            "--cmd",
            "printf 'core-ok'",
        ],
        true,
    );
    assert_eq!(submit["data"]["claim_id"], active.as_str());
    assert_eq!(
        store.get_task(&task).unwrap().status,
        anvil_core::TaskStatus::NeedsReview
    );
    store
}

#[test]
fn handoff_survives_an_overlapping_reservation_and_duplicate_id() {
    let source = sample_prd_markdown("Overlap")
        .replace("**Dependencies:** T001", "")
        .replace("src/cli.rs", "src/core.rs");
    let temp = prepare_project(&source);
    let repo = temp.path();
    let original = &["claim", "T001", "--claim-id", "CLM-A"];
    lease_command(repo, "worker-a", original, true);
    let at = force_handoff(repo, "CLM-A");
    let first = lease_command(repo, "worker-a", original, false);
    assert_eq!(first["error"]["code"], "stale_claim", "{first}");
    assert!(first.to_string().contains(&at));
    lease_command(
        repo,
        "worker-b",
        &["claim", "T002", "--claim-id", "CLM-B"],
        true,
    );
    let status = lease_command(repo, "worker-b", &["status"], true);
    let store = anvil_store::Store::open(status["data"]["state_dir"].as_str().unwrap()).unwrap();
    let before = store.canonical_snapshot().unwrap();
    for args in [&["claim", "T001"][..], original] {
        let conflict = lease_command(repo, "worker-a", args, false);
        let error = &conflict["error"];
        assert_eq!(error["code"], "stale_claim", "{conflict}");
        let detail = error["detail"].as_str().unwrap();
        for item in ["worker-b", "T002", "handoff to reviewer", &at] {
            assert!(detail.contains(item), "{conflict}");
        }
        assert_eq!(store.canonical_snapshot().unwrap(), before);
    }
}

#[test]
fn gap_chk_23_stale_holder_receives_the_forced_handoff_record() {
    let temp = claimed_project();
    let repo = temp.path();
    let released_at = force_handoff(repo, "CLM-A");
    let progress = ["progress", "T001", "--phase", "build", "--summary", "stale"];
    let stale = lease_command(repo, "worker-a", &progress, false);
    assert_lease_refusal(repo, repo, &stale, RefusalKind::StaleClaim, "operator");
    assert!(
        stale["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("handoff to reviewer")
    );
    lease_command(
        repo,
        "worker-b",
        &["claim", "T001", "--claim-id", "CLM-B"],
        true,
    );
    for args in [
        &["renew", "CLM-A"][..],
        &["release", "CLM-A"],
        &["claim", "T001"],
        &["claim", "T001", "--claim-id", "CLM-A"],
        &["claim", "T001", "--acknowledge-release", "CLM-A"],
        &progress,
        &["submit", "T001", "--cmd", "mkdir stale-command-ran"],
    ] {
        let result = lease_command(repo, "worker-a", args, false);
        assert_lease_refusal(repo, repo, &result, RefusalKind::StaleClaim, "worker-b");
        let detail = result["error"]["detail"].as_str().unwrap();
        assert!(detail.contains("handoff to reviewer"), "{result}");
        assert!(detail.contains(&released_at), "{result}");
    }
    assert!(!repo.join("stale-command-ran").exists());
    let task = lease_command(repo, "worker-b", &["show", "T001"], true);
    assert_eq!(task["data"]["active_claim_id"], "CLM-B");
    let (ok, _, _, stderr) = run_cli_with_env(
        Some(repo),
        &[("HOME", repo.to_str().unwrap())],
        &["--actor", "worker-a", "renew", "CLM-A"],
    );
    assert!(!ok);
    for required in [
        "worker-b",
        "handoff to reviewer",
        &released_at,
        "anvil-rs list",
    ] {
        assert!(stderr.contains(required), "{stderr}");
    }
    lease_command(repo, "worker-b", &["release", "CLM-B"], true);
    lease_command(
        repo,
        "worker-a",
        &["claim", "T001", "--acknowledge-release", "CLM-A"],
        true,
    );
}

#[test]
fn cli_captures_harness_session_and_worktree_identity_and_rich_conflict_diagnostics() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "init", "--name", "Identity Test"],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "prd",
            "create",
            "--id",
            "PRD-default",
            "--title",
            "Default",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "prd",
            "review",
            "--id",
            "PRD-default",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "prd",
            "review",
            "--id",
            "PRD-default",
            "--approve",
        ],
    );
    assert!(ok);

    for (tid, title) in [("T001", "Shared file 1"), ("T002", "Shared file 2")] {
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "task",
                "create",
                "--id",
                tid,
                "--prd",
                "PRD-default",
                "--title",
                title,
                "--acceptance-criterion",
                "Passes",
                "--verify-cmd",
                "printf 'ok'",
                "--conflict-file",
                "src/shared.rs",
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "task", "review", "--id", tid],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "task", "ready", "--id", tid],
        );
        assert!(ok);
    }

    // Claim T001 with harness + session + session_tag metadata (`OQ001`)
    let (ok, claim_json, _, err) = run_cli_with_env(
        None,
        &[
            ("HOME", home),
            ("ANVIL_HARNESS", "antigravity"),
            ("ANVIL_SESSION_ID", "sess-alpha-99"),
        ],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-a",
            "--session-tag",
            "lane-alpha",
            "claim",
            "T001",
        ],
    );
    assert!(ok, "claim with identity failed: {claim_json} / {err}");
    assert_eq!(claim_json["data"]["claim"]["harness_name"], "antigravity");
    assert_eq!(claim_json["data"]["claim"]["session_id"], "sess-alpha-99");
    assert_eq!(claim_json["data"]["claim"]["session_tag"], "lane-alpha");
    assert_eq!(claim_json["data"]["claim"]["worktree_kind"], "primary");

    // Competing claim on T002 (overlapping `src/shared.rs`) MUST fail with rich holder diagnostics
    let (ok_conflict, conflict_json, _, _) = run_cli_with_env(
        None,
        &[
            ("HOME", home),
            ("ANVIL_HARNESS", "codex"),
            ("ANVIL_SESSION_ID", "sess-beta-77"),
        ],
        &[
            "--cwd", repo_s, "--json", "--actor", "worker-b", "task", "claim", "T002",
        ],
    );
    assert!(!ok_conflict);
    assert_eq!(conflict_json["ok"], false);
    assert_lease_refusal(
        &repo,
        &fake_home,
        &conflict_json,
        RefusalKind::FileConflict,
        "worker-a",
    );
    let holder = &conflict_json["error"]["conflicts"][0];
    assert_eq!(holder["actor"], "worker-a");
    assert_eq!(holder["harness_name"], "antigravity");
    assert_eq!(holder["session_id"], "sess-alpha-99");
    assert_eq!(holder["session_tag"], "lane-alpha");

    // Release T001 via `release` and verify T002 can now be claimed!
    let clm_id = claim_json["data"]["claim"]["claim_id"].as_str().unwrap();
    let (ok_rel, rel_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home), ("ANVIL_SESSION_ID", "sess-alpha-99")],
        &[
            "--cwd", repo_s, "--json", "--actor", "worker-a", "release", clm_id, "--reason",
            "handoff",
        ],
    );
    assert!(ok_rel, "release failed: {rel_json} / {err}");

    let (ok_c2, c2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "worker-b", "claim", "T002",
        ],
    );
    assert!(ok_c2, "claim T002 after release failed: {c2_json}");
}

#[test]
fn cli_rich_prd_templates_are_offline_parseable_and_described() {
    let temp = tempfile::tempdir().unwrap();
    let offline = |args: &[&str]| {
        let result = anvil_bin()
            .env_clear()
            .current_dir(temp.path())
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{args:?}: {result:?}");
        String::from_utf8(result.stdout).unwrap()
    };
    let manifest: Value = serde_json::from_str(&offline(&["describe", "--json"])).unwrap();
    for path in ["prd template", "prd assess"] {
        let flags = manifest["data"]["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|cmd| cmd["path"] == path)
            .unwrap_or_else(|| panic!("missing {path}"))["flags"]
            .as_array()
            .unwrap();
        let profile = flags.iter().find(|flag| flag["long"] == "profile").unwrap();
        assert_eq!(
            profile["possible_values"],
            serde_json::json!(["lean", "standard", "rich"])
        );
        if path == "prd template" {
            for name in ["title", "output", "force"] {
                assert!(flags.iter().any(|flag| flag["long"] == name), "{name}");
            }
        }
    }
    assert_eq!(
        offline(&["prd", "template"]),
        offline(&["prd", "template", "--profile", "standard"])
    );
    for profile in ["lean", "standard", "rich"] {
        let args = [
            "prd",
            "template",
            "--profile",
            profile,
            "--title",
            "Demo Service",
        ];
        let markdown = offline(&args);
        let parsed = anvil_core::parse_prd(&markdown).unwrap();
        assert_eq!(parsed.title, "Demo Service");
        assert!(markdown.contains("TODO"));
        assert_eq!(markdown.contains("## Non-Goals"), profile != "lean");
        if profile != "lean" {
            assert!(markdown.contains("## Non-Goals\n\n<!-- TODO:"));
        }
        assert!(
            parsed.non_goals.is_empty(),
            "{profile}: {:?}",
            parsed.non_goals
        );
        assert_eq!(
            parsed.rich_context.sections.len(),
            if profile == "rich" { 6 } else { 0 }
        );
        let reply: Value =
            serde_json::from_str(&offline(&[&args[..], &["--json"]].concat())).unwrap();
        assert_eq!(reply["data"]["profile"], profile);
        assert_eq!(reply["data"]["markdown"], markdown);
    }
    assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
}

#[test]
fn cli_rich_prd_template_output_preserves_existing_files_and_rejects_unsafe_inputs() {
    let temp = tempfile::tempdir().unwrap();
    let output_dir = temp.path().join("drafts");
    fs::create_dir(&output_dir).unwrap();
    let target = output_dir.join("demo.md");
    let generate = |output: &str, extra: &[&str]| {
        anvil_bin()
            .env_clear()
            .current_dir(temp.path())
            .args([
                "--cwd", "drafts", "prd", "template", "--json", "--output", output,
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    let created = generate("demo.md", &[]);
    assert!(created.status.success(), "{created:?}");
    let draft = fs::read_to_string(&target).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&created.stdout).unwrap()["data"]["markdown"],
        draft
    );
    assert!(
        !generate("demo.md", &["--title", "Replacement"])
            .status
            .success()
    );
    assert!(!generate(".", &["--force"]).status.success());
    for title in [
        " ",
        "Bad\n## Injected",
        "Bad\rHeading",
        "Bad\u{202e}",
        "[link](file:///example)",
        &"X".repeat(anvil_core::MAX_TITLE_BYTES + 1),
    ] {
        let rejected = generate("demo.md", &["--title", title, "--force"]);
        assert!(!rejected.status.success(), "{title:?}");
    }
    let rejected = generate("demo.md", &["--profile", "release", "--force"]);
    assert!(!rejected.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&rejected.stdout).unwrap()["error"]["code"],
        "invalid_input"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&target, output_dir.join("linked.md")).unwrap();
        symlink("absent", output_dir.join("dangling.md")).unwrap();
        symlink(&output_dir, output_dir.join("alias")).unwrap();
        for output in ["linked.md", "dangling.md", "alias/demo.md"] {
            for args in [&[][..], &["--force"][..]] {
                assert!(
                    !generate(output, args).status.success(),
                    "{output} {args:?}"
                );
            }
        }
        for path in ["linked.md", "dangling.md", "alias"] {
            assert!(output_dir.join(path).is_symlink());
        }
        assert!(!output_dir.join("absent").exists());
    }
    assert_eq!(fs::read_to_string(&target).unwrap(), draft);
    let replaced = generate("demo.md", &["--force", "--title", "Replacement"]);
    assert!(replaced.status.success(), "{replaced:?}");
    let updated = fs::read_to_string(&target).unwrap();
    assert_eq!(
        anvil_core::parse_prd(&updated).unwrap().title,
        "Replacement"
    );
}

fn rich_prd_checkout() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir(&home).unwrap();
    assert!(
        Command::new("git")
            .env("HOME", &home)
            .args(["init", "-q"])
            .arg(&repo)
            .status()
            .unwrap()
            .success()
    );
    run_rich_prd(&temp, &["init"]);
    temp
}

fn run_rich_prd(temp: &tempfile::TempDir, args: &[&str]) -> (Value, String) {
    let home = temp.path().join("home");
    let env = [
        ("HOME", home.to_str().unwrap()),
        ("ANVIL_WEB_AUTO_ENROLL", "0"),
    ];
    let (ok, json, stdout, stderr) = run_cli_with_env(Some(&temp.path().join("repo")), &env, args);
    assert!(ok, "{args:?}: {stdout} {stderr}");
    (json["data"].clone(), stdout)
}

#[test]
fn cli_rich_prd_show_withholds_markdown_when_resolved_destinations_need_redaction() {
    let temp = rich_prd_checkout();
    let destination = "https://example.test/map?tok&#101;n=synthetic_test_value";
    for link in [
        format!("[view]({destination})"),
        format!("[view][design]\n\n### References\n\n[design]: {destination}"),
        format!("[view][design]\n\n## Notes\n\n[design]: {destination}"),
    ] {
        let source = format!(
            "{}\n## Problem Statement\n\nUnrelated narrative.\n\n## Target Users & Journeys\n\n{link}\n",
            sample_prd_markdown("Draft review")
        );
        fs::write(temp.path().join("repo/prd.md"), source).unwrap();
        run_rich_prd(&temp, &["prd", "parse", "--file", "prd.md"]);
        let (data, json) = run_rich_prd(&temp, &["prd", "show", "--json"]);
        let (_, human) = run_rich_prd(&temp, &["prd", "show"]);
        assert!(
            data["rich_context"].is_null(),
            "resolved link must suppress the context"
        );
        assert_eq!(data.get("readiness"), Some(&Value::Null));
        assert_eq!(data.get("open_decisions"), Some(&Value::Null));
        assert!(human.contains("Rich context unavailable"));
        for output in [json, human] {
            assert!(!output.contains("synthetic_test_value"));
            assert!(!output.contains("Unrelated narrative."));
        }
    }
}

#[test]
fn cli_rich_prd_assess_never_substitutes_the_checkout_default_for_a_named_prd() {
    let temp = rich_prd_checkout();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let default = sample_prd_markdown("Default");
    let release = sample_prd_markdown("Release");
    fs::write(repo.join("prd.md"), &default).unwrap();
    fs::write(repo.join("release.md"), &release).unwrap();
    let assess = ["prd", "assess", "--profile", "rich", "--json"];
    let (initial, _) = run_rich_prd(&temp, &assess);
    assert_eq!(initial["prd_id"], "PRD-default");
    assert_eq!(
        initial["source_sha256"],
        anvil_core::sha256_hex(default.as_bytes())
    );
    let (parsed, _) = run_rich_prd(
        &temp,
        &[
            "prd",
            "parse",
            "--id",
            "v4",
            "--file",
            "release.md",
            "--json",
        ],
    );
    fs::remove_file(parsed["managed_prd_path"].as_str().unwrap()).unwrap();
    for option in ["--id", "--prd"] {
        let args = [&assess[..], &[option, "v4"]].concat();
        let (ok, error, _, _) =
            run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], &args);
        assert!(!ok, "{option} v4 must not use the default PRD");
        assert_eq!(error["error"]["code"], "not_found");
        let (explicit, _) = run_rich_prd(&temp, &[&args[..], &["--file", "release.md"]].concat());
        assert_eq!(explicit["source_sha256"], parsed["source_sha256"]);
    }
    let (fallback, _) = run_rich_prd(&temp, &assess);
    assert_eq!(fallback, initial);
}

#[test]
fn cli_rich_prd_profiles_and_show_follow_only_the_current_managed_revision() {
    let temp = rich_prd_checkout();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let run = |args: &[&str]| run_rich_prd(&temp, args);
    let data = |args: &[&str]| run(&[&["--json", "--prd", "v0-4"][..], args].concat()).0;
    let (_, draft) = run(&[
        "prd",
        "template",
        "--profile",
        "rich",
        "--title",
        "Demo Service",
    ]);
    fs::write(repo.join("draft.md"), &draft).unwrap();
    let parse = || data(&["prd", "parse", "--file", "draft.md"]);
    let first = parse();
    let show = || data(&["prd", "show"]);
    let shown = show();
    assert_eq!(shown["revision"], 1);
    assert_eq!(
        shown["source_sha256"],
        anvil_core::sha256_hex(draft.as_bytes())
    );
    assert_eq!(
        shown["rich_context"]["sections"].as_array().unwrap().len(),
        6
    );
    let rich = ["prd", "assess", "--profile", "rich"];
    let assessment = data(&rich);
    assert_eq!(assessment["source_sha256"], first["source_sha256"]);
    assert_eq!(assessment, data(&rich));
    assert_eq!(assessment["advisory_only"], true);
    let report = &assessment["report"];
    assert_eq!(report["profile"], "rich");
    assert_eq!(report["rich_sections_present"].as_array().unwrap().len(), 6);
    let findings = report["findings"].as_array().unwrap();
    let human = run(&rich).1;
    for code in [
        "BR-001",
        "BR-002",
        "BR-003",
        "BR-004",
        "BR-AC-BOUNDARY",
        "BR-CONSTRAINTS",
        "BR-RICH-KPI",
        "BR-RICH-CONSTRAINTS",
        "BR-RICH-EDGE",
        "BR-RICH-ROLLOUT",
    ] {
        assert!(
            findings.iter().any(|finding| finding["id"] == code),
            "{report}"
        );
        assert!(human.contains(code), "{human}");
    }
    let standard = data(&["prd", "assess"]);
    assert_eq!(standard, data(&["prd", "assess", "--profile", "standard"]));
    assert_eq!(standard["report"]["profile"], "standard");
    let lean = data(&["prd", "assess", "--profile", "lean"]);
    assert_eq!(lean["report"]["profile"], "lean");
    for result in [standard, lean] {
        assert!(!result.to_string().contains("BR-RICH-"));
    }
    let (ok, error, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home.to_str().unwrap())],
        &["prd", "assess", "--profile", "release", "--json"],
    );
    assert!(!ok);
    assert_eq!(error["error"]["code"], "invalid_input");

    let completed = "# Project: Demo Service
## Summary
Save drafts before publishing.
## Problem Statement
A lost connection discards unpublished work.
## Target Users & Journeys
Editors save a draft before publishing it.
## Goals
- Save drafts.
## Non-Goals
- Sending notifications.
## Success Metrics & KPIs
Save 99% of drafts within one second over a week.
## Requirements
- R001: Editors save a draft.
## Architecture & Technical Constraints
Restrict access to the author and preserve drafts during migration.
## Acceptance Criteria
- The saved draft is visible.
## Edge Cases & Failure Modes
When offline, keep the unsaved draft until connectivity returns.
## Risks
- Long drafts may take more time to save.
## Rollout, Observability & Rollback
Pilot with editors and disable saves if latency grows.
";
    fs::write(repo.join("draft.md"), completed).unwrap();
    assert_eq!(parse()["revision"], 2);
    assert_eq!(data(&rich)["report"]["findings"], serde_json::json!([]));
    let current = show();
    assert_eq!(current["revision"], 2);
    assert_eq!(
        current["rich_context"],
        serde_json::to_value(anvil_core::parse_prd(completed).unwrap().rich_context).unwrap()
    );
    assert!(run(&["prd", "show"]).1.contains("Pilot with editors"));
    assert!(!current["lineage"]["revisions"].to_string().contains("TODO"));
    let managed = Path::new(current["managed_prd_path"].as_str().unwrap());
    #[cfg(unix)]
    {
        let directory = managed.parent().unwrap();
        let external = temp.path().join("external");
        fs::rename(directory, &external).unwrap();
        std::os::unix::fs::symlink(&external, directory).unwrap();
        assert!(show()["rich_context"].is_null());
        fs::remove_file(directory).unwrap();
        fs::rename(&external, directory).unwrap();
    }
    fs::write(managed, draft).unwrap();
    let stale = show();
    assert!(stale["rich_context"].is_null());
    let history = stale["lineage"]["revisions"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    assert!(history.iter().all(|row| row.get("rich_context").is_none()));
    assert!(!stale.to_string().contains("Pilot with editors"));
    assert!(!run(&["prd", "show"]).1.contains("Pilot with editors"));
    fs::remove_file(managed).unwrap();
    assert!(show()["rich_context"].is_null());
    let sensitive = "abc".repeat(12);
    let example = completed.replace(
        "A lost connection",
        &format!("api_key={sensitive} A lost connection"),
    );
    fs::write(repo.join("draft.md"), example).unwrap();
    parse();
    assert!(!show()["rich_context"].to_string().contains(&sensitive));
    assert!(!run(&["prd", "show"]).1.contains(&sensitive));
    let (_, minimal) = run(&["prd", "template", "--profile", "lean"]);
    fs::write(repo.join("draft.md"), minimal).unwrap();
    parse();
    assert_eq!(show()["rich_context"], serde_json::json!({"sections": []}));
}

#[test]
fn cli_full_surface_prd_parse_plan_score_next_packet_preflight_snapshot_drift_and_proof() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, sample_prd_markdown("Full Surface")).unwrap();

    // 1. init -> prd parse --file -> prd assess -> prd show -> prd review --approve
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "init", "--name", "Full Surface"],
    );
    assert!(ok);

    let (ok, parse_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok, "prd parse failed: {parse_json} / {err}");
    assert_eq!(parse_json["data"]["outcome"], "created");
    assert!(
        parse_json["data"]["managed_prd_path"]
            .as_str()
            .unwrap()
            .ends_with("PRD-default.md")
    );

    let (ok, assess_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "prd", "assess"],
    );
    assert!(ok, "prd assess failed: {assess_json} / {err}");
    assert_eq!(assess_json["command"], "prd");

    let (ok, prd_show_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "prd", "show"],
    );
    assert!(ok, "prd show failed: {prd_show_json} / {err}");
    assert_eq!(prd_show_json["data"]["lineage"]["current"]["revision"], 1);

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "prd", "review",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "review",
            "--approve",
        ],
    );
    assert!(ok);

    // 2. plan -> score -> review tasks --ready -> list (compact vs --full) -> next
    let (ok, plan_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(ok, "plan failed: {plan_json} / {err}");
    assert_eq!(plan_json["data"]["created_count"], 2);

    let (ok, score_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "score"],
    );
    assert!(ok, "score failed: {score_json} / {err}");
    assert_eq!(score_json["data"]["scores"].as_array().unwrap().len(), 2);

    let (ok, rev_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "review", "tasks", "--ready",
        ],
    );
    assert!(ok, "review tasks --ready failed: {rev_json} / {err}");
    assert_eq!(rev_json["data"]["ready_count"], 2);

    // Compact list vs --full list
    let (ok, list_compact, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "list"],
    );
    assert!(ok);
    assert_eq!(list_compact["data"]["compact"], true);
    assert_eq!(list_compact["data"]["total_count"], 2);
    let (ok, list_full, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--full", "list"],
    );
    assert!(ok);
    assert_eq!(list_full["data"]["compact"], false);

    // next picks T001 (since T002 depends on T001!)
    let (ok, next_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "worker-1", "next"],
    );
    assert!(ok, "next failed: {next_json} / {err}");
    assert_eq!(next_json["data"]["offered_task_id"], "T001");

    // 3. packet + packet --attempt + evidence-preflight + drift + snapshot create/verify/restore
    let (ok, pkt_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "packet", "T001"],
    );
    assert!(ok, "packet failed: {pkt_json} / {err}");
    assert_eq!(
        pkt_json["data"]["packet"]["constraints"],
        serde_json::json!(["Non-goal: No external network calls."])
    );
    assert!(
        pkt_json["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("printf 'core-ok'")
    );
    assert!(
        pkt_json["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("A001")
    );

    let (ok, att_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "packet", "T001", "--attempt"],
    );
    assert!(ok, "packet --attempt failed: {att_json} / {err}");
    assert!(att_json["data"]["attempt_digest"].as_str().unwrap().len() == 64);

    let (ok, pre_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "evidence-preflight", "T001"],
    );
    assert!(ok, "evidence-preflight failed: {pre_json} / {err}");
    assert_eq!(pre_json["data"]["gate_preview"]["passed"], false);

    let (ok, drift_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "drift"],
    );
    assert!(ok, "drift failed: {drift_json} / {err}");
    assert_eq!(drift_json["data"]["summary"]["total"], 0);

    let backup_dir = temp.path().join("backup-1");
    let restore_dir = temp.path().join("restored-state");
    let (ok, snap_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "snapshot",
            "create",
            "--out",
            backup_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "snapshot create failed: {snap_json} / {err}");
    let (ok, ver_snap, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "snapshot",
            "verify",
            backup_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "snapshot verify failed: {ver_snap} / {err}");
    let (ok, rest_snap, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "snapshot",
            "restore",
            backup_dir.to_str().unwrap(),
            "--target-state-dir",
            restore_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "snapshot restore failed: {rest_snap} / {err}");
    assert_eq!(rest_snap["data"]["matched_backup_db_snapshot"], true);

    // 4. `proof list` and offline `proof verify`
    let (ok, proof_list, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "proof", "list", "T001"],
    );
    assert!(ok, "proof list failed: {proof_list} / {err}");
}

#[test]
fn cli_bulk_prd_approval_delegated_n_ge_3_policy_and_batch_closeout() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // 1. Init with delegated approval policy enabled (`N >= 3`); `< 3` MUST fail closed!
    let (ok_weak, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "init",
            "--name",
            "Campaign",
            "--enable-delegated-approval",
            "--min-independent-reviews",
            "2",
        ],
    );
    assert!(!ok_weak, "min_independent_reviews < 3 MUST fail closed");

    let (ok, _, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "init",
            "--name",
            "Campaign",
            "--enable-delegated-approval",
            "--min-independent-reviews",
            "3",
        ],
    );
    assert!(ok, "init with delegated N=3 failed: {err}");

    // 2. Create 2 PRDs and move both to `reviewed`, then test explicit bulk PRD approval!
    for (id, title) in [("PRD-wave-1", "Wave 1"), ("PRD-wave-2", "Wave 2")] {
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "prd", "create", "--id", id, "--title", title,
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "prd", "review", "--id", id],
        );
        assert!(ok);
    }

    // Preview WITHOUT --confirm MUST NOT mutate PRDs!
    let (ok_prev, prev_bulk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "human:lead",
            "prd",
            "approve-bulk",
            "--prds",
            "PRD-wave-1,PRD-wave-2",
        ],
    );
    assert!(
        !ok_prev,
        "bulk approval without --confirm must fail closed (preview only)"
    );
    let expected = RefusalKind::ApprovalRequired;
    assert_eq!(prev_bulk["error"]["code"], expected.code());
    assert_eq!(
        prev_bulk["error"]["next_command"].as_str(),
        expected.next_command()
    );
    let preview = prev_bulk["error"]["detail"].as_str().unwrap();
    assert!(preview.contains("--confirm"));
    assert!(preview.contains("PRD-wave-1") && preview.contains("PRD-wave-2"));

    // WITH --confirm approves both PRDs cleanly!
    let (ok_bulk, bulk_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "human:lead",
            "prd",
            "approve-bulk",
            "--prds",
            "PRD-wave-1,PRD-wave-2",
            "--confirm",
        ],
    );
    assert!(
        ok_bulk,
        "bulk approval with --confirm failed: {bulk_json} / {err}"
    );
    assert_eq!(bulk_json["data"]["approved"].as_array().unwrap().len(), 2);

    // 3. Setup keys & trust lists for verifier + delegated coordinator signer
    let v_keys = temp.path().join("v-keys");
    let r_keys = temp.path().join("r-keys");
    let (ok, vk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "keygen",
            "--keys-dir",
            v_keys.to_str().unwrap(),
        ],
    );
    assert!(ok);
    let (ok, rk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "keygen",
            "--keys-dir",
            r_keys.to_str().unwrap(),
        ],
    );
    assert!(ok);
    let v_trust = temp.path().join("v_trust.txt");
    let r_trust = temp.path().join("r_trust.txt");
    fs::write(
        &v_trust,
        format!("{}\n", vk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();
    fs::write(
        &r_trust,
        format!("{}\n", rk["data"]["signer_id"].as_str().unwrap()),
    )
    .unwrap();

    // Create 3 tasks: T001 (delegated N=3 apply), T002 & T003 (batch supersede closeout)
    for (tid, file) in [
        ("T001", "src/1.rs"),
        ("T002", "src/2.rs"),
        ("T003", "src/3.rs"),
    ] {
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "task",
                "create",
                "--id",
                tid,
                "--prd",
                "PRD-wave-1",
                "--title",
                "Task",
                "--acceptance-criterion",
                "Verified",
                "--verify-cmd",
                "printf 'wave-ok'",
                "--conflict-file",
                file,
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "task", "review", "--id", tid],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "task", "ready", "--id", tid],
        );
        assert!(ok);
    }

    // Claim -> progress -> submit -> verify T001
    let (ok, c1, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-1",
            "claim",
            "T001",
            "--claim-id",
            "CLM-W1",
        ],
    );
    assert!(ok, "claim T001 failed: {c1}");
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-1",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "done",
            "--file",
            "src/1.rs",
        ],
    );
    assert!(ok);
    let (ok, sub1, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-1",
            "submit",
            "T001",
            "--cmd",
            "printf 'wave-ok'",
        ],
    );
    assert!(ok, "submit T001 failed: {sub1} / {err}");
    let ev_digest = sub1["data"]["evidence_digest"].as_str().unwrap().to_owned();

    let (ok, _, _, err) = run_cli_with_env(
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
    );
    assert!(ok, "verify T001 failed: {err}");

    // Delegated apply with ONLY 2 receipts MUST FAIL (`N >= 3`)!
    let two_receipts_path = temp.path().join("two_receipts.json");
    let two_receipts = serde_json::json!([
        {
            "receipt": {
                "receipt_id": "PRF-R1",
                "task_id": "T001",
                "claim_id": "CLM-W1",
                "evidence_digest": ev_digest,
                "reviewer_id": "rev-1",
                "angle": "verification",
                "decision": "approved",
                "reviewed_at": "2026-12-08T12:00:00Z"
            }
        },
        {
            "receipt": {
                "receipt_id": "PRF-R2",
                "task_id": "T001",
                "claim_id": "CLM-W1",
                "evidence_digest": ev_digest,
                "reviewer_id": "rev-2",
                "angle": "security",
                "decision": "approved",
                "reviewed_at": "2026-12-08T12:01:00Z"
            }
        }
    ]);
    fs::write(
        &two_receipts_path,
        serde_json::to_string(&two_receipts).unwrap(),
    )
    .unwrap();

    let (ok_two, two_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "coord-lead",
            "apply",
            "T001",
            "--decision",
            "approved",
            "--keys-dir",
            r_keys.to_str().unwrap(),
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust.to_str().unwrap(),
            "--delegated-policy-id",
            "wave-1-policy",
            "--receipts-file",
            two_receipts_path.to_str().unwrap(),
        ],
    );
    assert!(
        !ok_two,
        "2 receipts MUST fail N>=3 delegated gate: {two_json}"
    );

    // Delegated apply with 3 distinct-angle independent receipts SUCCEEDS!
    let three_receipts_path = temp.path().join("three_receipts.json");
    let mut three_arr = two_receipts.as_array().unwrap().clone();
    three_arr.push(serde_json::json!({
        "receipt": {
            "receipt_id": "PRF-R3",
            "task_id": "T001",
            "claim_id": "CLM-W1",
            "evidence_digest": ev_digest,
            "reviewer_id": "rev-3",
            "angle": "architecture",
            "decision": "approved",
            "reviewed_at": "2026-12-08T12:02:00Z"
        }
    }));
    fs::write(
        &three_receipts_path,
        serde_json::to_string(&three_arr).unwrap(),
    )
    .unwrap();

    let (ok_three, three_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "coord-lead",
            "apply",
            "T001",
            "--decision",
            "approved",
            "--keys-dir",
            r_keys.to_str().unwrap(),
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust.to_str().unwrap(),
            "--delegated-policy-id",
            "wave-1-policy",
            "--receipts-file",
            three_receipts_path.to_str().unwrap(),
        ],
    );
    assert!(
        ok_three,
        "3 distinct-angle delegated receipts should pass: {three_json} / {err}"
    );
    assert_eq!(three_json["data"]["task_status"], "done");

    // 4. Batch supersede closeout across T002 and T003!
    let (ok_sup, sup_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "coord-lead",
            "task",
            "supersede",
            "T002",
            "T003",
            "--reason",
            "Superseded by wave-2 architecture",
        ],
    );
    assert!(ok_sup, "batch supersede failed: {sup_json} / {err}");
    assert_eq!(sup_json["data"]["closed"].as_array().unwrap().len(), 2);
}

#[test]
fn cli_anti_gaming_offline_proof_verify_and_disabled_delegated_policy_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // Default init has delegated_approval.enabled == false (human confirmation default)
    let (ok, init_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "init",
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "--name",
            "Strict Default",
        ],
    );
    assert!(
        ok,
        "init with trailing global flags failed: {init_json} / {err}"
    );
    assert_eq!(
        init_json["data"]["policy"]["delegated_approval"]["enabled"],
        false
    );

    // Every top-level subcommand accepts uniform global flags `--cwd`, `--json`, `--prd`, `--actor`
    for sub in [
        "init",
        "status",
        "prd",
        "plan",
        "score",
        "review",
        "next",
        "show",
        "list",
        "task",
        "claim",
        "progress",
        "renew",
        "reap",
        "release",
        "packet",
        "evidence-preflight",
        "submit",
        "verify",
        "apply",
        "replay",
        "snapshot",
        "drift",
        "keygen",
        "proof",
    ] {
        let out = anvil_bin().args([sub, "--help"]).output().unwrap();
        assert!(out.status.success(), "{sub} --help failed");
        let help = String::from_utf8_lossy(&out.stdout);
        for flag in ["--cwd", "--json", "--prd", "--actor"] {
            assert!(
                help.contains(flag),
                "subcommand `{sub}` missing global flag `{flag}` in help:\n{help}"
            );
        }
    }

    // Create + approve PRD + ready task + claim + progress
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "prd",
            "create",
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "PRD-default",
            "--actor",
            "lead",
            "--title",
            "Default",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "prd", "review", "--cwd", repo_s, "--json", "--prd", "default", "--actor", "lead",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "prd",
            "review",
            "--approve",
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "default",
            "--actor",
            "lead",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "task",
            "create",
            "--id",
            "T001",
            "--title",
            "Anti-gaming test",
            "--acceptance-criterion",
            "Real tests pass",
            "--verify-cmd",
            "printf 'real-pass'",
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "default",
            "--actor",
            "lead",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "review", "tasks", "--ready", "--cwd", repo_s, "--json", "--prd", "default", "--actor",
            "lead",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "claim",
            "T001",
            "--claim-id",
            "CLM-AG1",
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "default",
            "--actor",
            "builder-1",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "coded",
            "--file",
            "src/x.rs",
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "default",
            "--actor",
            "builder-1",
        ],
    );
    assert!(ok);

    // Anti-gaming: submit with `pytest --collect-only` MUST fail closed!
    let (ok_game, game_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "submit",
            "T001",
            "--cmd",
            "pytest --collect-only",
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "default",
            "--actor",
            "builder-1",
        ],
    );
    assert!(!ok_game, "collect-only test command must be rejected");
    assert_eq!(game_json["error"]["code"], "evidence_gate_failed");

    // Legitimate submit + verify
    let (ok_sub, sub_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "submit",
            "T001",
            "--cmd",
            "printf 'real-pass'",
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "default",
            "--actor",
            "builder-1",
        ],
    );
    assert!(ok_sub, "legitimate submit failed: {sub_json} / {err}");
    let ev_digest = sub_json["data"]["evidence_digest"]
        .as_str()
        .unwrap()
        .to_owned();

    let v_keys = temp.path().join("v-keys");
    let r_keys = temp.path().join("r-keys");
    let (ok, vk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "keygen",
            "--keys-dir",
            v_keys.to_str().unwrap(),
            "--cwd",
            repo_s,
            "--json",
        ],
    );
    assert!(ok);
    let (ok, rk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "keygen",
            "--keys-dir",
            r_keys.to_str().unwrap(),
            "--cwd",
            repo_s,
            "--json",
        ],
    );
    assert!(ok);
    let v_trust = temp.path().join("v_trust.txt");
    let r_trust = temp.path().join("r_trust.txt");
    fs::write(
        &v_trust,
        format!("{}\n", vk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();
    fs::write(
        &r_trust,
        format!("{}\n", rk["data"]["signer_id"].as_str().unwrap()),
    )
    .unwrap();

    let (ok_ver, ver_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "verify",
            "T001",
            "--keys-dir",
            v_keys.to_str().unwrap(),
            "--trust-list",
            v_trust.to_str().unwrap(),
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "verifier-1",
        ],
    );
    assert!(ok_ver, "verify failed: {ver_json} / {err}");

    // Omitting `--decision` without `--supersede` MUST fail closed (`invalid_input`)!
    let (ok_missing_dec, missing_dec_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "apply",
            "T001",
            "--keys-dir",
            r_keys.to_str().unwrap(),
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust.to_str().unwrap(),
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "coord",
        ],
    );
    assert!(
        !ok_missing_dec,
        "apply without --decision or --supersede MUST fail closed: {missing_dec_json}"
    );
    assert_eq!(missing_dec_json["error"]["code"], "invalid_input");

    // Delegated receipts MUST fail closed when project delegated policy is disabled!
    let receipts_file = temp.path().join("receipts_disabled.json");
    let receipts = serde_json::json!([
        {"receipt": {"receipt_id": "PRF-D1", "task_id": "T001", "claim_id": "CLM-AG1", "evidence_digest": ev_digest, "reviewer_id": "r1", "angle": "verification", "decision": "approved", "reviewed_at": "2026-12-08T12:00:00Z"}},
        {"receipt": {"receipt_id": "PRF-D2", "task_id": "T001", "claim_id": "CLM-AG1", "evidence_digest": ev_digest, "reviewer_id": "r2", "angle": "security", "decision": "approved", "reviewed_at": "2026-12-08T12:01:00Z"}},
        {"receipt": {"receipt_id": "PRF-D3", "task_id": "T001", "claim_id": "CLM-AG1", "evidence_digest": ev_digest, "reviewer_id": "r3", "angle": "architecture", "decision": "approved", "reviewed_at": "2026-12-08T12:02:00Z"}}
    ]);
    fs::write(&receipts_file, serde_json::to_string(&receipts).unwrap()).unwrap();
    let (ok_del, del_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "apply",
            "T001",
            "--decision",
            "approved",
            "--keys-dir",
            r_keys.to_str().unwrap(),
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust.to_str().unwrap(),
            "--delegated-policy-id",
            "wave-disabled",
            "--receipts-file",
            receipts_file.to_str().unwrap(),
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "coord",
        ],
    );
    assert!(
        !ok_del,
        "delegated apply MUST fail closed when delegated_approval.enabled == false: {del_json}"
    );

    // Offline `proof verify` on a persisted VerifiedProof succeeds with trusted list and fails on tampered proof!
    let (ok_plist, plist, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["proof", "list", "T001", "--cwd", repo_s, "--json"],
    );
    assert!(ok_plist);
    let vp_file = temp.path().join("vp.json");
    fs::write(
        &vp_file,
        serde_json::to_string_pretty(&plist["data"]["latest_verified_proof"]).unwrap(),
    )
    .unwrap();
    let (ok_pv, pv_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "proof",
            "verify",
            vp_file.to_str().unwrap(),
            "--trust-list",
            v_trust.to_str().unwrap(),
            "--cwd",
            repo_s,
            "--json",
        ],
    );
    assert!(ok_pv, "offline proof verify failed: {pv_json} / {err}");
    assert_eq!(pv_json["data"]["verified"], true);

    // Tamper signature byte -> offline verify MUST fail closed!
    let mut tampered = plist["data"]["latest_verified_proof"].clone();
    tampered["signature"] = Value::String("0".repeat(128));
    let tampered_file = temp.path().join("vp_tampered.json");
    fs::write(&tampered_file, serde_json::to_string(&tampered).unwrap()).unwrap();
    let (ok_bad_pv, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "proof",
            "verify",
            tampered_file.to_str().unwrap(),
            "--trust-list",
            v_trust.to_str().unwrap(),
            "--cwd",
            repo_s,
            "--json",
        ],
    );
    assert!(!ok_bad_pv, "tampered proof MUST fail offline verification");
}

#[test]
fn cli_non_completion_submit_categories_refuse_transition_and_preserve_attempts() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-cat");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok);
    fs::write(repo.join("prd.md"), sample_prd_markdown("Category Gate")).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "review"][..],
        &["prd", "review", "--approve"][..],
        &["plan"][..],
        &["review", "tasks", "--ready"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-1",
            "claim",
            "T001",
            "--claim-id",
            "CLM-CAT1",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-1",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "working",
            "--file",
            "src/core.rs",
        ],
    );
    assert!(ok);

    // Every non-completion category MUST fail closed, leave task in `in_progress`,
    // and retain the lossless command attempt in `evidence_attempts`.
    for (idx, cat) in ["diagnostic", "blocked", "advisory"].iter().enumerate() {
        let (ok_sub, sub_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "builder-1",
                "submit",
                "T001",
                "--category",
                cat,
                "--cmd",
                "printf 'core-ok'",
            ],
        );
        assert!(
            !ok_sub,
            "non-completion category '{cat}' MUST NOT submit to needs_review: {sub_json}"
        );
        assert_eq!(sub_json["error"]["code"], "evidence_gate_failed");

        let (ok_show, show_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "--full", "show", "T001"],
        );
        assert!(ok_show);
        assert_eq!(
            show_json["data"]["status"], "in_progress",
            "task must remain in_progress after '{cat}' submit: {show_json}"
        );
        assert_eq!(
            show_json["data"]["evidence_attempts"]
                .as_array()
                .map_or(0, Vec::len),
            idx + 1,
            "lossless evidence attempt must be preserved for '{cat}': {show_json}"
        );
    }

    // Completion submit succeeds cleanly and moves task to `needs_review`.
    let (ok_comp, comp_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-1",
            "submit",
            "T001",
            "--category",
            "completion",
            "--cmd",
            "printf 'core-ok'",
        ],
    );
    assert!(ok_comp, "completion submit failed: {comp_json} / {err}");
    assert_eq!(comp_json["data"]["status"], "needs_review");
}

#[test]
fn cli_qualified_default_task_id_and_anvil_root_subdir_resolution() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sub");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let _ = Command::new("git")
        .args(["config", "user.email", "ci@example.test"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["config", "user.name", "CI"])
        .current_dir(&repo)
        .output()
        .unwrap();
    fs::write(repo.join("README.md"), "# repo\n").unwrap();
    let _ = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo)
        .output()
        .unwrap();

    let repo_sub = repo.join("crates").join("nested");
    fs::create_dir_all(&repo_sub).unwrap();

    let wt = temp.path().join("wt-sub");
    assert!(
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-b",
                "agent/sub-test",
                wt.to_str().unwrap()
            ])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let wt_sub = wt.join("crates").join("nested");
    fs::create_dir_all(&wt_sub).unwrap();

    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, init_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok, "init failed: {init_json} / {err}");
    let expected_state_dir = init_json["data"]["state_dir"].as_str().unwrap().to_owned();

    // Running from repo subdir and linked worktree subdir MUST resolve to the SAME Rust HOME workspace,
    // even when a stale legacy ANVIL_ROOT points elsewhere!
    for root_dir in [&repo_sub, &wt_sub] {
        let (ok_st, st_json, _, err) = run_cli_with_env(
            Some(root_dir),
            &[
                ("HOME", home),
                ("ANVIL_ROOT", temp.path().to_str().unwrap()),
            ],
            &["status", "--json"],
        );
        assert!(
            ok_st,
            "cwd={} status failed: {st_json} / {err}",
            root_dir.display()
        );
        assert_eq!(st_json["data"]["state_dir"], expected_state_dir);
    }

    // Plan bare `T001` under `PRD-default`, then address it as `default:T001` and `PRD-default:T001`!
    fs::write(repo.join("prd.md"), sample_prd_markdown("Bare Default")).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "review"][..],
        &["prd", "review", "--approve"][..],
        &["plan"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }

    for qualified in ["default:T001", "PRD-default:T001"] {
        let (ok_show, show_json, _, err) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "show", qualified],
        );
        assert!(ok_show, "show {qualified} failed: {show_json} / {err}");
        assert_eq!(show_json["data"]["task_id"], "T001");
    }

    // A different PRD prefix MUST NOT resolve `PRD-default`'s bare `T001`!
    let (ok_other, other_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "show", "feature-x:T001"],
    );
    assert!(!ok_other, "feature-x:T001 must not resolve default T001");
    assert_eq!(other_json["error"]["code"], "not_found");
}

#[test]
fn cli_linked_worktree_artifact_assertions_and_drift_use_checkout_root() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-wt");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let _ = Command::new("git")
        .args(["config", "user.email", "ci@example.test"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["config", "user.name", "CI"])
        .current_dir(&repo)
        .output()
        .unwrap();
    fs::write(repo.join("README.md"), "# wt repo\n").unwrap();
    let _ = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo)
        .output()
        .unwrap();

    // The wt-* prefix is reserved for Anvil-managed checkouts.
    let wt = temp.path().join("harness-t001");
    assert!(
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-b",
                "agent/wt-assert",
                wt.to_str().unwrap()
            ])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );

    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let wt_s = wt.to_str().unwrap();

    let prd_with_assertion = r#"# Project: Worktree Checkout Root

## Summary

Verify linked worktree artifact assertions and drift evaluate against active checkout_root.

## Goals

- Evaluate assertions against the active linked worktree.

## Non-Goals

- None.

## Assumptions

### A001: Linked worktrees hold in-flight artifacts.

**Rationale:** Agents build inside linked worktrees before merging.

**Requirements:** R001

## Requirements

- R001: Evaluate artifact assertions and drift checks against the active checkout root.

## Acceptance Criteria

- Assertions pass when artifacts exist in the linked worktree.

## Features

### F001: Worktree Isolation

Worktree-local verification.

**Requirements:** R001

## Tasks

### T001: Produce worktree-local artifact

**Feature:** F001
**Priority:** high
**Likely files:** src/worktree_only.rs

Produce worktree-local source and JSON artifact.

**Acceptance criteria:**

- Worktree JSON artifact reports status ok.

**Verification:**

- `printf 'wt-ok'`

**Claims:** worktree_artifact_ready

**Artifact assertions:**

```yaml
- artifact: artifacts/result.json
  claim: worktree_artifact_ready
  assertions:
    - path: status
      op: equals
      value: ok
```
"#;

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok);
    fs::write(repo.join("prd.md"), prd_with_assertion).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "review"][..],
        &["prd", "review", "--approve"][..],
        &["plan"][..],
        &["review", "tasks", "--ready"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }

    // Claim the clean harness checkout before creating worktree-local files.
    let (ok, claimed, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--json",
            "--actor",
            "builder-wt",
            "claim",
            "T001",
            "--claim-id",
            "CLM-WT1",
        ],
    );
    assert!(ok, "claim in wt failed: {claimed} {err}");
    assert_eq!(claimed["data"]["isolation_action"], "reuse_linked_harness");
    fs::create_dir_all(wt.join("src")).unwrap();
    fs::write(wt.join("src").join("worktree_only.rs"), "pub fn ok() {}\n").unwrap();
    fs::create_dir_all(wt.join("artifacts")).unwrap();
    fs::write(
        wt.join("artifacts").join("result.json"),
        r#"{"status":"ok"}"#,
    )
    .unwrap();
    assert!(!repo.join("src").join("worktree_only.rs").exists());
    assert!(!repo.join("artifacts").join("result.json").exists());

    let (ok, _, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--json",
            "--actor",
            "builder-wt",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "wrote worktree files",
            "--file",
            "src/worktree_only.rs",
        ],
    );
    assert!(ok, "progress in wt failed: {err}");

    // Drift from `wt` MUST find `src/worktree_only.rs` (zero missing_expected_file discrepancies).
    let (ok_drift, drift_json, _, err) =
        run_cli_with_env(None, &[("HOME", home)], &["--cwd", wt_s, "--json", "drift"]);
    assert!(ok_drift, "drift failed: {drift_json} / {err}");
    let drift_items = drift_json["data"]["discrepancies"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !drift_items
            .iter()
            .any(|d| d["kind"] == "missing_expected_file"),
        "drift from linked worktree must not report worktree-local file as missing: {drift_json}"
    );

    let (ok_sub, sub_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--json",
            "--actor",
            "builder-wt",
            "submit",
            "T001",
            "--cmd",
            "printf 'wt-ok'",
        ],
    );
    assert!(ok_sub, "submit in wt failed: {sub_json} / {err}");

    // Evidence preflight from `wt` MUST evaluate artifact assertion against `wt` (no missing artifact!).
    let (ok_pf, pf_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", wt_s, "--json", "evidence-preflight", "T001"],
    );
    assert!(ok_pf, "preflight in wt failed: {pf_json} / {err}");
    let assertion_results = pf_json["data"]["gate_preview"]["claim_verdict"]["assertion_results"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !assertion_results.is_empty()
            && assertion_results
                .iter()
                .all(|r| r["passed"] == true && r["missing_artifact"] == false),
        "artifact assertions must pass in linked worktree preflight: {pf_json}"
    );
    assert_eq!(
        pf_json["data"]["gate_preview"]["claim_verdict"]["overall"],
        "passed"
    );

    let v_keys = temp.path().join("wt-v-keys");
    let r_keys = temp.path().join("wt-r-keys");
    let (ok, vk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["keygen", "--keys-dir", v_keys.to_str().unwrap(), "--json"],
    );
    assert!(ok);
    let (ok, rk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["keygen", "--keys-dir", r_keys.to_str().unwrap(), "--json"],
    );
    assert!(ok);
    let v_trust = temp.path().join("wt_v_trust.txt");
    let r_trust = temp.path().join("wt_r_trust.txt");
    fs::write(
        &v_trust,
        format!("{}\n", vk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();
    fs::write(
        &r_trust,
        format!("{}\n", rk["data"]["signer_id"].as_str().unwrap()),
    )
    .unwrap();

    let (ok_ver, ver_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--json",
            "--actor",
            "verifier-wt",
            "verify",
            "T001",
            "--keys-dir",
            v_keys.to_str().unwrap(),
            "--trust-list",
            v_trust.to_str().unwrap(),
        ],
    );
    assert!(ok_ver, "verify in wt failed: {ver_json} / {err}");

    let (ok_app, app_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--json",
            "--actor",
            "human-lead",
            "apply",
            "T001",
            "--decision",
            "approved",
            "--keys-dir",
            r_keys.to_str().unwrap(),
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust.to_str().unwrap(),
        ],
    );
    assert!(
        ok_app,
        "apply in linked worktree with worktree-local artifact must succeed: {app_json} / {err}"
    );
    assert_eq!(app_json["data"]["task_status"], "done");
}

#[test]
fn cli_pre_rich_checkpoint_recovers_matching_sources_without_touching_upgraded_workspace() {
    exercise_checkpoint_recovery(None);
}

#[test]
#[ignore = "requires a trusted v0.3 executable at V03, see docs/prd-template.md"]
fn cli_pinned_v03_checkpoint_recovery() {
    let binary = std::env::var_os("V03").expect("set V03 to the pinned v0.3 binary");
    let path = Path::new(&binary);
    assert!(path.is_absolute() && path.is_file());
    exercise_checkpoint_recovery(Some(path));
}

fn exercise_checkpoint_recovery(pinned_reader: Option<&Path>) {
    use anvil_core::{PrdId, parse_prd, sha256_hex};
    use anvil_store::Store;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn file_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
        let mut hashes = BTreeMap::new();
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                hashes.extend(file_hashes(&path));
            } else {
                let digest = sha256_hex(&fs::read(&path).unwrap());
                hashes.insert(path, digest);
            }
        }
        hashes
    }

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let recovery_repo = temp.path().join("recovery");
    fs::create_dir(&home).unwrap();
    for dir in [&repo, &recovery_repo] {
        assert!(
            Command::new("git")
                .current_dir(temp.path())
                .env("HOME", &home)
                .args(["init", "--quiet"])
                .arg(dir)
                .status()
                .unwrap()
                .success()
        );
    }
    let current = Path::new(env!("CARGO_BIN_EXE_anvil-rs"));
    let checkpoint_reader = pinned_reader.unwrap_or(current);
    let invoke = |binary: &Path, state: &Path, args: &[&str]| {
        let mut command = vec!["--state-dir", state.to_str().unwrap(), "--json"];
        command.extend_from_slice(args);
        run_cli_command_with_env(
            Command::new(binary),
            Some(state.parent().unwrap()),
            &[("HOME", home.to_str().unwrap())],
            &command,
        )
    };
    let checked = |binary: &Path, state: &Path, args: &[&str]| {
        let (ok, result, _, err) = invoke(binary, state, args);
        assert!(ok, "{args:?} failed: {result} / {err}");
        result["data"].clone()
    };
    let run = |state: &Path, args: &[&str]| checked(current, state, args);
    let checkpoint = |state: &Path, args: &[&str]| checked(checkpoint_reader, state, args);
    let events = |state: &Path| fs::read_to_string(state.join("events.jsonl")).unwrap();
    let digest = |state: &Path| {
        run(state, &["snapshot", "state"])["state_sha256"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let state = repo.join(".anvil-rs");
    let source = repo.join("prd.md");
    let parse = ["prd", "parse", "--file", source.to_str().unwrap()];
    let lean = sample_prd_markdown("Checkpoint");
    fs::write(&source, &lean).unwrap();
    checkpoint(&state, &["init"]);
    let parsed = checkpoint(&state, &parse);
    let managed = Path::new(parsed["managed_prd_path"].as_str().unwrap());
    let lean_events = events(&state);
    assert!(!lean_events.contains("rich_context"));
    let checkpoint_state = checkpoint(&state, &["--full", "snapshot", "state"]);
    let lean_digest = &checkpoint_state["state_sha256"];

    // A snapshot covers the event log and database. Archive the matching Markdown separately.
    let backup = temp.path().join("checkpoint");
    let backup_path = backup.to_str().unwrap();
    let archived = temp.path().join("PRD-default.md");
    fs::copy(managed, &archived).unwrap();
    assert_eq!(
        sha256_hex(&fs::read(&archived).unwrap()),
        parsed["source_sha256"]
    );
    let created = checkpoint(&state, &["snapshot", "create", "--out", backup_path]);
    let manifest = &checkpoint(&state, &["snapshot", "verify", backup_path])["manifest"];
    assert_eq!(manifest, &created["manifest"]);
    assert_eq!(
        manifest["events_sha256"],
        sha256_hex(lean_events.as_bytes())
    );
    assert_eq!(&manifest["state_sha256"], lean_digest);

    // Only four empty execution tables disappeared from this checkpoint.
    // Verify the original digest on restore, and the new one on replay.
    let mut expected_document = checkpoint_state["document"].clone();
    if pinned_reader.is_some() {
        for table in [
            "bundles",
            "bundle_claims",
            "bundle_members",
            "bundle_review_verdicts",
        ] {
            assert_eq!(
                expected_document.as_object_mut().unwrap().remove(table),
                Some(serde_json::json!([]))
            );
        }
        let (ok, _, out, err) = invoke(current, &state, &["snapshot", "verify", backup_path]);
        assert!(
            !ok && format!("{out}{err}").contains("original reader"),
            "{out} / {err}"
        );
        let current_state = run(&state, &["--full", "snapshot", "state"]);
        assert_eq!(current_state["document"], expected_document);
    }
    let current_digest =
        anvil_core::domain_separated_sha256(anvil_core::DOMAIN_STATE_SNAPSHOT, &expected_document)
            .unwrap();
    assert_eq!(digest(&state), current_digest);
    assert_eq!(run(&state, &["replay"])["state_sha256"], current_digest);
    assert_eq!(events(&state), lean_events);
    let original = run(&state, &["prd", "show"]);

    let rich = format!("{lean}\n## Architecture & Technical Constraints\nKeep writes atomic.\n");
    fs::write(&source, &rich).unwrap();
    assert_eq!(run(&state, &parse)["revision"], 2);
    let upgraded_digest = digest(&state);
    assert_ne!(upgraded_digest, current_digest);
    assert_eq!(run(&state, &["replay"])["state_sha256"], upgraded_digest);
    let expected = parse_prd(&rich).unwrap();
    assert!(!expected.rich_context.is_empty());
    let lineage = Store::open(&state)
        .unwrap()
        .get_prd_lineage(&PrdId::new("PRD-default").unwrap())
        .unwrap();
    assert_eq!(
        lineage.current_rich_context(&expected.source_sha256),
        Some(&expected.rich_context)
    );
    assert!(events(&state).starts_with(&lean_events));
    assert_eq!(fs::read(managed).unwrap(), rich.as_bytes());
    if let Some(reader) = pinned_reader {
        let newer = temp.path().join("rich-backup");
        let target = recovery_repo.join("unsupported");
        run(
            &state,
            &["snapshot", "create", "--out", newer.to_str().unwrap()],
        );
        let (ok, _, out, err) = invoke(
            reader,
            &target,
            &[
                "snapshot",
                "restore",
                newer.to_str().unwrap(),
                "--target-state-dir",
                target.to_str().unwrap(),
            ],
        );
        assert!(
            !ok && format!("{out}{err}").contains("rich_context"),
            "expected v0.3 to reject rich events: {out} / {err}"
        );
    }
    let before_recovery = file_hashes(&repo);

    // Recover only the checkpoint into a fresh directory, never downgrade the upgraded log.
    let restored = recovery_repo.join("recovered");
    let report = checkpoint(
        &restored,
        &[
            "snapshot",
            "restore",
            backup_path,
            "--target-state-dir",
            restored.to_str().unwrap(),
        ],
    );
    assert_eq!(report["matched_backup_db_snapshot"], true);
    assert_eq!(&report["state_sha256"], lean_digest);
    assert_eq!(events(&restored), lean_events);
    assert_eq!(
        &checkpoint(&restored, &["snapshot", "state"])["state_sha256"],
        lean_digest
    );
    let recovered_source = restored.join("prds/PRD-default.md");
    fs::create_dir_all(recovered_source.parent().unwrap()).unwrap();
    fs::copy(&archived, &recovered_source).unwrap();
    let recovered = checkpoint(&restored, &["prd", "show"]);
    assert_eq!(recovered["lineage"], original["lineage"]);
    assert_eq!(
        sha256_hex(&fs::read(&recovered_source).unwrap()),
        recovered["lineage"]["current"]["source_sha256"]
    );
    assert_eq!(fs::read(&recovered_source).unwrap(), lean.as_bytes());
    assert_eq!(file_hashes(&repo), before_recovery);
}

#[test]
fn cli_offline_proof_and_snapshot_commands_succeed_without_home_env() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-offline");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // Setup a workspace + verified proof + snapshot with HOME set.
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok);
    fs::write(repo.join("prd.md"), sample_prd_markdown("Offline Verify")).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "review"][..],
        &["prd", "review", "--approve"][..],
        &["plan"][..],
        &["review", "tasks", "--ready"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "claim",
            "T001",
            "--claim-id",
            "CLM-OFF1",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "done",
            "--file",
            "src/core.rs",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "submit",
            "T001",
            "--cmd",
            "printf 'core-ok'",
        ],
    );
    assert!(ok);

    let v_keys = temp.path().join("off-v-keys");
    let (ok, vk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["keygen", "--keys-dir", v_keys.to_str().unwrap(), "--json"],
    );
    assert!(ok);
    let v_trust = temp.path().join("off_v_trust.txt");
    fs::write(
        &v_trust,
        format!("{}\n", vk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "verifier",
            "verify",
            "T001",
            "--keys-dir",
            v_keys.to_str().unwrap(),
            "--trust-list",
            v_trust.to_str().unwrap(),
        ],
    );
    assert!(ok);

    let (ok, plist, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "proof", "list", "T001"],
    );
    assert!(ok);
    let vp_file = temp.path().join("offline_vp.json");
    fs::write(
        &vp_file,
        serde_json::to_string_pretty(&plist["data"]["latest_verified_proof"]).unwrap(),
    )
    .unwrap();

    let backup_dir = temp.path().join("offline-backup");
    let (ok, _, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "snapshot",
            "create",
            "--out",
            backup_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "snapshot create failed: {err}");

    // Helper running with BOTH HOME and USERPROFILE completely removed.
    let run_no_home = |args: &[&str]| -> (bool, Value, String) {
        let mut cmd = anvil_bin();
        cmd.env_remove("HOME")
            .env_remove("USERPROFILE")
            .env_remove("ANVIL_ROOT")
            .env_remove("ANVIL_RS_STATE_DIR")
            .args(args);
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
        (out.status.success(), parsed, stdout)
    };

    // 1. `proof inspect` without HOME
    let (ok, j, raw) = run_no_home(&["proof", "inspect", vp_file.to_str().unwrap(), "--json"]);
    assert!(ok, "proof inspect without HOME failed: {raw}");
    assert_eq!(j["data"]["proof_type"], "verified_proof");

    // 2. `proof verify` without HOME
    let (ok, j, raw) = run_no_home(&[
        "proof",
        "verify",
        vp_file.to_str().unwrap(),
        "--trust-list",
        v_trust.to_str().unwrap(),
        "--json",
    ]);
    assert!(ok, "proof verify without HOME failed: {raw}");
    assert_eq!(j["data"]["verified"], true);

    // 3. `snapshot verify` without HOME
    let (ok, j, raw) = run_no_home(&["snapshot", "verify", backup_dir.to_str().unwrap(), "--json"]);
    assert!(ok, "snapshot verify without HOME failed: {raw}");
    assert_eq!(j["data"]["verified"], true);

    // 4. `snapshot restore` without HOME
    let restored_dir = temp.path().join("restored-offline-state");
    let (ok, j, raw) = run_no_home(&[
        "snapshot",
        "restore",
        backup_dir.to_str().unwrap(),
        "--target-state-dir",
        restored_dir.to_str().unwrap(),
        "--json",
    ]);
    assert!(ok, "snapshot restore without HOME failed: {raw}");
    assert_eq!(j["data"]["matched_backup_db_snapshot"], true);
}

#[test]
fn cli_security_hardening_deep_error_redaction_and_symlink_config_guards() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sec");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, init_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok);
    let state_dir = std::path::PathBuf::from(init_json["data"]["state_dir"].as_str().unwrap());

    fs::write(repo.join("prd.md"), sample_prd_markdown("Security Gate")).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "review"][..],
        &["prd", "review", "--approve"][..],
        &["plan"][..],
        &["review", "tasks", "--ready"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "claim",
            "T001",
            "--claim-id",
            "CLM-SEC1",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "coding",
            "--file",
            "src/core.rs",
        ],
    );
    assert!(ok);

    // 1. Deep JSON error redaction: secret in `error.details.rejected_command` MUST be scrubbed!
    let fake_secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let cmd_with_secret = format!("pytest --collect-only --token {fake_secret}");
    let (ok_sub, sub_json, stdout, stderr) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "submit",
            "T001",
            "--cmd",
            &cmd_with_secret,
        ],
    );
    assert!(!ok_sub);
    assert_eq!(sub_json["error"]["code"], "evidence_gate_failed");
    assert!(
        !stdout.contains(fake_secret) && !stderr.contains(fake_secret),
        "raw secret leaked into error JSON/stderr!\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        sub_json["error"]["details"]["rejected_command"]
            .as_str()
            .unwrap_or_default()
            .contains("[REDACTED]"),
        "expected [REDACTED] inside error.details.rejected_command: {sub_json}"
    );

    // 2. Unix-specific symlink parent & non-regular config.yaml fail-closed guards.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_dir = temp.path().join("outside-packets");
        fs::create_dir_all(&outside_dir).unwrap();
        let packets_link = state_dir.join("packets");
        symlink(&outside_dir, &packets_link).unwrap();

        let (ok_pkt, pkt_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "packet",
                "T001",
                "--write-to-packets-dir",
            ],
        );
        assert!(
            !ok_pkt,
            "packet write through symlinked packets dir MUST fail closed: {pkt_json}"
        );
        assert_eq!(pkt_json["error"]["code"], "invalid_input");
        assert!(
            !outside_dir.join("T001.md").exists(),
            "packet file must never be written outside state_dir through symlink"
        );

        // Non-regular entry (FIFO / directory) at `<state_dir>/config.yaml` MUST fail closed in
        // `load_config` (`NotRegularFile`) instead of being skipped by `.is_file()`!
        let cfg_path = state_dir.join("config.yaml");
        let fifo_status = Command::new("mkfifo").arg(&cfg_path).output();
        if fifo_status.is_ok_and(|o| o.status.success()) {
            let (ok_fifo, fifo_json, _, _) = run_cli_with_env(
                None,
                &[("HOME", home)],
                &["--cwd", repo_s, "--json", "status"],
            );
            assert!(
                !ok_fifo,
                "FIFO config.yaml MUST fail closed instead of falling back to defaults: {fifo_json}"
            );
            assert_eq!(fifo_json["error"]["code"], "config_error");
            fs::remove_file(&cfg_path).unwrap();
        }
        fs::create_dir(&cfg_path).unwrap();
        let (ok_dir, dir_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "status"],
        );
        assert!(
            !ok_dir,
            "directory config.yaml MUST fail closed instead of falling back to defaults: {dir_json}"
        );
        assert_eq!(dir_json["error"]["code"], "config_error");
    }
}

#[test]
fn cli_tdd_prd_decisions_find_and_resolve_end_to_end_multi_prd_and_inline_markers() {
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let repo_dir = temp.path().join("demo-repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let home = home_dir.to_str().unwrap();
    let repo_s = repo_dir.to_str().unwrap();

    let (ok_init, init_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "init",
            "--name",
            "Decisions Demo",
        ],
    );
    assert!(ok_init, "init failed: {init_json}");

    let default_prd = r#"# Project: Default PRD

## Summary

Default PRD verifying open question resolution.

## Goals

- Keep tasks intact when resolving decisions.

## Requirements

- R001: Validate audit retention configuration.

## Open Questions

- Should audit retention default to 30 days or 90 days?

## Features

### F001: Audit Config

Audit retention controls.

**Requirements:** R001

## Tasks

### T001: Enforce retention window

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/audit.rs

Enforce configured retention window.

**Acceptance criteria:**

- Retention defaults cleanly.

**Verification:**

- `cargo test -p anvil-cli cli_tdd`
"#;

    let feature_prd = r#"# Project: Feature Decisions PRD

## Summary

Feature PRD with inline markers and open questions, plus a fenced fake Decisions block.

```markdown
## Decisions

- FAKE001: Fenced heading must be ignored
```

## Goals

- Serialize envelopes using [NEEDS DECISION: JSON or CBOR?].

## Requirements

- R001: Wire CLI find-decisions and resolve-decision cleanly.

## Open Questions

- Should default lease TTL remain 60 minutes?
- Should SSE keepalive default to 15 seconds?

## Features

### F001: Decisions CLI

Expose offline decision inspection and resolution.

**Requirements:** R001

## Tasks

### T001: Keep task verification exact

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-cli/src/commands/prd.rs

Ensure task block survives decision edits untouched.

**Acceptance criteria:**

- Verification command stays exact.

**Verification:**

- `cargo test -p anvil-cli cli_tdd`
"#;

    let default_src = temp.path().join("default.md");
    let feature_src = temp.path().join("feature.md");
    fs::write(&default_src, default_prd).unwrap();
    fs::write(&feature_src, feature_prd).unwrap();

    let (ok_p1, p1_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "prd",
            "parse",
            "--file",
            default_src.to_str().unwrap(),
        ],
    );
    assert!(ok_p1, "default prd parse failed: {p1_json}");

    let (ok_p2, p2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "prd",
            "parse",
            "--prd",
            "feature-decisions",
            "--file",
            feature_src.to_str().unwrap(),
        ],
    );
    assert!(ok_p2, "feature prd parse failed: {p2_json}");

    // 1. `anvil-rs describe --json` automatically exposes both new PRD commands.
    let (ok_desc, desc_json, _, _) =
        run_cli_with_env(None, &[("HOME", home)], &["describe", "--json"]);
    assert!(ok_desc, "describe failed: {desc_json}");
    let cmd_paths: Vec<&str> = desc_json["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["path"].as_str())
        .collect();
    assert!(
        cmd_paths.contains(&"prd find-decisions"),
        "missing prd find-decisions in describe"
    );
    assert!(
        cmd_paths.contains(&"prd resolve-decision"),
        "missing prd resolve-decision in describe"
    );

    // 2. `prd find-decisions --prd feature-decisions --json` finds inline marker + both open questions.
    let (ok_find, find_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "find-decisions",
            "--prd",
            "feature-decisions",
            "--json",
        ],
    );
    assert!(ok_find, "find-decisions failed: {find_json}");
    assert_eq!(find_json["ok"], true);
    assert_eq!(find_json["data"]["prd_id"], "PRD-feature-decisions");
    assert_eq!(find_json["data"]["count"], 3);
    assert_eq!(find_json["data"]["decision_count"], 3);
    assert_eq!(find_json["data"]["counts_by_kind"]["needs_decision"], 1);
    assert_eq!(find_json["data"]["counts_by_kind"]["open_question"], 2);
    let ids: Vec<&str> = find_json["data"]["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["ND-001", "OQ001", "OQ002"]);

    // 3. Resolve OQ001 on feature PRD -> updates ## Decisions, preserves ## Tasks, clears OQ001, keeps OQ002/ND-001 stable.
    let (ok_res1, res1_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "resolve-decision",
            "OQ001",
            "--resolution",
            "Keep 60-minute default lease TTL.",
            "--prd",
            "feature-decisions",
            "--json",
        ],
    );
    assert!(ok_res1, "resolve-decision OQ001 failed: {res1_json}");
    assert_eq!(res1_json["ok"], true);
    assert_eq!(res1_json["data"]["decision_id"], "OQ001");
    assert_eq!(res1_json["data"]["decision_kind"], "open_question");
    assert_eq!(res1_json["data"]["outcome"], "revised");
    assert_eq!(res1_json["data"]["revision"], 2);
    assert_eq!(res1_json["data"]["remaining_decision_count"], 2);

    let managed_feature = Path::new(res1_json["data"]["managed_prd_path"].as_str().unwrap());
    let updated_md = fs::read_to_string(managed_feature).unwrap();
    let reparsed = anvil_core::parse_prd(&updated_md).expect("reparse updated feature PRD");
    assert_eq!(reparsed.tasks.len(), 1);
    assert_eq!(
        reparsed.tasks[0].verification_commands,
        vec!["cargo test -p anvil-cli cli_tdd".to_owned()]
    );
    assert!(
        reparsed
            .decisions
            .iter()
            .any(|d| d == "OQ001: Keep 60-minute default lease TTL.")
    );

    // Subsequent find-decisions clears OQ001 while preserving ND-001 and OQ002!
    let (ok_find2, find2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "find-decisions",
            "--prd",
            "feature-decisions",
            "--json",
        ],
    );
    assert!(ok_find2, "find-decisions after OQ001 failed: {find2_json}");
    let ids2: Vec<&str> = find2_json["data"]["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["id"].as_str())
        .collect();
    assert_eq!(ids2, vec!["ND-001", "OQ002"]);

    // 4. Resolve inline marker ND-001 -> rewrites marker inline, records in ## Decisions, leaves OQ002.
    let (ok_res2, res2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "resolve-decision",
            "ND-001",
            "--resolution",
            "canonical UTF-8 JSON",
            "--prd",
            "feature-decisions",
            "--json",
        ],
    );
    assert!(ok_res2, "resolve-decision ND-001 failed: {res2_json}");
    assert_eq!(res2_json["data"]["decision_kind"], "needs_decision");
    assert_eq!(res2_json["data"]["remaining_decision_count"], 1);

    let (ok_find3, find3_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "find-decisions",
            "--prd",
            "feature-decisions",
            "--json",
        ],
    );
    assert!(ok_find3);
    let ids3: Vec<&str> = find3_json["data"]["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["id"].as_str())
        .collect();
    assert_eq!(ids3, vec!["OQ002"]);

    // 5. Default PRD remained strictly isolated; resolve OQ001 on default PRD cleanly.
    let (ok_def_find, def_find_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "prd", "find-decisions", "--json"],
    );
    assert!(
        ok_def_find,
        "default find-decisions failed: {def_find_json}"
    );
    assert_eq!(def_find_json["data"]["prd_id"], "PRD-default");
    assert_eq!(def_find_json["data"]["count"], 1);
    assert_eq!(def_find_json["data"]["decisions"][0]["id"], "OQ001");

    let (ok_def_res, def_res_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "resolve-decision",
            "OQ001",
            "--resolution",
            "Default audit retention is 30 days.",
            "--json",
        ],
    );
    assert!(
        ok_def_res,
        "default resolve-decision failed: {def_res_json}"
    );
    assert_eq!(def_res_json["data"]["remaining_decision_count"], 0);

    let (ok_def_after, def_after_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "prd", "find-decisions", "--json"],
    );
    assert!(ok_def_after);
    assert_eq!(def_after_json["data"]["count"], 0);
}

#[test]
fn cli_tdd_prd_decisions_fail_closed_on_unknown_id_control_chars_secrets_missing_prd_and_symlinks()
{
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let repo_dir = temp.path().join("sec-repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let home = home_dir.to_str().unwrap();
    let repo_s = repo_dir.to_str().unwrap();

    let (ok_init, init_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "init", "--name", "Sec Demo"],
    );
    assert!(ok_init, "init failed: {init_json}");

    let sample_prd = r#"# Project: Security PRD

## Summary

Validate fail-closed decision security invariants.

## Goals

- Never corrupt markdown or accept secret literals.

## Requirements

- R001: Reject control chars and literal credentials in resolutions.

## Open Questions

- Should tokens expire after 1 hour?

## Features

### F001: Security

Fail-closed guards.

**Requirements:** R001

## Tasks

### T001: Guard decision resolution

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-cli/src/commands/prd.rs

Keep tasks pristine.

**Acceptance criteria:**

- Secret literals are refused.

**Verification:**

- `cargo test -p anvil-cli cli_tdd`
"#;

    // Place a default `prd.md` in repo_root to verify named missing PRDs never fall back to it!
    fs::write(repo_dir.join("prd.md"), sample_prd).unwrap();
    let (ok_parse, parse_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "prd", "parse"],
    );
    assert!(ok_parse, "parse failed: {parse_json}");
    let managed_path = Path::new(parse_json["data"]["managed_prd_path"].as_str().unwrap());
    let before_bytes = fs::read_to_string(managed_path).unwrap();

    // 1. Named non-existent PRD MUST fail NotFound (never fall back to `<repo_root>/prd.md`).
    let (ok_missing_prd, missing_prd_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "find-decisions",
            "--prd",
            "does-not-exist",
            "--json",
        ],
    );
    assert!(!ok_missing_prd);
    assert_eq!(missing_prd_json["error"]["code"], "not_found");

    // 2. Unknown decision ID MUST fail closed (`not_found`) without mutating file.
    let (ok_missing_dec, missing_dec_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "resolve-decision",
            "OQ999",
            "--resolution",
            "Not present",
            "--json",
        ],
    );
    assert!(!ok_missing_dec);
    assert_eq!(missing_dec_json["error"]["code"], "not_found");
    assert_eq!(fs::read_to_string(managed_path).unwrap(), before_bytes);

    // 3. Newline / heading injection MUST fail closed (`invalid_input`) without mutating file.
    let (ok_nl, nl_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "resolve-decision",
            "OQ001",
            "--resolution",
            "Expire in 1h\n## Tasks\n### T999: Injected",
            "--json",
        ],
    );
    assert!(!ok_nl);
    assert_eq!(nl_json["error"]["code"], "invalid_input");
    assert_eq!(fs::read_to_string(managed_path).unwrap(), before_bytes);

    // 4. Literal secret MUST fail closed (`secret_literal_forbidden`) and NEVER echo secret.
    let fake_token = "ghp_1234567890abcdef1234567890abcdef1234";
    let res_with_secret = format!("Use {fake_token} for auth");
    let (ok_sec, sec_json, stdout, stderr) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "resolve-decision",
            "OQ001",
            "--resolution",
            &res_with_secret,
            "--json",
        ],
    );
    assert!(!ok_sec);
    assert_eq!(sec_json["error"]["code"], "secret_literal_forbidden");
    assert!(
        !stdout.contains(fake_token) && !stderr.contains(fake_token),
        "raw secret leaked into CLI output!"
    );
    assert_eq!(fs::read_to_string(managed_path).unwrap(), before_bytes);

    // 5. Explicit `--file` updates BOTH the explicit file and managed store atomically.
    let explicit_file = temp.path().join("explicit-prd.md");
    fs::write(&explicit_file, sample_prd).unwrap();
    let (ok_exp, exp_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "resolve-decision",
            "OQ001",
            "--resolution",
            "Expire tokens after 1 hour.",
            "--prd",
            "explicit-case",
            "--file",
            explicit_file.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ok_exp, "explicit --file resolve failed: {exp_json}");
    let updated_explicit = fs::read_to_string(&explicit_file).unwrap();
    assert!(updated_explicit.contains("- OQ001: Expire tokens after 1 hour."));
    let (ok_exp_after, exp_after_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "find-decisions",
            "--prd",
            "explicit-case",
            "--json",
        ],
    );
    assert!(ok_exp_after);
    assert_eq!(exp_after_json["data"]["count"], 0);

    // 6. Superseded PRD MUST reject decision resolution without editing `--file`.
    let (ok_rev, rev_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "prd", "review", "--prd", "default", "--json",
        ],
    );
    assert!(ok_rev, "review failed: {rev_json}");
    let (ok_app, app_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "review",
            "--prd",
            "default",
            "--approve",
            "--json",
        ],
    );
    assert!(ok_app, "approve failed: {app_json}");
    let (ok_sup, sup_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "supersede",
            "--prd",
            "default",
            "--note",
            "Retired",
            "--json",
        ],
    );
    assert!(ok_sup, "supersede failed: {sup_json}");
    let (ok_sup_res, sup_res_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "prd",
            "resolve-decision",
            "OQ001",
            "--resolution",
            "Should fail on superseded PRD.",
            "--prd",
            "default",
            "--json",
        ],
    );
    assert!(
        !ok_sup_res,
        "superseded PRD must refuse resolve-decision: {sup_res_json}"
    );
    assert_eq!(fs::read_to_string(managed_path).unwrap(), before_bytes);

    // 7. Unix symlink fail-closed check on `--file`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_target = temp.path().join("real-target.md");
        fs::write(&real_target, sample_prd).unwrap();
        let link_file = temp.path().join("linked-prd.md");
        symlink(&real_target, &link_file).unwrap();

        let (ok_link, link_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "prd",
                "find-decisions",
                "--prd",
                "symlink-case",
                "--file",
                link_file.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            !ok_link,
            "symlinked PRD file must fail closed on O_NOFOLLOW: {link_json}"
        );

        // Symlinked parent directory on explicit `--file` MUST fail closed BEFORE mutating store!
        let real_dir = temp.path().join("real-dir");
        fs::create_dir_all(&real_dir).unwrap();
        let real_in_dir = real_dir.join("prd.md");
        fs::write(&real_in_dir, sample_prd).unwrap();
        let link_dir = temp.path().join("link-dir");
        symlink(&real_dir, &link_dir).unwrap();
        let via_link_dir = link_dir.join("prd.md");

        let (ok_link_dir, link_dir_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "prd",
                "resolve-decision",
                "OQ001",
                "--resolution",
                "Should fail before touching store.",
                "--prd",
                "symlink-parent-case",
                "--file",
                via_link_dir.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            !ok_link_dir,
            "symlinked parent dir on --file must fail closed: {link_dir_json}"
        );
        assert_eq!(link_dir_json["error"]["code"], "invalid_input");
        let (ok_check_missing, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "prd",
                "show",
                "--prd",
                "symlink-parent-case",
                "--json",
            ],
        );
        assert!(
            !ok_check_missing,
            "symlink-parent failure must not have created a PRD in the store"
        );
    }
}

fn generate_scale_prd_markdown(task_count: usize) -> String {
    let mut out = String::with_capacity(task_count * 260);
    out.push_str(
        "# Project: Scale Benchmark PRD\n\n\
         ## Summary\n\n\
         Deterministic 1,000-task scale regression PRD for batched storage.\n\n\
         ## Goals\n\n\
         - Plan 1,000 tasks in under 1,000 ms with replay equivalence.\n\n\
         ## Non-Goals\n\n\
         - No network calls.\n\n\
         ## Assumptions\n\n\
         ### A001: Batched writes preserve canonical hash chaining.\n\n\
         **Rationale:** Single buffered append and SQLite commit.\n\n\
         **Requirements:** R001\n\n\
         ## Requirements\n\n\
         - R001: Plan, score, review, and replay 1,000 tasks deterministically.\n\n\
         ## Acceptance Criteria\n\n\
         - All 1,000 tasks plan in under 1,000 ms.\n\n\
         ## Features\n\n\
         ### F001: Scale Planning\n\n\
         Bulk planning and scoring feature.\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n\n",
    );
    for idx in 1..=task_count {
        out.push_str(&format!("### T{idx:04}: Scale task {idx:04}\n\n"));
        out.push_str("**Feature:** F001\n");
        out.push_str("**Priority:** medium\n");
        out.push_str(&format!("**Likely files:** src/mod_{idx:04}.rs\n"));
        if idx > 1 {
            out.push_str(&format!("**Dependencies:** T{:04}\n", idx - 1));
        }
        out.push_str(&format!(
            "\nImplement deterministic unit {idx:04}.\n\n\
             **Acceptance criteria:**\n\n\
             - Unit {idx:04} passes verification cleanly.\n\n\
             **Verification:**\n\n\
             - `printf 'ok-{idx:04}'`\n\n"
        ));
    }
    out
}

#[test]
fn cli_tdd_batched_plan_score_review_tasks_1000_tasks_under_1000ms_and_replay_identical() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, init_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "init",
            "--name",
            "Scale 1000",
        ],
    );
    assert!(ok, "init failed: {init_json} / {err}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, generate_scale_prd_markdown(1_000)).unwrap();

    let (ok, parse_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok, "prd parse 1000 failed: {parse_json} / {err}");

    let (ok, rev_prd, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "prd", "review",
        ],
    );
    assert!(ok, "prd review failed: {rev_prd} / {err}");

    let (ok, app_prd, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "review",
            "--approve",
        ],
    );
    assert!(ok, "prd approve failed: {app_prd} / {err}");

    // 1. Timed 1,000-task `anvil-rs plan` MUST exit 0 in < 1,000 ms!
    let plan_start = Instant::now();
    let (ok, plan_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    let plan_elapsed = plan_start.elapsed();
    assert!(ok, "1000-task plan failed: {plan_json} / {err}");
    assert_eq!(plan_json["data"]["created_count"], 1_000);
    assert_eq!(plan_json["data"]["existing_count"], 0);
    assert!(
        plan_elapsed < Duration::from_millis(1_000),
        "1,000-task `anvil-rs plan` took {:?}, exceeding 1,000 ms SLO",
        plan_elapsed
    );

    // 2. Idempotent re-plan creates 0 new tasks and reports 1,000 existing.
    let (ok, replan_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(ok, "idempotent plan failed: {replan_json} / {err}");
    assert_eq!(replan_json["data"]["created_count"], 0);
    assert_eq!(replan_json["data"]["existing_count"], 1_000);

    // 3. `anvil-rs score` scores all 1,000 tasks in O(N log N).
    let (ok, score_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "score"],
    );
    assert!(ok, "1000-task score failed: {score_json} / {err}");
    assert_eq!(score_json["data"]["count"], 1_000);

    // 4. Batched `anvil-rs review tasks --ready` promotes all 1,000 tasks atomically.
    let (ok, review_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "review", "tasks", "--ready",
        ],
    );
    assert!(
        ok,
        "1000-task review tasks --ready failed: {review_json} / {err}"
    );
    assert_eq!(review_json["data"]["reviewed_count"], 1_000);
    assert_eq!(review_json["data"]["ready_count"], 1_000);

    // 5. Verify live canonical state_sha256 matches `anvil-rs replay --json` byte-for-byte.
    let store_before = anvil_store::Store::open(&state_dir).unwrap();
    let live_sha = store_before.canonical_snapshot().unwrap().state_sha256;
    drop(store_before);

    for suffix in ["", "-wal", "-shm"] {
        let p = state_dir.join(format!("state.db{suffix}"));
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    let (ok, replay_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "replay"],
    );
    assert!(ok, "1000-task replay failed: {replay_json} / {err}");
    assert_eq!(replay_json["data"]["state_sha256"], live_sha);
    assert_eq!(replay_json["data"]["events_replayed"], 3_004);
}

#[test]
fn cli_plan_requires_approved_matching_source_and_reports_the_shared_remedy() {
    let temp = rich_prd_checkout();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::write(repo.join("prd.md"), sample_prd_markdown("First")).unwrap();
    run_rich_prd(&temp, &["--json", "prd", "parse"]);
    let refused = |args: &[&str], expected: RefusalKind| {
        let (ok, response, _, stderr) =
            run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], args);
        assert!(!ok, "{args:?} unexpectedly succeeded: {response} {stderr}");
        assert_eq!(response["error"]["code"], expected.code());
        let remedy = response["error"]["next_command"].as_str().unwrap();
        assert_eq!(Some(remedy), expected.next_command());
        let args: Vec<_> = remedy
            .strip_prefix("anvil-rs ")
            .unwrap()
            .split_whitespace()
            .collect();
        run_rich_prd(&temp, &args);
        assert_eq!(
            run_rich_prd(&temp, &["--json", "list"]).0["tasks"],
            serde_json::json!([])
        );
    };
    refused(&["--json", "plan"], RefusalKind::PrdNotApproved);
    refused(
        &["--json", "plan", "--file", "missing.md"],
        RefusalKind::PrdNotApproved,
    );
    run_rich_prd(&temp, &["--json", "prd", "review"]);
    refused(&["--json", "plan"], RefusalKind::PrdNotApproved);
    let (approval, _) = run_rich_prd(&temp, &["--json", "prd", "review", "--approve"]);
    assert_eq!(approval["status"], "approved");
    fs::write(repo.join("other.md"), sample_prd_markdown("Changed")).unwrap();
    refused(
        &["--json", "plan", "--file", "other.md"],
        RefusalKind::StaleRevision,
    );
    let (plan, _) = run_rich_prd(&temp, &["--json", "plan"]);
    assert_eq!(plan["created_tasks"], serde_json::json!(["T001", "T002"]));
    let (repeated, _) = run_rich_prd(&temp, &["--json", "plan"]);
    assert_eq!(repeated["existing_tasks"], plan["created_tasks"]);
    assert_eq!(repeated["created_count"], 0);
}

#[test]
fn cli_tdd_batched_plan_and_supersede_fail_atomically_with_zero_partial_writes() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, init_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "init",
            "--name",
            "Atomic CLI",
        ],
    );
    assert!(ok, "init failed: {init_json} / {err}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    // 1. Plan an approved PRD, then revise the source to invalidate approval. Neither
    // task can be promoted until the new revision is reviewed and approved.
    let approve = |prd: &str| {
        for command in [&["prd", "review"][..], &["prd", "review", "--approve"]] {
            let mut args = vec!["--json", "--actor", "lead", "--prd", prd];
            args.extend_from_slice(command);
            let (ok, response, _, err) = run_cli_with_env(Some(&repo), &[("HOME", home)], &args);
            assert!(ok, "{args:?}: {response} / {err}");
        }
    };
    let ok_file = repo.join("ok.md");
    fs::write(&ok_file, sample_prd_markdown("Valid PRD")).unwrap();
    let (ok, parse_ok_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "parse",
            "--file",
            ok_file.to_str().unwrap(),
        ],
    );
    assert!(ok, "prd parse ok failed: {parse_ok_json} / {err}");
    approve("default");
    let (ok, plan_ok_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(ok, "plan ok failed: {plan_ok_json} / {err}");
    fs::write(&ok_file, sample_prd_markdown("Revised PRD")).unwrap();
    let (ok, revision, _, err) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home)],
        &["--json", "prd", "parse", "--file", "ok.md"],
    );
    assert!(ok, "revision failed: {revision} / {err}");
    assert_eq!(revision["data"]["status"], "draft");

    let store = anvil_store::Store::open(&state_dir).unwrap();
    let (ok_rev_unapproved, rev_unapproved_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "review", "tasks", "--ready",
        ],
    );
    assert!(
        !ok_rev_unapproved,
        "review tasks --ready on unapproved PRD must fail atomically: {rev_unapproved_json}"
    );
    for tid in ["T001", "T002"] {
        assert_eq!(
            store
                .get_task(&anvil_core::TaskId::new(tid).unwrap())
                .unwrap()
                .status,
            anvil_core::TaskStatus::Drafted,
            "failed review tasks --ready batch must leave {tid} in drafted"
        );
    }
    assert!(store.verify_head_parity().is_ok());

    // 2. Batch supersede with one nonexistent task ID fails atomically leaving T001 untouched.
    let (ok_bad_sup, bad_sup_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "supersede",
            "T001",
            "T999",
            "--reason",
            "Partial missing target",
        ],
    );
    assert!(
        !ok_bad_sup,
        "supersede with nonexistent task must fail: {bad_sup_json}"
    );
    assert_eq!(
        store
            .get_task(&anvil_core::TaskId::new("T001").unwrap())
            .unwrap()
            .status,
        anvil_core::TaskStatus::Drafted,
        "failed batch supersede must leave T001 untouched"
    );

    // 3. Mid-batch `plan` failure on a second named PRD: inject a SQLite fault on `wave2:T002`
    //    and verify `anvil-rs plan` fails non-zero, writes ZERO partial rows (`wave2:T001` rolled back),
    //    records `WriteFailedAfterLog`, and `anvil-rs replay` recovers cleanly.
    let wave2_file = repo.join("wave2.md");
    fs::write(&wave2_file, sample_prd_markdown("Wave 2 PRD")).unwrap();
    let (ok_w2_parse, w2_parse_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "--prd",
            "wave2",
            "prd",
            "parse",
            "--file",
            wave2_file.to_str().unwrap(),
        ],
    );
    assert!(ok_w2_parse, "wave2 parse failed: {w2_parse_json} / {err}");
    approve("wave2");

    let fault_conn = anvil_store::open_connection(&store.db_path(), false).unwrap();
    fault_conn
        .execute_batch(
            "CREATE TRIGGER fail_cli_plan_wave2_t002
             BEFORE INSERT ON tasks
             WHEN NEW.task_id = 'wave2:T002'
             BEGIN
                 SELECT RAISE(ABORT, 'injected cli plan mid-batch fault');
             END;",
        )
        .unwrap();
    drop(fault_conn);

    let (ok_w2_plan, w2_plan_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "--prd", "wave2", "plan",
        ],
    );
    assert!(
        !ok_w2_plan,
        "mid-batch SQLite failure during plan must exit non-zero: {w2_plan_json}"
    );
    assert!(
        store
            .list_tasks_for_prd(&anvil_core::PrdId::new("PRD-wave2").unwrap())
            .unwrap()
            .is_empty(),
        "failed plan batch must roll back wave2:T001 leaving zero partial rows in state.db"
    );
    assert!(
        store
            .read_audit_log()
            .unwrap()
            .iter()
            .any(|rec| rec.kind == anvil_store::AuditKind::WriteFailedAfterLog),
        "post-fsync plan failure must record WriteFailedAfterLog in audit.jsonl"
    );

    let (ok_replay, replay_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "replay"],
    );
    assert!(ok_replay, "replay recovery failed: {replay_json} / {err}");
    assert_eq!(
        store
            .list_tasks_for_prd(&anvil_core::PrdId::new("PRD-wave2").unwrap())
            .unwrap()
            .len(),
        2
    );
}

fn verified_project() -> (tempfile::TempDir, std::path::PathBuf) {
    let repo = claimed_project();
    let path = repo.path();
    let status = lease_command(path, "worker-a", &["status"], true);
    let state = Path::new(status["data"]["state_dir"].as_str().unwrap()).to_owned();
    let keys = lease_command(path, "verifier", &["keygen"], true);
    let public_key = keys["data"]["public_key"].as_str().unwrap();
    for name in ["trusted_verifiers.txt", "trusted_reviewers.txt"] {
        fs::write(state.join(name), format!("{public_key}\n")).unwrap();
    }
    lease_command(
        path,
        "worker-a",
        &["submit", "T001", "--cmd", "printf 'core-ok'"],
        true,
    );
    lease_command(path, "verifier", &["verify", "T001"], true);
    (repo, state)
}

#[cfg(unix)]
#[test]
fn cli_apply_export_failure_keeps_the_review_without_completing_the_task() {
    use std::os::unix::fs::PermissionsExt;

    let (repo, state) = verified_project();
    let proofs = state.join("proofs");
    let original = fs::metadata(&proofs).unwrap().permissions();
    fs::set_permissions(&proofs, fs::Permissions::from_mode(0o500)).unwrap();
    // Privileged test users may bypass directory permissions.
    if tempfile::tempfile_in(&proofs).is_ok() {
        fs::set_permissions(&proofs, original).unwrap();
        return;
    }
    let (ok, result, _, stderr) = run_cli_with_env(
        Some(repo.path()),
        &[("HOME", repo.path().to_str().unwrap())],
        &[
            "--json",
            "--actor",
            "human:reviewer",
            "apply",
            "T001",
            "--decision",
            "approved",
        ],
    );
    fs::set_permissions(&proofs, original).unwrap();
    assert!(!ok, "{result} / {stderr}");
    assert_eq!(result["error"]["code"], "io_error", "{result}");
    assert!(
        result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("was recorded")
    );
    let task = lease_command(repo.path(), "human:reviewer", &["show", "T001"], true);
    assert_eq!(task["data"]["status"], "accepted");
    assert_eq!(task["data"]["active_claim_id"], "CLM-A");
    assert_eq!(proofs.read_dir().unwrap().count(), 1);
    lease_command(
        repo.path(),
        "human:reviewer",
        &["proof", "export", "T001"],
        true,
    );
    assert_eq!(proofs.read_dir().unwrap().count(), 2);
}

#[test]
fn cli_apply_exports_the_signed_decision_even_without_completion() {
    for (decision, status) in [("approved", "accepted"), ("rejected", "rejected")] {
        let (repo, _) = verified_project();
        let mut args = vec!["apply", "T001", "--decision", decision];
        if decision == "approved" {
            args.push("--no-complete");
        } else {
            args.extend(["--rationale", "Needs another test"]);
        }
        let result = lease_command(repo.path(), "human:reviewer", &args, true);
        let applied = &result["data"];
        assert_eq!(applied["task_status"], status);
        assert!(applied["completion_event_id"].is_null());
        let proof = fs::read(applied["proof_path"].as_str().unwrap()).unwrap();
        let signed: Value = serde_json::from_slice(&proof).unwrap();
        assert_eq!(signed["id"], applied["acceptance_proof_id"]);
        assert_eq!(signed["decision"], decision);
        assert!(!signed["signature"].as_str().unwrap().is_empty());
    }
}

#[test]
fn cli_tdd_proof_auto_export_0600_batch_apply_and_deterministic_export_regeneration() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let v_keys = temp.path().join("v-keys");
    let r_keys = temp.path().join("r-keys");
    let rogue_keys = temp.path().join("rogue-keys");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // 1. Keygen + trust lists
    let (ok, vk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["keygen", "--keys-dir", v_keys.to_str().unwrap(), "--json"],
    );
    assert!(ok, "v keygen failed: {vk}");
    let (ok, rk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["keygen", "--keys-dir", r_keys.to_str().unwrap(), "--json"],
    );
    assert!(ok, "r keygen failed: {rk}");
    let (ok, gk, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "keygen",
            "--keys-dir",
            rogue_keys.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ok, "rogue keygen failed: {gk}");

    let v_trust = temp.path().join("v_trust.txt");
    let r_trust = temp.path().join("r_trust.txt");
    let rogue_trust = temp.path().join("rogue_trust.txt");
    fs::write(
        &v_trust,
        format!("{}\n", vk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();
    fs::write(
        &r_trust,
        format!("{}\n", rk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();
    fs::write(
        &rogue_trust,
        format!("{}\n", gk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();

    // 2. Init + create & approve default PRD (`T001`, `T002`) + named PRD (`feature-x:T001`)
    let (ok, init_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "init",
            "--name",
            "Proof Auto Export",
        ],
    );
    assert!(ok, "init failed: {init_json} / {err}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, sample_prd_markdown("Default PRD")).unwrap();
    let fx_file = repo.join("fx.md");
    let fx_md = sample_prd_markdown("Feature X")
        .replace("src/core.rs", "src/fx_core.rs")
        .replace("src/cli.rs", "src/fx_cli.rs");
    fs::write(&fx_file, fx_md).unwrap();

    for (prd_arg, file_path) in [("default", &prd_file), ("feature-x", &fx_file)] {
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "lead",
                "--prd",
                prd_arg,
                "prd",
                "parse",
                "--file",
                file_path.to_str().unwrap(),
            ],
        );
        assert!(ok, "parse {prd_arg} failed: {j} / {e}");
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "--prd", prd_arg, "prd", "review",
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "lead",
                "--prd",
                prd_arg,
                "prd",
                "review",
                "--approve",
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "--prd", prd_arg, "plan",
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "--prd", prd_arg, "review", "tasks",
                "--ready",
            ],
        );
        assert!(ok);
    }

    // Helper closure to claim -> progress -> submit -> verify a task and assert auto-exported 0600 proof
    let verify_task = |tid: &str, cmd_str: &str, file_touched: &str| -> (String, String) {
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "agent:worker",
                "claim",
                tid,
            ],
        );
        assert!(ok, "claim {tid} failed: {j} / {e}");
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "agent:worker",
                "progress",
                tid,
                "--phase",
                "impl",
                "--summary",
                "implemented",
                "--file",
                file_touched,
            ],
        );
        assert!(ok, "progress {tid} failed: {j} / {e}");
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "agent:worker",
                "submit",
                tid,
                "--cmd",
                cmd_str,
            ],
        );
        assert!(ok, "submit {tid} failed: {j} / {e}");
        let (ok, vj, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "verify",
                tid,
                "--verifier",
                "agent:verifier",
                "--keys-dir",
                v_keys.to_str().unwrap(),
                "--trust-list",
                v_trust.to_str().unwrap(),
            ],
        );
        assert!(ok, "verify {tid} failed: {vj} / {e}");
        let ev_id = vj["data"]["event_id"].as_str().unwrap().to_owned();
        let p_path = vj["data"]["proof_path"].as_str().unwrap().to_owned();
        assert!(
            Path::new(&p_path).is_file(),
            "auto-exported verified proof must exist at {p_path}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&p_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "exported proof {p_path} must be 0600");
        }
        let (ok_pv, pvj, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "proof",
                "verify",
                &p_path,
                "--trust-list",
                v_trust.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            ok_pv,
            "proof verify on auto-exported VerifiedProof failed: {pvj} / {e}"
        );
        assert_eq!(pvj["data"]["verified"], true);
        assert_eq!(pvj["data"]["proof_type"], "verified_proof");
        (ev_id, p_path)
    };

    // 3. Single-task verify + apply on `default:T001` (resolving cleanly to `T001`)
    let (t1_ver_ev, t1_ver_path) = verify_task("default:T001", "printf 'core-ok'", "src/core.rs");
    assert!(
        t1_ver_path.ends_with(&format!("proofs/T001-{t1_ver_ev}.json")),
        "unexpected verified proof path: {t1_ver_path}"
    );

    let (ok, a1j, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "apply",
            "default:T001",
            "--decision",
            "approved",
            "--reviewer",
            "human:reviewer",
            "--keys-dir",
            r_keys.to_str().unwrap(),
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust.to_str().unwrap(),
        ],
    );
    assert!(ok, "apply T001 failed: {a1j} / {e}");
    let t1_acc_ev = a1j["data"]["review_event_id"].as_str().unwrap().to_owned();
    let t1_acc_path = a1j["data"]["proof_path"].as_str().unwrap().to_owned();
    assert!(
        t1_acc_path.ends_with(&format!("proofs/T001-{t1_acc_ev}.json")),
        "unexpected acceptance proof path: {t1_acc_path}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&t1_acc_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Immediate offline `proof verify` succeeds on auto-exported AcceptanceProof, fails on tamper/rogue trust
    let (ok_pv, pvj, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "proof",
            "verify",
            &t1_acc_path,
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ok_pv, "proof verify on AcceptanceProof failed: {pvj} / {e}");
    assert_eq!(pvj["data"]["verified"], true);
    assert_eq!(pvj["data"]["proof_type"], "acceptance_proof");

    let (ok_rogue, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "proof",
            "verify",
            &t1_acc_path,
            "--trust-list",
            rogue_trust.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!ok_rogue, "untrusted trust-list must fail proof verify");

    let tampered_file = temp.path().join("tampered.json");
    let mut tampered_val: Value =
        serde_json::from_str(&fs::read_to_string(&t1_acc_path).unwrap()).unwrap();
    tampered_val["rationale"] = Value::String("tampered".to_owned());
    fs::write(
        &tampered_file,
        serde_json::to_string(&tampered_val).unwrap(),
    )
    .unwrap();
    let (ok_tamper, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "proof",
            "verify",
            tampered_file.to_str().unwrap(),
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!ok_tamper, "tampered proof JSON must fail proof verify");

    // 4. Multi-task batch `apply` across `default:T002` and qualified `feature-x:T001` emits `proof_paths`
    let (_t2_ver_ev, _t2_ver_path) = verify_task("default:T002", "printf 'cli-ok'", "src/cli.rs");
    let (_fx_ver_ev, fx_ver_path) =
        verify_task("feature-x:T001", "printf 'core-ok'", "src/fx_core.rs");
    assert!(
        Path::new(&fx_ver_path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("feature-x-T001-"),
        "qualified task proof filename must replace ':' with '-': {fx_ver_path}"
    );

    let (ok_batch, batch_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "apply",
            "default:T002",
            "feature-x:T001",
            "--decision",
            "approved",
            "--reviewer",
            "human:reviewer",
            "--keys-dir",
            r_keys.to_str().unwrap(),
            "--trust-list",
            r_trust.to_str().unwrap(),
            "--verifier-trust-list",
            v_trust.to_str().unwrap(),
        ],
    );
    assert!(ok_batch, "batch apply failed: {batch_json} / {e}");
    let batch_proof_paths = batch_json["data"]["proof_paths"].as_array().unwrap();
    assert_eq!(batch_proof_paths.len(), 2);
    for path_val in batch_proof_paths {
        let p = path_val.as_str().unwrap();
        assert!(Path::new(p).is_file(), "batch proof_path must exist: {p}");
        let (ok_bpv, bpvj, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "proof",
                "verify",
                p,
                "--trust-list",
                r_trust.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(ok_bpv, "batch exported proof verify failed: {bpvj} / {e}");
    }

    // 5. Capture exact bytes of all 6 auto-exported proof files, delete `<state_dir>/proofs/`,
    //    and verify deterministic byte-identical regeneration via `proof export <TASK_ID>` and `--all`!
    let proofs_dir = state_dir.join("proofs");
    let mut original_files: std::collections::BTreeMap<String, Vec<u8>> =
        std::collections::BTreeMap::new();
    for entry in fs::read_dir(&proofs_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_str().unwrap().to_owned();
        original_files.insert(name, fs::read(entry.path()).unwrap());
    }
    assert_eq!(
        original_files.len(),
        6,
        "expected 3 VerifiedProof + 3 AcceptanceProof files, got {:?}",
        original_files.keys().collect::<Vec<_>>()
    );

    fs::remove_dir_all(&proofs_dir).unwrap();
    assert!(!proofs_dir.exists());

    // Single-task export (`T001 --prd default`) regenerates T001's 2 proofs byte-identically
    let (ok_exp1, exp1_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--prd", "default", "proof", "export", "T001",
        ],
    );
    assert!(ok_exp1, "proof export T001 failed: {exp1_json} / {e}");
    assert_eq!(exp1_json["data"]["exported_count"], 2);
    for p_val in exp1_json["data"]["proof_paths"].as_array().unwrap() {
        let p = Path::new(p_val.as_str().unwrap());
        let name = p.file_name().unwrap().to_str().unwrap();
        assert_eq!(
            fs::read(p).unwrap(),
            original_files[name],
            "re-exported proof {name} must be byte-identical to auto-exported original"
        );
    }

    // Full `--all` export regenerates all 6 proofs byte-identically
    fs::remove_dir_all(&proofs_dir).unwrap();
    let (ok_exp_all, exp_all_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "proof", "export", "--all"],
    );
    assert!(
        ok_exp_all,
        "proof export --all failed: {exp_all_json} / {e}"
    );
    assert_eq!(exp_all_json["data"]["exported_count"], 6);
    let mut regenerated_files: std::collections::BTreeMap<String, Vec<u8>> =
        std::collections::BTreeMap::new();
    for entry in fs::read_dir(&proofs_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_str().unwrap().to_owned();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(entry.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        regenerated_files.insert(name, fs::read(entry.path()).unwrap());
    }
    assert_eq!(regenerated_files, original_files);

    // Scoped `--all --prd feature-x --out-dir <custom_dir>` exports strictly feature-x's 2 proofs
    let custom_out = temp.path().join("custom-export").join("nested");
    let (ok_custom, custom_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "feature-x",
            "proof",
            "export",
            "--all",
            "--out-dir",
            custom_out.to_str().unwrap(),
        ],
    );
    assert!(
        ok_custom,
        "custom --out-dir export failed: {custom_json} / {e}"
    );
    assert_eq!(custom_json["data"]["exported_count"], 2);
    for p_val in custom_json["data"]["proof_paths"].as_array().unwrap() {
        let p = Path::new(p_val.as_str().unwrap());
        assert!(p.starts_with(&custom_out));
        let name = p.file_name().unwrap().to_str().unwrap();
        assert_eq!(fs::read(p).unwrap(), original_files[name]);
    }

    // 6. Verify `describe --json` publishes `proof export`
    let (ok_desc, desc_json, _, e) = run_cli_with_env(None, &[("HOME", home)], &["describe"]);
    assert!(ok_desc, "describe failed: {desc_json} / {e}");
    let cmds = desc_json["data"]["commands"].as_array().unwrap();
    assert!(
        cmds.iter().any(|c| c["path"] == "proof export"),
        "describe --json must list 'proof export'"
    );
}

#[test]
fn cli_tdd_proof_export_and_auto_export_refuse_symlinks_and_invalid_inputs_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let keys = temp.path().join("keys");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, kj, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["keygen", "--keys-dir", keys.to_str().unwrap(), "--json"],
    );
    assert!(ok);
    let trust = temp.path().join("trust.txt");
    fs::write(
        &trust,
        format!("{}\n", kj["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();

    let (ok, init_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "init",
            "--name",
            "Proof Guards",
        ],
    );
    assert!(ok);
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, sample_prd_markdown("Guard PRD")).unwrap();
    for args in [
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
        vec![
            "--cwd", repo_s, "--json", "--actor", "lead", "prd", "review",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "review",
            "--approve",
        ],
        vec!["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
        vec![
            "--cwd", repo_s, "--json", "--actor", "lead", "review", "tasks", "--ready",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "agent:worker",
            "claim",
            "T001",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "agent:worker",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "done",
            "--file",
            "src/core.rs",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "agent:worker",
            "submit",
            "T001",
            "--cmd",
            "printf 'core-ok'",
        ],
    ] {
        let (ok, j, _, e) = run_cli_with_env(None, &[("HOME", home)], &args);
        assert!(ok, "setup {args:?} failed: {j} / {e}");
    }

    // Input validation guards
    let (ok_none, none_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "proof", "export"],
    );
    assert!(
        !ok_none,
        "proof export with neither TASK_ID nor --all must fail"
    );
    assert_eq!(none_json["error"]["code"], "invalid_input");

    let (ok_both, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "proof", "export", "T001", "--all",
        ],
    );
    assert!(
        !ok_both,
        "proof export with both TASK_ID and --all must fail"
    );

    let (ok_missing, missing_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "proof", "export", "T999"],
    );
    assert!(!ok_missing, "proof export for unknown task must fail");
    assert_eq!(missing_json["error"]["code"], "not_found");

    let (ok_dotdot, dotdot_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "proof",
            "export",
            "--all",
            "--out-dir",
            "../escape",
        ],
    );
    assert!(!ok_dotdot, "--out-dir with '..' must fail closed");
    assert_eq!(dotdot_json["error"]["code"], "invalid_input");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_dir = temp.path().join("outside-target");
        let outside_nested = outside_dir.join("existing-nested");
        fs::create_dir_all(&outside_nested).unwrap();

        // 1. Symlinked `<state_dir>/proofs` blocks `verify` BEFORE mutating store or writing outside!
        let proofs_dir = state_dir.join("proofs");
        symlink(&outside_dir, &proofs_dir).unwrap();

        let (ok_ver_sym, ver_sym_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "verify",
                "T001",
                "--verifier",
                "agent:verifier",
                "--keys-dir",
                keys.to_str().unwrap(),
                "--trust-list",
                trust.to_str().unwrap(),
            ],
        );
        assert!(
            !ok_ver_sym,
            "verify with symlinked <state_dir>/proofs must fail closed: {ver_sym_json}"
        );
        assert_eq!(ver_sym_json["error"]["code"], "invalid_input");
        assert!(
            fs::read_dir(&outside_dir)
                .unwrap()
                .filter_map(Result::ok)
                .all(|e| e.file_name() == "existing-nested"),
            "symlinked proofs dir must write zero files outside state_dir"
        );

        // Remove symlink -> verify succeeds and auto-exports cleanly
        fs::remove_file(&proofs_dir).unwrap();
        let (ok_ver, ver_json, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "verify",
                "T001",
                "--verifier",
                "agent:verifier",
                "--keys-dir",
                keys.to_str().unwrap(),
                "--trust-list",
                trust.to_str().unwrap(),
            ],
        );
        assert!(ok_ver, "clean verify failed: {ver_json} / {e}");
        let ver_proof_path =
            Path::new(ver_json["data"]["proof_path"].as_str().unwrap()).to_path_buf();
        let ver_filename = ver_proof_path.file_name().unwrap().to_os_string();

        // 2. Replace `<state_dir>/proofs` with symlink again -> `apply` AND `proof export` fail closed!
        fs::remove_dir_all(&proofs_dir).unwrap();
        symlink(&outside_dir, &proofs_dir).unwrap();

        let (ok_app_sym, app_sym_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "apply",
                "T001",
                "--decision",
                "approved",
                "--reviewer",
                "human:reviewer",
                "--keys-dir",
                keys.to_str().unwrap(),
                "--trust-list",
                trust.to_str().unwrap(),
                "--verifier-trust-list",
                trust.to_str().unwrap(),
            ],
        );
        assert!(
            !ok_app_sym,
            "apply with symlinked <state_dir>/proofs must fail closed: {app_sym_json}"
        );
        assert_eq!(app_sym_json["error"]["code"], "invalid_input");
        // Task must still be in `needs_review` (fail-closed BEFORE mutating store!)
        let store = anvil_store::Store::open(&state_dir).unwrap();
        assert_eq!(
            store
                .get_task(&anvil_core::TaskId::new("T001").unwrap())
                .unwrap()
                .status,
            anvil_core::TaskStatus::NeedsReview
        );

        let (ok_exp_sym, exp_sym_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "proof", "export", "--all"],
        );
        assert!(
            !ok_exp_sym,
            "proof export with symlinked <state_dir>/proofs must fail closed: {exp_sym_json}"
        );
        assert_eq!(exp_sym_json["error"]["code"], "invalid_input");

        // 3. Real `<state_dir>/proofs` with a pre-planted target file symlink fails closed!
        fs::remove_file(&proofs_dir).unwrap();
        fs::create_dir(&proofs_dir).unwrap();
        let victim_file = outside_dir.join("victim.json");
        symlink(&victim_file, proofs_dir.join(&ver_filename)).unwrap();
        let (ok_file_sym, file_sym_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "proof", "export", "T001"],
        );
        assert!(
            !ok_file_sym,
            "proof export onto symlinked target file must fail closed: {file_sym_json}"
        );
        assert!(!victim_file.exists());

        // 4. Explicit `--out-dir` pointing to a symlink OR through a symlinked ancestor fails closed!
        let link_out = temp.path().join("link-out");
        symlink(&outside_dir, &link_out).unwrap();
        for bad_out in [
            link_out.clone(),
            link_out.join("existing-nested"),
            link_out.join("new-child"),
        ] {
            let (ok_out_sym, out_sym_json, _, _) = run_cli_with_env(
                None,
                &[("HOME", home)],
                &[
                    "--cwd",
                    repo_s,
                    "--json",
                    "proof",
                    "export",
                    "--all",
                    "--out-dir",
                    bad_out.to_str().unwrap(),
                ],
            );
            assert!(
                !ok_out_sym,
                "--out-dir {} traversing symlink must fail closed: {out_sym_json}",
                bad_out.display()
            );
            assert_eq!(out_sym_json["error"]["code"], "invalid_input");
        }
        assert!(fs::read_dir(&outside_nested).unwrap().next().is_none());
        assert!(!outside_dir.join("new-child").exists());
    }
}

#[test]
fn cli_tdd_graph_json_mermaid_text_cross_prd_done_resolution_and_readonly_lock_free() {
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let repo_dir = temp.path().join("graph-repo");
    let uninit_dir = temp.path().join("uninit-repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&uninit_dir).unwrap();

    let home = home_dir.to_str().unwrap();
    let repo_s = repo_dir.to_str().unwrap();
    let uninit_s = uninit_dir.to_str().unwrap();

    // 0. `describe --json` automatically advertises top-level `graph` and `conflicts`.
    let (ok_desc, desc_json, _, err_desc) =
        run_cli_with_env(None, &[("HOME", home)], &["describe", "--json"]);
    assert!(ok_desc, "describe failed: {desc_json} / {err_desc}");
    let cmds = desc_json["data"]["commands"].as_array().unwrap();
    let graph_cmd = cmds
        .iter()
        .find(|c| c["path"].as_str() == Some("graph"))
        .expect("describe must advertise top-level `graph` command");
    assert!(
        graph_cmd["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["long"].as_str() == Some("format")),
        "graph command must advertise --format flag: {graph_cmd}"
    );
    let conflicts_cmd = cmds
        .iter()
        .find(|c| c["path"].as_str() == Some("conflicts"))
        .expect("describe must advertise top-level `conflicts` command");
    assert!(
        conflicts_cmd["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["long"].as_str() == Some("task")),
        "conflicts command must advertise --task flag: {conflicts_cmd}"
    );

    // 1. Uninitialized workspace fails closed without creating any files.
    let (ok_uninit, uninit_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", uninit_s, "--json", "graph"],
    );
    assert!(!ok_uninit, "graph on uninitialized repo must fail closed");
    assert_eq!(uninit_json["error"]["code"], "not_initialized");
    assert!(
        !uninit_dir.join(".anvil").exists(),
        "read-only graph must not create local .anvil"
    );

    // 2. Initialize project and verify empty graph output across formats.
    let (ok_init, init_json, _, err_init) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "init", "--name", "Graph Demo"],
    );
    assert!(ok_init, "init failed: {init_json} / {err_init}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    let (ok_empty_m, _, empty_mermaid, err_em) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "graph", "--format", "mermaid"],
    );
    assert!(ok_empty_m, "empty mermaid graph failed: {err_em}");
    assert!(
        empty_mermaid.starts_with("graph LR\n"),
        "expected valid Mermaid header on empty graph: {empty_mermaid}"
    );
    assert!(
        empty_mermaid.contains("%% no tasks in scope"),
        "expected safe Mermaid placeholder comment on empty graph: {empty_mermaid}"
    );

    // 3. Create & approve default PRD plus two named PRDs (`feature-x` and `feature_x`)
    //    to verify cross-PRD dependencies, collision-free Mermaid node IDs, and title escaping.
    for (prd_name, prd_title) in [
        ("default", "Default Core"),
        ("feature-x", "Feature X Dash"),
        ("feature_x", "Feature X Underscore"),
    ] {
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "prd", "create", "--prd", prd_name,
                "--title", prd_title,
            ],
        );
        assert!(ok, "create {prd_name} failed: {j} / {e}");
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "prd", "review", "--prd", prd_name,
            ],
        );
        assert!(ok, "review {prd_name} failed: {j} / {e}");
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "lead",
                "prd",
                "review",
                "--prd",
                prd_name,
                "--approve",
            ],
        );
        assert!(ok, "approve {prd_name} failed: {j} / {e}");
    }

    // Create default T001 (root) and T002 (depends on T001; title tests Mermaid HTML/syntax escaping).
    for args in [
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--prd",
            "default",
            "--id",
            "T001",
            "--title",
            "Foundation schema",
            "--acceptance-criterion",
            "Schema compiles",
            "--verify-cmd",
            "echo ok",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--prd",
            "default",
            "--id",
            "T002",
            "--title",
            "Handle \"quotes\" <script>alert(1)</script> [brackets]; click evil",
            "--acceptance-criterion",
            "Escapes cleanly",
            "--verify-cmd",
            "echo ok",
            "--depends-on",
            "T001",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--prd",
            "feature-x",
            "--id",
            "feature-x:T001",
            "--title",
            "Cross-PRD dependent task",
            "--acceptance-criterion",
            "Cross-PRD dep resolves",
            "--verify-cmd",
            "echo ok",
            "--depends-on",
            "T001",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--prd",
            "feature-x",
            "--id",
            "feature-x:T002",
            "--title",
            "Downstream feature task",
            "--acceptance-criterion",
            "Waits for feature-x:T001",
            "--verify-cmd",
            "echo ok",
            "--depends-on",
            "feature-x:T001",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--prd",
            "feature_x",
            "--id",
            "feature_x:T001",
            "--title",
            "Distinct underscore PRD task",
            "--acceptance-criterion",
            "Node ID must not collide with feature-x:T001",
            "--verify-cmd",
            "echo ok",
        ],
    ] {
        let (ok, j, _, e) = run_cli_with_env(None, &[("HOME", home)], &args);
        assert!(ok, "task create {args:?} failed: {j} / {e}");
    }

    // Promote all tasks to `ready` (passing explicit `--prd` to disambiguate bare `T001`/`T002`).
    for (prd_name, tid) in [
        ("default", "T001"),
        ("default", "T002"),
        ("feature-x", "feature-x:T001"),
        ("feature-x", "feature-x:T002"),
        ("feature_x", "feature_x:T001"),
    ] {
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--prd", prd_name, "--json", "--actor", "lead", "task", "review",
                tid,
            ],
        );
        assert!(ok, "review {tid} failed: {j} / {e}");
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--prd", prd_name, "--json", "--actor", "lead", "task", "ready",
                tid,
            ],
        );
        assert!(ok, "ready {tid} failed: {j} / {e}");
    }

    // 4. `anvil-rs graph --format json` (WITHOUT global `--json`!) emits valid JSON envelope directly.
    let (ok_fmt_json, fmt_json, fmt_stdout, err_fmt) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "graph", "--format", "json"],
    );
    assert!(
        ok_fmt_json,
        "graph --format json failed: {fmt_stdout} / {err_fmt}"
    );
    assert_eq!(fmt_json["ok"], true);
    assert_eq!(fmt_json["command"], "graph");
    assert_eq!(fmt_json["data"]["node_count"], 5);
    assert_eq!(fmt_json["data"]["edge_count"], 3);
    assert_eq!(fmt_json["data"]["has_cycle"], false);
    assert!(fmt_json["data"]["cycle"].is_null());

    // `graph --json` and `graph --format json --json` emit identical canonical envelopes (no double-wrap!).
    let (ok_gjson, gjson, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "graph"],
    );
    assert!(ok_gjson);
    assert_eq!(gjson, fmt_json);
    let (ok_both, both_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "graph", "--format", "json"],
    );
    assert!(ok_both);
    assert_eq!(both_json, fmt_json);

    // 5. `anvil-rs graph --prd feature-x --json` resolves cross-PRD dep `T001` as NOT satisfied yet.
    let (ok_prd, prd_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--prd", "feature-x", "--json", "graph"],
    );
    assert!(ok_prd, "graph --prd feature-x failed: {prd_json}");
    assert_eq!(prd_json["data"]["node_count"], 2);
    assert_eq!(prd_json["data"]["edge_count"], 2);
    let fx_nodes = prd_json["data"]["nodes"].as_array().unwrap();
    let fx1 = fx_nodes
        .iter()
        .find(|n| n["task_id"].as_str() == Some("feature-x:T001"))
        .unwrap();
    assert_eq!(fx1["dependencies_satisfied"], false);
    assert_eq!(fx1["unsatisfied_dependencies"], serde_json::json!(["T001"]));
    assert_eq!(prd_json["data"]["ready_to_claim"], serde_json::json!([]));

    // 6. `anvil-rs graph --format mermaid` emits valid escaped Mermaid with collision-free node IDs.
    let (ok_m, _, mermaid_out, err_m) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "graph", "--format", "mermaid"],
    );
    assert!(ok_m, "graph --format mermaid failed: {err_m}");
    assert!(mermaid_out.starts_with("graph LR\n"));
    assert!(mermaid_out.contains(" --> "));
    assert!(mermaid_out.contains("classDef ready "));
    assert!(
        !mermaid_out.contains("<script>"),
        "Mermaid output MUST escape raw HTML tags: {mermaid_out}"
    );
    assert!(
        mermaid_out.contains("&lt;script&gt;") && mermaid_out.contains("&quot;quotes&quot;"),
        "expected escaped HTML/quotes in Mermaid output: {mermaid_out}"
    );
    assert!(
        mermaid_out.contains("&#91;brackets&#93;&#59; click evil"),
        "Mermaid output MUST escape brackets and semicolons in task titles: {mermaid_out}"
    );
    // Node IDs for `feature-x:T001` and `feature_x:T001` must be distinct (collision-free!).
    let node_ids: Vec<&str> = mermaid_out
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            trimmed.split_once("[\"").map(|(id, _)| id)
        })
        .collect();
    let unique_ids: std::collections::BTreeSet<&str> = node_ids.iter().copied().collect();
    assert_eq!(
        node_ids.len(),
        unique_ids.len(),
        "Mermaid node IDs collided: {node_ids:?}\n{mermaid_out}"
    );
    assert_eq!(node_ids.len(), 5);

    // Scoped `--prd feature-x --format mermaid --json` includes external dependency node `T001` in diagram.
    let (ok_pm, pm_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "feature-x",
            "--json",
            "graph",
            "--format",
            "mermaid",
        ],
    );
    assert!(
        ok_pm,
        "graph --prd --format mermaid --json failed: {pm_json}"
    );
    let diagram = pm_json["data"]["diagram"].as_str().unwrap();
    assert!(diagram.starts_with("graph LR\n"));
    assert!(
        diagram.contains("T001") && diagram.contains("feature-x:T001") && diagram.contains(" --> "),
        "scoped mermaid diagram must render external cross-PRD dep edge: {diagram}"
    );

    // 7. Human-readable default text format succeeds and summarizes nodes/edges/ready tasks.
    let (ok_txt, _, txt_out, err_txt) =
        run_cli_with_env(None, &[("HOME", home)], &["--cwd", repo_s, "graph"]);
    assert!(ok_txt, "graph text failed: {err_txt}");
    assert!(txt_out.contains("5 node(s)") && txt_out.contains("3 edge(s)"));
    assert!(txt_out.contains("T001"));

    // 8. Complete `T001` (`claim -> progress -> submit -> verify -> apply`) so it reaches `done`.
    let keys_dir = temp.path().join("keys");
    let (ok_kg, kg_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "keygen",
            "--keys-dir",
            keys_dir.to_str().unwrap(),
        ],
    );
    assert!(ok_kg, "keygen failed: {kg_json}");
    let trust_path = temp.path().join("trust.txt");
    fs::write(
        &trust_path,
        format!("{}\n", kg_json["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();

    let (ok, j, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--prd", "default", "--json", "--actor", "worker", "claim", "T001",
        ],
    );
    assert!(ok, "claim T001 failed: {j}");
    let (ok, j, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "--actor",
            "worker",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "done",
            "--file",
            "src/schema.rs",
        ],
    );
    assert!(ok, "progress T001 failed: {j}");
    let (ok, j, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--prd", "default", "--json", "--actor", "worker", "submit", "T001",
            "--cmd", "echo ok",
        ],
    );
    assert!(ok, "submit T001 failed: {j}");
    let (ok, j, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "verify",
            "T001",
            "--verifier",
            "agent:verifier",
            "--keys-dir",
            keys_dir.to_str().unwrap(),
            "--trust-list",
            trust_path.to_str().unwrap(),
        ],
    );
    assert!(ok, "verify T001 failed: {j}");
    let (ok, j, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "apply",
            "T001",
            "--decision",
            "approved",
            "--reviewer",
            "human:reviewer",
            "--keys-dir",
            keys_dir.to_str().unwrap(),
            "--trust-list",
            trust_path.to_str().unwrap(),
            "--verifier-trust-list",
            trust_path.to_str().unwrap(),
        ],
    );
    assert!(ok, "apply T001 failed: {j}");

    // 9. Cross-PRD `Done` resolution: `feature-x:T001` MUST now report `dependencies_satisfied: true`!
    let (ok_prd2, prd2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--prd", "feature-x", "--json", "graph"],
    );
    assert!(
        ok_prd2,
        "graph --prd feature-x after done failed: {prd2_json}"
    );
    let fx_nodes2 = prd2_json["data"]["nodes"].as_array().unwrap();
    let fx1_after = fx_nodes2
        .iter()
        .find(|n| n["task_id"].as_str() == Some("feature-x:T001"))
        .unwrap();
    assert_eq!(fx1_after["dependencies_satisfied"], true);
    assert_eq!(fx1_after["unsatisfied_dependencies"], serde_json::json!([]));
    assert_eq!(
        prd2_json["data"]["ready_to_claim"],
        serde_json::json!(["feature-x:T001"])
    );

    // 10. Process-level read-only proof: hold exclusive `state.lock` while invoking `graph`.
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(state_dir.join("state.lock"))
        .unwrap();
    lock_file.lock().unwrap();

    for graph_args in [
        vec!["--cwd", repo_s, "--json", "graph"],
        vec!["--cwd", repo_s, "graph", "--format", "json"],
        vec!["--cwd", repo_s, "graph", "--format", "mermaid"],
        vec!["--cwd", repo_s, "--prd", "feature-x", "--json", "graph"],
    ] {
        let (ok_ro, _, out_ro, err_ro) = run_cli_with_env(None, &[("HOME", home)], &graph_args);
        assert!(
            ok_ro,
            "read-only graph {graph_args:?} MUST succeed while state.lock is exclusively held: {out_ro} / {err_ro}"
        );
    }
    drop(lock_file);
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before,
        "read-only graph must not modify events.jsonl"
    );

    // 11. Invalid `--prd` fails closed.
    let (ok_bad_prd, bad_prd_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--prd", "../../etc", "--json", "graph"],
    );
    assert!(!ok_bad_prd);
    assert_eq!(bad_prd_json["error"]["code"], "core_error");
}

#[test]
fn cli_tdd_conflicts_active_locks_planned_cross_prd_overlaps_and_readonly_lock_free() {
    assert_lock_free_conflicts("src/shared.py");
    assert_lock_free_conflicts("src/shared");
}

fn assert_lock_free_conflicts(reserved: &str) {
    let requested = if reserved == "src/shared" {
        "src/shared/module.py"
    } else {
        reserved
    };
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let repo_dir = temp.path().join("conflicts-repo");
    let uninit_dir = temp.path().join("uninit-conflicts");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&uninit_dir).unwrap();

    let home = home_dir.to_str().unwrap();
    let repo_s = repo_dir.to_str().unwrap();
    let uninit_s = uninit_dir.to_str().unwrap();

    // 0. Uninitialized directory fails closed without creating files.
    let (ok_u, u_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", uninit_s, "--json", "conflicts"],
    );
    assert!(!ok_u);
    assert_eq!(u_json["error"]["code"], "not_initialized");
    assert!(!uninit_dir.join(".anvil").exists());

    // 1. Initialize workspace, create & approve `default` and `v2` PRDs.
    let (ok_init, init_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "init",
            "--name",
            "Conflicts Demo",
        ],
    );
    assert!(ok_init, "init failed: {init_json} / {e}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    for (prd_id, title) in [("default", "Default PRD"), ("v2", "V2 PRD")] {
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "prd", "create", "--prd", prd_id,
                "--title", title,
            ],
        );
        assert!(ok, "create {prd_id} failed: {j} / {e}");
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "prd", "review", "--prd", prd_id,
            ],
        );
        assert!(ok, "review {prd_id} failed: {j} / {e}");
        let (ok, j, _, e) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "lead",
                "prd",
                "review",
                "--prd",
                prd_id,
                "--approve",
            ],
        );
        assert!(ok, "approve {prd_id} failed: {j} / {e}");
    }

    // Create overlapping tasks across `default` and `v2` (both likely_files and conflict_groups).
    for args in [
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--prd",
            "default",
            "--id",
            "T001",
            "--title",
            "Edit shared module in default",
            "--acceptance-criterion",
            "Works",
            "--verify-cmd",
            "echo ok",
            "--conflict-file",
            reserved,
            "--conflict-file",
            "src/default_only.py",
            "--conflict-group",
            "cg-auth",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--prd",
            "v2",
            "--id",
            "v2:T001",
            "--title",
            "Edit shared module in v2",
            "--acceptance-criterion",
            "Works",
            "--verify-cmd",
            "echo ok",
            "--conflict-file",
            requested,
            "--conflict-group",
            "cg-auth",
        ],
        vec![
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--prd",
            "v2",
            "--id",
            "v2:T002",
            "--title",
            "Isolated v2 task",
            "--acceptance-criterion",
            "No overlaps",
            "--verify-cmd",
            "echo ok",
            "--conflict-file",
            "src/v2_isolated.py",
        ],
    ] {
        let (ok, j, _, e) = run_cli_with_env(None, &[("HOME", home)], &args);
        assert!(ok, "task create {args:?} failed: {j} / {e}");
    }
    for (prd_name, tid) in [("default", "T001"), ("v2", "v2:T001"), ("v2", "v2:T002")] {
        let (ok, j, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--prd", prd_name, "--json", "--actor", "lead", "task", "review",
                tid,
            ],
        );
        assert!(ok, "review {tid}: {j}");
        let (ok, j, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--prd", prd_name, "--json", "--actor", "lead", "task", "ready",
                tid,
            ],
        );
        assert!(ok, "ready {tid}: {j}");
    }

    let (ok, shown, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--prd", "v2", "--json", "show", "T001"],
    );
    assert!(ok, "{shown} / {err}");
    let overlaps = shown["data"]["overlaps"].as_array().unwrap();
    assert_eq!(overlaps.len(), 1);
    assert_eq!(overlaps[0]["task_id"], "T001");
    assert_eq!(
        overlaps[0]["conflict_groups"],
        serde_json::json!(["cg-auth"])
    );

    // 2. Phase A (no active claims yet): planned cross-PRD overlaps MUST be reported!
    let (ok_pre, pre_json, _, err_pre) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "conflicts"],
    );
    assert!(ok_pre, "conflicts pre-claim failed: {pre_json} / {err_pre}");
    assert_eq!(pre_json["ok"], true);
    assert_eq!(pre_json["command"], "conflicts");
    assert_eq!(pre_json["data"]["has_conflicts"], true);
    assert_eq!(pre_json["data"]["lock_count"], 0);
    assert_eq!(pre_json["data"]["active_collision_count"], 0);
    assert_eq!(pre_json["data"]["planned_file_overlap_count"], 1);
    assert_eq!(pre_json["data"]["planned_group_overlap_count"], 1);
    let file_overlap = &pre_json["data"]["planned_file_overlaps"][0];
    assert_eq!(file_overlap["file_path"], requested);
    assert_eq!(file_overlap["cross_prd"], true);
    assert_eq!(file_overlap["task_count"], 2);
    let group_overlap = &pre_json["data"]["planned_group_overlaps"][0];
    assert_eq!(group_overlap["conflict_group"], "cg-auth");
    assert_eq!(group_overlap["cross_prd"], true);

    // `--format json` without global `--json` emits identical envelope!
    let (ok_fmt, fmt_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "conflicts", "--format", "json"],
    );
    assert!(ok_fmt);
    assert_eq!(fmt_json, pre_json);

    // `--prd v2` STILL surfaces the cross-PRD planned overlap involving `default:T001`!
    let (ok_v2_pre, v2_pre_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--prd", "v2", "--json", "conflicts"],
    );
    assert!(ok_v2_pre);
    assert_eq!(v2_pre_json["data"]["planned_file_overlap_count"], 1);
    assert_eq!(
        v2_pre_json["data"]["planned_file_overlaps"][0]["file_path"],
        requested
    );

    // Human-readable text format mentions the planned overlap.
    let (ok_txt, _, txt_out, err_txt) =
        run_cli_with_env(None, &[("HOME", home)], &["--cwd", repo_s, "conflicts"]);
    assert!(ok_txt, "conflicts text failed: {err_txt}");
    assert!(txt_out.contains(requested) && txt_out.contains("cg-auth"));

    // 3. Phase B (active claim on `T001`): BOTH active lock collisions AND planned overlaps reported!
    let (ok_clm, clm_json, _, err_clm) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "--actor",
            "worker-a",
            "--session-tag",
            "wave3",
            "claim",
            "T001",
            "--harness",
            "codex",
            "--session-id",
            "sess-alpha",
        ],
    );
    assert!(ok_clm, "claim T001 failed: {clm_json} / {err_clm}");
    let claim_id = clm_json["data"]["claim"]["claim_id"]
        .as_str()
        .or_else(|| clm_json["data"]["claim_id"].as_str())
        .unwrap_or_else(|| panic!("missing claim_id in claim output: {clm_json}"))
        .to_owned();

    let (ok_act, act_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "conflicts"],
    );
    assert!(ok_act, "conflicts active failed: {act_json}");
    assert_eq!(act_json["data"]["has_conflicts"], true);
    assert_eq!(act_json["data"]["lock_count"], 3);
    assert_eq!(act_json["data"]["active_claim_count"], 1);
    assert_eq!(act_json["data"]["active_collision_count"], 2);
    assert_eq!(act_json["data"]["planned_file_overlap_count"], 1);
    assert_eq!(act_json["data"]["planned_group_overlap_count"], 1);
    assert_eq!(
        act_json["data"]["planned_file_overlaps"][0]["locked_by_claim_id"],
        claim_id
    );

    let collisions = act_json["data"]["active_collisions"].as_array().unwrap();
    assert!(collisions.iter().any(|c| {
        c["kind"] == "file_overlap"
            && c["resource"] == requested
            && c["blocked_task_id"] == "v2:T001"
            && c["cross_prd"] == true
            && c["holder"]["claim_id"] == claim_id
            && c["holder"]["blocking_path"].as_str() == (reserved != requested).then_some(reserved)
            && c["holder"]["actor"] == "worker-a"
            && c["holder"]["harness_name"] == "codex"
            && c["holder"]["session_id"] == "sess-alpha"
            && c["holder"]["session_tag"] == "wave3"
            && c["holder"]["stale_reapable"] == false
    }));
    assert!(collisions.iter().any(|c| {
        c["kind"] == "conflict_group"
            && c["resource"] == "cg-auth"
            && c["blocked_task_id"] == "v2:T001"
            && c["cross_prd"] == true
    }));

    // `--prd v2` surfaces the active cross-PRD locks colliding with v2, NOT unrelated `src/default_only.py`.
    let (ok_v2_act, v2_act_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--prd", "v2", "--json", "conflicts"],
    );
    assert!(ok_v2_act);
    assert_eq!(v2_act_json["data"]["active_collision_count"], 2);
    let v2_locks = v2_act_json["data"]["conflict_locks"].as_array().unwrap();
    assert_eq!(v2_locks.len(), 2);
    assert!(
        v2_locks
            .iter()
            .all(|l| l["file_path"] != "src/default_only.py"),
        "PRD-scoped conflicts should not include unrelated non-colliding locks: {v2_locks:?}"
    );

    // `--task v2:T001` reports both active lock holders and planned overlaps for that task.
    let (ok_t, t_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "conflicts", "--task", "v2:T001"],
    );
    assert!(ok_t, "conflicts --task v2:T001 failed: {t_json}");
    let tc = &t_json["data"]["task_conflicts"];
    assert_eq!(tc["task_id"], "v2:T001");
    assert_eq!(tc["has_active_conflicts"], true);
    assert_eq!(tc["has_planned_overlaps"], true);
    assert_eq!(tc["conflicts"].as_array().unwrap().len(), 2);

    // `--prd default --task T001` reports `same_task` active conflict (matching `anvil-mcp` `check_conflicts`).
    let (ok_t1, t1_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "conflicts",
            "--task",
            "T001",
        ],
    );
    assert!(ok_t1, "conflicts --task T001 failed: {t1_json}");
    assert!(
        t1_json["data"]["task_conflicts"]["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["conflict_kind"] == "same_task")
    );

    if reserved != requested {
        let (ok, _, text, _) =
            run_cli_with_env(None, &[("HOME", home)], &["--cwd", repo_s, "conflicts"]);
        assert!(
            ok && text.contains(requested) && text.contains("(reserved src/shared)"),
            "{text}"
        );
        assert!(
            tc["conflicts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["resource"] == requested && h["blocking_path"] == reserved)
        );
    }

    // 4. Phase C: Process-level read-only proof — hold exclusive `state.lock` while invoking `conflicts`.
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(state_dir.join("state.lock"))
        .unwrap();
    lock_file.lock().unwrap();
    for args in [
        vec!["--cwd", repo_s, "--json", "conflicts"],
        vec!["--cwd", repo_s, "conflicts", "--format", "json"],
        vec!["--cwd", repo_s, "--json", "conflicts", "--task", "v2:T001"],
    ] {
        let (ok_ro, _, out_ro, err_ro) = run_cli_with_env(None, &[("HOME", home)], &args);
        assert!(
            ok_ro,
            "read-only conflicts {args:?} MUST succeed while state.lock is held: {out_ro} / {err_ro}"
        );
    }
    drop(lock_file);
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before
    );

    // 5. Phase D: Releasing & closing `T001` clears both active locks and planned overlaps.
    let (ok_rel, rel_j, _, _) = run_cli_with_env(
        None,
        &[("HOME", home), ("ANVIL_SESSION_ID", "sess-alpha")],
        &[
            "--cwd", repo_s, "--json", "--actor", "worker-a", "release", &claim_id,
        ],
    );
    assert!(ok_rel, "release failed: {rel_j}");
    let (ok_cls, cls_j, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "--actor",
            "lead",
            "task",
            "close",
            "T001",
            "--reason",
            "superseded",
        ],
    );
    assert!(ok_cls, "close T001 failed: {cls_j}");

    let (ok_after, after_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "conflicts"],
    );
    assert!(ok_after);
    assert_eq!(after_json["data"]["has_conflicts"], false);
    assert_eq!(after_json["data"]["lock_count"], 0);
    assert_eq!(after_json["data"]["active_collision_count"], 0);
    assert_eq!(after_json["data"]["planned_file_overlap_count"], 0);
    assert_eq!(after_json["data"]["planned_group_overlap_count"], 0);

    // 6. Phase E: Ambiguous bare `--task` across two named PRDs fails closed; `--prd` disambiguates.
    let amb_repo = temp.path().join("amb-repo");
    fs::create_dir_all(&amb_repo).unwrap();
    let amb_s = amb_repo.to_str().unwrap();
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", amb_s, "--json", "init", "--name", "Amb Demo"],
    );
    assert!(ok);
    for p in ["alpha", "beta"] {
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", amb_s, "--json", "--actor", "lead", "prd", "create", "--prd", p,
                "--title", p,
            ],
        );
        assert!(ok);
        let (ok, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                amb_s,
                "--json",
                "--actor",
                "lead",
                "task",
                "create",
                "--prd",
                p,
                "--id",
                &format!("{p}:T001"),
                "--title",
                p,
            ],
        );
        assert!(ok);
    }
    let (ok_amb, amb_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", amb_s, "--json", "conflicts", "--task", "T001"],
    );
    assert!(
        !ok_amb,
        "ambiguous bare --task must fail closed: {amb_json}"
    );
    assert_eq!(amb_json["error"]["code"], "ambiguous_task_id");

    let (ok_disamb, disamb_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            amb_s,
            "--prd",
            "alpha",
            "--json",
            "conflicts",
            "--task",
            "T001",
        ],
    );
    assert!(
        ok_disamb,
        "disambiguated --prd --task failed: {disamb_json}"
    );
    assert_eq!(
        disamb_json["data"]["task_conflicts"]["task_id"],
        "alpha:T001"
    );
}

#[test]
fn cli_tdd_v02_parity_describe_cold_start_and_all_eight_capabilities_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let repo_dir = temp.path().join("v02-parity-repo");
    let uninit_dir = temp.path().join("uninit-cold-start");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&uninit_dir).unwrap();

    let home = home_dir.to_str().unwrap();
    let repo_s = repo_dir.to_str().unwrap();

    // 0. `describe --json` must publish every newly wired v0.2 parity command, alias, and flag.
    let (ok_desc, desc_json, _, err_desc) =
        run_cli_with_env(None, &[("HOME", home)], &["describe", "--json"]);
    assert!(ok_desc, "describe failed: {desc_json} / {err_desc}");
    let commands = desc_json["data"]["commands"].as_array().unwrap();

    let find_cmd = |path: &str| -> &Value {
        commands
            .iter()
            .find(|c| c["path"].as_str() == Some(path))
            .unwrap_or_else(|| panic!("describe missing required v0.2 command `{path}`"))
    };
    let assert_has_flag = |cmd: &Value, flag_long: &str| {
        assert!(
            cmd["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["long"].as_str() == Some(flag_long)),
            "command {} must expose --{flag_long}: {cmd}",
            cmd["path"]
        );
    };

    // T008 & v0.3 web surface: serve / web alias + catalog/host/config subcommands
    let serve_cmd = find_cmd("serve");
    assert!(
        serve_cmd["aliases"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("web"))),
        "serve command must expose `web` alias: {serve_cmd}"
    );
    assert_has_flag(serve_cmd, "host");
    assert_has_flag(serve_cmd, "port");
    assert_has_flag(serve_cmd, "allow-writes");
    let _ = find_cmd("serve enroll");
    let _ = find_cmd("serve list");
    let _ = find_cmd("serve unenroll");
    let _ = find_cmd("serve host-add");
    let _ = find_cmd("serve host-list");
    let _ = find_cmd("serve host-remove");
    let _ = find_cmd("serve config");

    // T005: merge-check
    let mc_cmd = find_cmd("merge-check");
    assert_has_flag(mc_cmd, "base");
    assert_has_flag(mc_cmd, "branch");

    // T004: claim --worktree / --shared-tree / --worktree-path / --base-ref
    let claim_cmd = find_cmd("claim");
    for f in ["worktree", "shared-tree", "worktree-path", "base-ref"] {
        assert_has_flag(claim_cmd, f);
    }

    // T006: prd find-decisions & resolve-decision
    let _ = find_cmd("prd find-decisions");
    let resolve_cmd = find_cmd("prd resolve-decision");
    assert_has_flag(resolve_cmd, "resolution");

    // T007: graph & conflicts
    let graph_cmd = find_cmd("graph");
    assert_has_flag(graph_cmd, "format");
    let conflicts_cmd = find_cmd("conflicts");
    assert_has_flag(conflicts_cmd, "format");
    assert_has_flag(conflicts_cmd, "task");

    // T003: proof export
    let proof_exp_cmd = find_cmd("proof export");
    assert_has_flag(proof_exp_cmd, "all");
    assert_has_flag(proof_exp_cmd, "out-dir");

    // Verify `anvil-rs web --help` alias runs cleanly and advertises the v0.3 host/config surface.
    let web_help = anvil_bin().args(["web", "--help"]).output().unwrap();
    assert!(
        web_help.status.success(),
        "web --help failed: {}",
        String::from_utf8_lossy(&web_help.stderr)
    );
    let web_help_text = String::from_utf8_lossy(&web_help.stdout);
    for expected in [
        "enroll",
        "list",
        "unenroll",
        "host-add",
        "host-list",
        "host-remove",
        "config",
        "8780",
    ] {
        assert!(
            web_help_text.contains(expected),
            "web --help missing {expected:?}:\n{web_help_text}"
        );
    }

    // 1. Cold-start latency verification for non-server CLI (`--version`) and silent `hook post-edit`.
    // Enforce strict `<10 ms` median on release builds and a generous debug-build ceiling so noisy
    // shared CI debug runners stay deterministic while proving zero async runtime initialization.
    let measure_median_ms = |cwd: &Path, args: &[&str]| -> Duration {
        let warm = anvil_bin()
            .current_dir(cwd)
            .env("HOME", home)
            .args(args)
            .output()
            .unwrap();
        assert!(warm.status.success(), "warmup {args:?} failed");
        let mut samples = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let out = anvil_bin()
                .current_dir(cwd)
                .env("HOME", home)
                .args(args)
                .output()
                .unwrap();
            let dt = t0.elapsed();
            assert!(out.status.success(), "timed {args:?} failed");
            samples.push(dt);
        }
        samples.sort();
        samples[samples.len() / 2]
    };
    let ver_median = measure_median_ms(&uninit_dir, &["--version"]);
    let hook_median = measure_median_ms(&uninit_dir, &["hook", "post-edit"]);
    let budget = if cfg!(debug_assertions) {
        Duration::from_millis(250)
    } else {
        Duration::from_millis(10)
    };
    assert!(
        ver_median < budget && hook_median < budget,
        "cold-start latency exceeded budget ({budget:?}): --version={ver_median:?}, hook={hook_median:?}"
    );

    // 2. Initialize a real Git repository and Anvil State-RS workspace.
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.test")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&repo_dir, &["init", "-b", "main"]);
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(repo_dir.join("src/app.py"), "VALUE = 1\n").unwrap();
    fs::write(repo_dir.join("src/shared.py"), "SHARED = 1\n").unwrap();
    run_git(&repo_dir, &["add", "."]);
    run_git(
        &repo_dir,
        &["-c", "commit.gpgsign=false", "commit", "-m", "init"],
    );

    let (ok_init, init_json, _, err_init) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "init",
            "--name",
            "V02 Parity Suite",
        ],
    );
    assert!(ok_init, "init failed: {init_json} / {err_init}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    let verify_cmd = if cfg!(unix) {
        "sh -c 'test -z \"${PYTEST_ADDOPTS:-}\" && echo ok'"
    } else {
        "echo ok"
    };

    // 3. Author default PRD (with an open question for T006) + named PRD `v2` (cross-PRD dep & file overlap).
    let default_prd_md = format!(
        r#"# Project: V02 Parity Default

## Summary

End-to-end v0.2 parity verification.

## Goals

- Verify all eight v0.2 parity fixes together.

## Non-Goals

- No external network calls.

## Requirements

- R001: Deliver core module cleanly.

## Open Questions

- Should default cache mode remain read-only?

## Features

### F001: Core Module

Core implementation.

**Requirements:** R001

## Tasks

### T001: Update shared app module

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/app.py, src/shared.py

Update application module cleanly.

**Acceptance criteria:**

- Module compiles and passes verification.

**Verification:**

- `{verify_cmd}`

### T002: Verify downstream task

**Feature:** F001
**Priority:** medium
**Type:** feature
**Dependencies:** T001
**Likely files:** src/downstream.py

Downstream verification task depending on T001.

**Acceptance criteria:**

- Downstream check passes after T001 completes.

**Verification:**

- `echo ok`
"#
    );

    let v2_prd_md = r#"# Project: V02 Parity Followup

## Summary

Cross-PRD follow-up verifying graph dependencies and conflict overlaps.

## Goals

- Verify cross-PRD dependency satisfaction and planned overlaps.

## Non-Goals

- No external network calls.

## Requirements

- R001: Extend shared module.

## Features

### F001: Extension

Follow-up work.

**Requirements:** R001

## Tasks

### T001: Extend shared module

**Feature:** F001
**Priority:** medium
**Type:** feature
**Likely files:** src/shared.py

Extend shared module alongside default PRD.

**Acceptance criteria:**

- Extension lands cleanly.

**Verification:**

- `echo ok`
"#;

    let prds_dir = state_dir.join("prds");
    fs::create_dir_all(&prds_dir).unwrap();
    fs::write(prds_dir.join("PRD-default.md"), &default_prd_md).unwrap();
    fs::write(prds_dir.join("PRD-v2.md"), v2_prd_md).unwrap();

    // T006: `prd find-decisions` and `prd resolve-decision`
    let (ok_fd, fd_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "prd",
            "find-decisions",
        ],
    );
    assert!(ok_fd, "prd find-decisions failed: {fd_json} / {e}");
    let first_decision_id = fd_json["data"]["decisions"][0]["id"]
        .as_str()
        .expect("expected open decision ID")
        .to_owned();
    let (ok_rd, rd_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "--actor",
            "lead",
            "prd",
            "resolve-decision",
            &first_decision_id,
            "--resolution",
            "Keep read-only cache mode by default.",
        ],
    );
    assert!(ok_rd, "prd resolve-decision failed: {rd_json} / {e}");
    let (ok_fd2, fd2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "prd",
            "find-decisions",
        ],
    );
    assert!(ok_fd2);
    assert_eq!(fd2_json["data"]["count"], 0);

    // T002: batched `prd parse`, `review`, `plan`, `score`, `review tasks` across `default` & `v2`.
    for prd_name in ["default", "v2"] {
        for sub in [
            vec!["prd", "parse"],
            vec!["prd", "review"],
            vec!["prd", "review", "--approve"],
            vec!["plan"],
            vec!["score"],
            vec!["review", "tasks", "--ready"],
        ] {
            let mut argv = vec![
                "--cwd", repo_s, "--prd", prd_name, "--json", "--actor", "lead",
            ];
            argv.extend(sub);
            let (ok, j, _, e) = run_cli_with_env(None, &[("HOME", home)], &argv);
            assert!(ok, "command {argv:?} failed: {j} / {e}");
        }
    }

    // Also add a cross-PRD task `v2:T002` depending on `T001` to exercise cross-PRD `Done` resolution.
    let (ok_x, j_x, _, e_x) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "v2",
            "--json",
            "--actor",
            "lead",
            "task",
            "create",
            "--id",
            "v2:T002",
            "--title",
            "Cross-PRD dependent follow-up",
            "--acceptance-criterion",
            "Waits for default T001",
            "--verify-cmd",
            "echo ok",
            "--depends-on",
            "T001",
        ],
    );
    assert!(ok_x, "create cross-PRD v2:T002 failed: {j_x} / {e_x}");
    for step in ["review", "ready"] {
        let (ok, j, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd", repo_s, "--prd", "v2", "--json", "--actor", "lead", "task", step,
                "v2:T002",
            ],
        );
        assert!(ok, "task {step} v2:T002 failed: {j}");
    }

    // T007: `graph` & `conflicts` strictly read-only before claim.
    let (ok_g, g_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "graph", "--format", "json"],
    );
    assert!(ok_g && g_json["data"]["node_count"] == 4);
    assert_eq!(g_json["data"]["edge_count"], 2);
    let (ok_gm, _, gm_out, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "graph", "--format", "mermaid"],
    );
    assert!(ok_gm && gm_out.starts_with("graph LR\n") && gm_out.contains(" --> "));
    let (ok_c, c_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "conflicts"],
    );
    assert!(ok_c && c_json["data"]["planned_file_overlap_count"] == 1);
    assert_eq!(
        c_json["data"]["planned_file_overlaps"][0]["file_path"],
        "src/shared.py"
    );

    // T004: `claim --worktree` isolates the task into a linked Git worktree + `agent/` branch.
    let (ok_clm, clm_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "--actor",
            "worker",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(ok_clm, "claim --worktree failed: {clm_json} / {e}");
    let wt_path = Path::new(
        clm_json["data"]["worktree_path"]
            .as_str()
            .expect("claim --worktree must return worktree_path"),
    )
    .to_path_buf();
    assert!(wt_path.is_dir(), "linked worktree dir must exist");
    let wt_s = wt_path.to_str().unwrap();

    // Make a clean commit inside the linked worktree and run T005 `merge-check`.
    fs::write(wt_path.join("src/app.py"), "VALUE = 2\n").unwrap();
    run_git(&wt_path, &["add", "src/app.py"]);
    run_git(
        &wt_path,
        &[
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "feat: update app",
        ],
    );
    let (ok_mc, mc_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--prd",
            "default",
            "--json",
            "merge-check",
            "T001",
            "--base",
            "main",
        ],
    );
    assert!(ok_mc, "merge-check failed: {mc_json} / {e}");
    assert_eq!(mc_json["data"]["fresh"], true);
    assert_eq!(mc_json["data"]["has_conflicts"], false);

    // T001: progress + submit under poisoned `PYTEST_ADDOPTS=--co` succeeds with scrubbed env.
    let (ok_p, p_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--prd",
            "default",
            "--json",
            "--actor",
            "worker",
            "progress",
            "T001",
            "--phase",
            "impl",
            "--summary",
            "updated app",
            "--file",
            "src/app.py",
        ],
    );
    assert!(ok_p, "progress failed: {p_json}");

    let (ok_sub, sub_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home), ("PYTEST_ADDOPTS", "--co")],
        &[
            "--cwd", wt_s, "--prd", "default", "--json", "--actor", "worker", "submit", "T001",
            "--cmd", verify_cmd,
        ],
    );
    assert!(ok_sub, "submit failed: {sub_json} / {e}");

    // T003: keygen + verify + apply auto-exports `0600` proofs + `proof export --all` & `proof verify`.
    let keys_dir = temp.path().join("keys");
    let (ok_kg, kg_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "keygen",
            "--keys-dir",
            keys_dir.to_str().unwrap(),
        ],
    );
    assert!(ok_kg);
    let trust_path = temp.path().join("trust.txt");
    fs::write(
        &trust_path,
        format!("{}\n", kg_json["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();

    let (ok_v, v_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home), ("PYTEST_ADDOPTS", "--co")],
        &[
            "--cwd",
            wt_s,
            "--prd",
            "default",
            "--json",
            "verify",
            "T001",
            "--verifier",
            "agent:verifier",
            "--keys-dir",
            keys_dir.to_str().unwrap(),
            "--trust-list",
            trust_path.to_str().unwrap(),
        ],
    );
    assert!(ok_v, "verify failed: {v_json} / {e}");
    let (ok_a, a_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "apply",
            "T001",
            "--decision",
            "approved",
            "--reviewer",
            "human:reviewer",
            "--keys-dir",
            keys_dir.to_str().unwrap(),
            "--trust-list",
            trust_path.to_str().unwrap(),
            "--verifier-trust-list",
            trust_path.to_str().unwrap(),
        ],
    );
    assert!(ok_a, "apply failed: {a_json} / {e}");
    let exported_acc_path = a_json["data"]["proof_path"]
        .as_str()
        .expect("apply must auto-export proof_path");
    assert!(Path::new(exported_acc_path).is_file());

    let (ok_exp, exp_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "proof", "export", "--all"],
    );
    assert!(ok_exp, "proof export --all failed: {exp_json} / {e}");
    assert!(exp_json["data"]["exported_count"].as_u64().unwrap_or(0) >= 2);
    let (ok_pv, pv_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--json",
            "proof",
            "verify",
            exported_acc_path,
            "--trust-list",
            trust_path.to_str().unwrap(),
        ],
    );
    assert!(ok_pv, "offline proof verify failed: {pv_json} / {e}");

    // T007: cross-PRD `Done` resolution now marks `v2:T002` dependencies satisfied.
    let (ok_g2, g2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--prd", "v2", "--json", "graph"],
    );
    assert!(ok_g2);
    let v2_t2 = g2_json["data"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["task_id"].as_str() == Some("v2:T002"))
        .expect("v2:T002 node must exist");
    assert_eq!(v2_t2["dependencies_satisfied"], true);

    // T008: `serve enroll` / `serve list` / `serve unenroll` catalog lifecycle.
    let catalog_path = temp.path().join("serve-catalog.json");
    let cat_s = catalog_path.to_str().unwrap();
    let (ok_en, en_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "serve",
            "--config",
            cat_s,
            "enroll",
            "--label",
            "V02 Parity",
        ],
    );
    assert!(ok_en, "serve enroll failed: {en_json} / {e}");
    let repo_id = en_json["data"]["repository"]["id"]
        .as_str()
        .expect("enrolled repository id")
        .to_owned();
    let (ok_ls, ls_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--json", "serve", "--config", cat_s, "list"],
    );
    assert!(ok_ls && ls_json["data"]["count"] == 1);
    let (ok_un, un_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--json", "serve", "--config", cat_s, "unenroll", &repo_id],
    );
    assert!(ok_un, "serve unenroll failed: {un_json} / {e}");
}

#[test]
fn cli_legacy_root_rejects_local_init_at_or_below_dot_anvil() {
    for relative in [".anvil", ".anvil/repo"] {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let repo = temp.path().join(relative);
        fs::create_dir(&home).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        let (ok, result, _, _) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home.to_str().unwrap())],
            &["--json", "init", "--layout", "local", "--name", "Isolation"],
        );
        assert!(!ok, "{relative}: {result}");
        assert_eq!(result["error"]["code"], "invalid_state_root", "{result}");
        assert!(!repo.join(".anvil-rs").exists());
        assert!(home.read_dir().unwrap().next().is_none());
    }
}

#[cfg(unix)]
#[test]
fn cli_legacy_root_rejects_symlink_before_reading_project_config() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let direct = temp.path().join("direct");
    let legacy = repo.join(".anvil");
    fs::create_dir(&home).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir(&legacy).unwrap();
    // A config-only target exercises fallback lookup even with separate, safe state.
    let sentinel = "state_layout: SymlinkGuard\n";
    fs::write(legacy.join("config.yaml"), sentinel).unwrap();
    std::os::unix::fs::symlink(&legacy, repo.join(".anvil-rs")).unwrap();
    for args in [
        &["--json", "init", "--layout", "local"][..],
        &["--json", "init", "--layout", "home"],
        &["--json", "status"],
        &["--json", "--state-dir", direct.to_str().unwrap(), "init"],
        &["--json", "--state-dir", direct.to_str().unwrap(), "status"],
    ] {
        let (ok, result, _, stderr) =
            run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], args);
        assert!(!ok, "{args:?}: {result}");
        assert_eq!(
            result["error"]["code"], "invalid_state_root",
            "{args:?}: {result}"
        );
        assert!(!result.to_string().contains("SymlinkGuard"));
        assert!(!stderr.contains("SymlinkGuard"));
    }
    assert_eq!(fs::read_link(repo.join(".anvil-rs")).unwrap(), legacy);
    assert_eq!(legacy.read_dir().unwrap().count(), 1);
    assert_eq!(
        fs::read_to_string(legacy.join("config.yaml")).unwrap(),
        sentinel
    );
    assert!(!direct.exists());
    assert!(home.read_dir().unwrap().next().is_none());
}

#[test]
fn cli_tdd_v04_t001_isolated_rust_home_local_and_direct_state_guards_preserve_legacy_hashes() {
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let custom_rust_home = temp.path().join("custom-rust-home");
    let legacy_anvil_home = temp.path().join("legacy-anvil-home");
    let legacy_anvil_root = temp.path().join("legacy-anvil-root");
    let repo = temp.path().join("project-alpha");
    let wt = temp.path().join("project-alpha-wt");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&custom_rust_home).unwrap();
    fs::create_dir_all(&legacy_anvil_home).unwrap();
    fs::create_dir_all(legacy_anvil_root.join(".anvil")).unwrap();
    fs::create_dir_all(&repo).unwrap();

    // Initialize real Git repo + linked worktree + nested subdir.
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Anvil Test"][..],
        &["config", "user.email", "test@example.test"][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    fs::write(repo.join("README.md"), "# Project Alpha\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "."])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-c", "commit.gpgsign=false", "commit", "-m", "initial"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-b",
                "feat/t001-wt",
                wt.to_str().unwrap(),
            ])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let repo_sub = repo.join("src").join("nested");
    let wt_sub = wt.join("src").join("nested");
    fs::create_dir_all(&repo_sub).unwrap();
    fs::create_dir_all(&wt_sub).unwrap();

    // Build a genuine SQLite database with legacy Python `user_version = 28` by initializing
    // a scratch v2 store and patching the documented SQLite header `user_version` bytes (60..64).
    let py_db_bytes = {
        let scratch = temp.path().join("scratch-sqlite-seed");
        let _s = anvil_store::Store::init(
            &scratch,
            anvil_core::ProjectId::new("seed").unwrap(),
            "Seed",
            anvil_core::ActorId::new("seed").unwrap(),
            anvil_core::Timestamp::now(),
            anvil_core::EvidenceGatePolicy::default(),
        )
        .unwrap();
        let mut bytes = fs::read(scratch.join("state.db")).unwrap();
        assert!(bytes.len() >= 100 && &bytes[0..16] == b"SQLite format 3\0");
        bytes[60..64].copy_from_slice(&28u32.to_be_bytes());
        bytes
    };

    // Plant realistic legacy `.anvil` state/config in HOME, repo, ANVIL_HOME, ANVIL_ROOT, and renamed copies.
    let legacy_home_anvil = home_dir.join(".anvil");
    let legacy_repo_anvil = repo.join(".anvil");
    let renamed_py_db_dir = temp.path().join("renamed-legacy-db");
    let renamed_py_events_dir = temp.path().join("renamed-legacy-events");
    for d in [
        &legacy_home_anvil,
        &legacy_repo_anvil,
        &renamed_py_db_dir,
        &renamed_py_events_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let legacy_events =
        b"{\"event_id\":\"E000001\",\"event_type\":\"project_init\",\"payload\":{}}\n";
    let legacy_files: Vec<(std::path::PathBuf, Vec<u8>)> = vec![
        (
            legacy_home_anvil.join("config.yaml"),
            b"state_layout: local\n".to_vec(),
        ),
        (legacy_home_anvil.join("state.db"), py_db_bytes.clone()),
        (legacy_repo_anvil.join("state.db"), py_db_bytes.clone()),
        (
            legacy_repo_anvil.join("events.jsonl"),
            legacy_events.to_vec(),
        ),
        (
            legacy_repo_anvil.join("config.yaml"),
            b"default_actor: legacy-user\n".to_vec(),
        ),
        (
            legacy_anvil_home.join("config.yaml"),
            b"state_layout: local\n".to_vec(),
        ),
        (
            legacy_anvil_root.join(".anvil").join("events.jsonl"),
            legacy_events.to_vec(),
        ),
        (renamed_py_db_dir.join("state.db"), py_db_bytes),
        (
            renamed_py_events_dir.join("events.jsonl"),
            legacy_events.to_vec(),
        ),
    ];
    let mut legacy_hashes: Vec<(std::path::PathBuf, String)> = Vec::new();
    for (path, bytes) in &legacy_files {
        fs::write(path, bytes).unwrap();
        legacy_hashes.push((path.clone(), anvil_core::sha256_hex(bytes)));
    }

    let home_s = home_dir.to_str().unwrap();
    let custom_rh_s = custom_rust_home.to_str().unwrap();
    let legacy_home_s = legacy_anvil_home.to_str().unwrap();
    let legacy_root_s = legacy_anvil_root.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // 1. Default HOME layout resolves under `~/.anvil-rs/workspaces/<key>/.anvil-rs`,
    //    ignoring inherited `ANVIL_ROOT`, `ANVIL_HOME`, and sibling `<repo>/.anvil/`!
    let (ok_init, init_j, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home_s),
            ("ANVIL_ROOT", legacy_root_s),
            ("ANVIL_HOME", legacy_home_s),
        ],
        &[
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--name",
            "Alpha RS",
        ],
    );
    assert!(ok_init, "default home init failed: {init_j} / {err_init}");
    let default_state_dir = init_j["data"]["state_dir"].as_str().unwrap().to_owned();
    let expected_default_prefix = home_dir
        .join(".anvil-rs")
        .join("workspaces")
        .display()
        .to_string();
    assert!(
        default_state_dir.starts_with(&expected_default_prefix)
            && default_state_dir.ends_with(".anvil-rs"),
        "expected state_dir under ~/.anvil-rs/workspaces/<key>/.anvil-rs, got: {default_state_dir}"
    );
    assert!(
        !repo.join(".anvil-rs").exists(),
        "default home init must not create local .anvil-rs"
    );

    // Linked worktree + nested subdir resolve the EXACT SAME canonical `~/.anvil-rs` workspace!
    for dir in [&wt, &repo_sub, &wt_sub] {
        let (ok_st, st_j, _, err_st) = run_cli_with_env(
            Some(dir),
            &[
                ("HOME", home_s),
                ("ANVIL_ROOT", legacy_root_s),
                ("ANVIL_HOME", legacy_home_s),
            ],
            &["--json", "status"],
        );
        assert!(
            ok_st,
            "status from {} failed: {st_j} / {err_st}",
            dir.display()
        );
        assert_eq!(st_j["data"]["state_dir"], default_state_dir);
    }

    // 2. Explicit `ANVIL_RS_HOME` resolves under `$ANVIL_RS_HOME/workspaces/<key>/.anvil-rs`
    //    (and linked worktrees resolve the exact same workspace under `ANVIL_RS_HOME`).
    let (ok_rh_init, rh_init_j, _, err_rh_init) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home_s),
            ("ANVIL_RS_HOME", custom_rh_s),
            ("ANVIL_ROOT", legacy_root_s),
            ("ANVIL_HOME", legacy_home_s),
        ],
        &[
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--name",
            "Alpha Custom Home",
        ],
    );
    assert!(
        ok_rh_init,
        "ANVIL_RS_HOME init failed: {rh_init_j} / {err_rh_init}"
    );
    let custom_rh_state_dir = rh_init_j["data"]["state_dir"].as_str().unwrap().to_owned();
    let expected_custom_prefix = custom_rust_home.join("workspaces").display().to_string();
    assert!(
        custom_rh_state_dir.starts_with(&expected_custom_prefix)
            && custom_rh_state_dir.ends_with(".anvil-rs"),
        "expected state_dir under $ANVIL_RS_HOME/workspaces/<key>/.anvil-rs, got: {custom_rh_state_dir}"
    );
    let (ok_rh_wt, rh_wt_j, _, err_rh_wt) = run_cli_with_env(
        Some(&wt_sub),
        &[("HOME", home_s), ("ANVIL_RS_HOME", custom_rh_s)],
        &["--json", "status"],
    );
    assert!(
        ok_rh_wt,
        "ANVIL_RS_HOME worktree status failed: {rh_wt_j} / {err_rh_wt}"
    );
    assert_eq!(rh_wt_j["data"]["state_dir"], custom_rh_state_dir);

    // 3. Explicit local layout (`--layout local`) creates `<repo>/.anvil-rs` beside `<repo>/.anvil`
    //    and linked worktrees resolve that shared canonical `<repo>/.anvil-rs`.
    let (ok_loc, loc_j, _, err_loc) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ROOT", legacy_root_s)],
        &[
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--layout",
            "local",
            "--name",
            "Alpha Local",
        ],
    );
    assert!(ok_loc, "local layout init failed: {loc_j} / {err_loc}");
    let expected_local_state = fs::canonicalize(&repo).unwrap().join(".anvil-rs");
    assert_eq!(
        loc_j["data"]["state_dir"],
        expected_local_state.display().to_string()
    );
    let (ok_loc_wt, loc_wt_j, _, err_loc_wt) =
        run_cli_with_env(Some(&wt), &[("HOME", home_s)], &["--json", "status"]);
    assert!(
        ok_loc_wt,
        "local worktree status failed: {loc_wt_j} / {err_loc_wt}"
    );
    assert_eq!(
        loc_wt_j["data"]["state_dir"],
        expected_local_state.display().to_string()
    );

    // 4. Valid direct `--state-dir` and `ANVIL_RS_STATE_DIR` override succeeds cleanly.
    let direct_rust_dir = temp.path().join("direct-rust-state");
    let direct_s = direct_rust_dir.to_str().unwrap();
    let (ok_dir_init, dir_init_j, _, err_dir_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_RS_STATE_DIR", direct_s)],
        &[
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--name",
            "Alpha Direct",
        ],
    );
    assert!(
        ok_dir_init,
        "direct ANVIL_RS_STATE_DIR init failed: {dir_init_j} / {err_dir_init}"
    );
    assert_eq!(dir_init_j["data"]["state_dir"], direct_s);
    let (ok_dir_st, dir_st_j, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--state-dir", direct_s, "--json", "status"],
    );
    assert!(ok_dir_st && dir_st_j["data"]["state_dir"] == direct_s);

    // 5. Legacy or unsafe overrides exit non-zero BEFORE mutation with bounded `invalid_state_root` error.
    let bad_state_targets: Vec<(&str, String)> = vec![
        (
            "legacy repo .anvil",
            legacy_repo_anvil.display().to_string(),
        ),
        (
            "legacy home .anvil",
            legacy_home_anvil.display().to_string(),
        ),
        (
            "nonexistent .anvil path",
            temp.path()
                .join("would-be-created")
                .join(".anvil")
                .display()
                .to_string(),
        ),
        (
            "renamed legacy v28 SQLite DB",
            renamed_py_db_dir.display().to_string(),
        ),
        (
            "renamed legacy events.jsonl",
            renamed_py_events_dir.display().to_string(),
        ),
        ("repo containing .git", repo_s.to_owned()),
        ("filesystem root", "/".to_owned()),
        (
            "parent traversal",
            temp.path().join("a/../b").display().to_string(),
        ),
    ];
    for (label, target) in &bad_state_targets {
        let (ok_bad, bad_j, _, _) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home_s), ("ANVIL_RS_STATE_DIR", target.as_str())],
            &["--json", "init", "--name", "Must Fail"],
        );
        assert!(
            !ok_bad,
            "expected ANVIL_RS_STATE_DIR failure for {label} ({target}), got: {bad_j}"
        );
        assert_eq!(
            bad_j["error"]["code"], "invalid_state_root",
            "wrong error code for {label}: {bad_j}"
        );
        let msg = bad_j["error"]["message"].as_str().unwrap_or_default();
        assert!(
            !msg.is_empty() && msg.len() <= 600,
            "error message for {label} must be non-empty and bounded: {msg:?}"
        );
    }
    assert!(
        !temp.path().join("would-be-created").exists(),
        "rejected legacy .anvil override must create zero directories"
    );

    // Unsafe `ANVIL_RS_HOME` values also fail closed before mutation.
    for (label, bad_rh) in [
        ("relative ANVIL_RS_HOME", "relative/rust-home".to_owned()),
        (
            "legacy .anvil ANVIL_RS_HOME",
            legacy_home_anvil.display().to_string(),
        ),
        (
            "parent traversal ANVIL_RS_HOME",
            temp.path().join("x/../y").display().to_string(),
        ),
    ] {
        let (ok_bad, bad_j, _, _) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home_s), ("ANVIL_RS_HOME", bad_rh.as_str())],
            &["--json", "init", "--name", "Must Fail Home"],
        );
        assert!(
            !ok_bad,
            "expected failure for {label} ({bad_rh}), got: {bad_j}"
        );
        assert_eq!(bad_j["error"]["code"], "invalid_state_root");
    }

    // Symlink target & symlinked ancestor fail closed without creating files/dirs on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let real_outside = temp.path().join("real-outside");
        fs::create_dir_all(&real_outside).unwrap();
        let sym_target = temp.path().join("sym-state-dir");
        symlink(&real_outside, &sym_target).unwrap();

        for target in [
            sym_target.display().to_string(),
            sym_target.join("nested-state").display().to_string(),
        ] {
            let (ok_sym, sym_j, _, _) = run_cli_with_env(
                Some(&repo),
                &[("HOME", home_s)],
                &[
                    "--state-dir",
                    &target,
                    "--json",
                    "init",
                    "--name",
                    "Sym Fail",
                ],
            );
            assert!(
                !ok_sym,
                "symlink state-dir {target} must fail closed: {sym_j}"
            );
            assert_eq!(sym_j["error"]["code"], "invalid_state_root");
        }
        assert!(
            !real_outside.join("nested-state").exists()
                && !real_outside.join("events.jsonl").exists(),
            "rejected symlink override must never mutate real_outside"
        );

        let (ok_sym_rh, sym_rh_j, _, _) = run_cli_with_env(
            Some(&repo),
            &[
                ("HOME", home_s),
                ("ANVIL_RS_HOME", sym_target.to_str().unwrap()),
            ],
            &["--json", "init", "--name", "Sym Home Fail"],
        );
        assert!(
            !ok_sym_rh,
            "symlink ANVIL_RS_HOME must fail closed: {sym_rh_j}"
        );
        assert_eq!(sym_rh_j["error"]["code"], "invalid_state_root");
    }

    // 6. Every single legacy file hash across HOME, repo, ANVIL_HOME, ANVIL_ROOT, and renamed copies is unchanged!
    for (path, expected_sha) in &legacy_hashes {
        let actual_bytes = fs::read(path).unwrap_or_else(|e| {
            panic!(
                "legacy file {} disappeared or unreadable: {e}",
                path.display()
            )
        });
        let actual_sha = anvil_core::sha256_hex(&actual_bytes);
        assert_eq!(
            &actual_sha,
            expected_sha,
            "legacy file {} hash changed!",
            path.display()
        );
    }
}

fn escape_mountinfo_path(path: &Path) -> String {
    let mut out = String::new();
    for ch in path.to_string_lossy().chars() {
        match ch {
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\\' => out.push_str("\\134"),
            other => out.push(other),
        }
    }
    out
}

#[test]
fn v04_t004_doctor_emits_structured_wal_mount_diagnostics_for_local_unsafe_and_unknown() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let rust_home = tmp.path().join("rust home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rust_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    let home_s = home.to_str().unwrap();
    let rust_home_s = rust_home.to_str().unwrap();

    let (ok_init, init_j, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_RS_HOME", rust_home_s)],
        &["--json", "init", "--name", "WAL Mount Doctor Repo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");
    let state_dir = std::path::PathBuf::from(init_j["data"]["state_dir"].as_str().unwrap());
    let canonical_rust_home = fs::canonicalize(&rust_home).unwrap();
    let escaped_rust_home = escape_mountinfo_path(&canonical_rust_home);

    let db_sha_before = anvil_core::sha256_hex(&fs::read(state_dir.join("state.db")).unwrap());
    let events_sha_before =
        anvil_core::sha256_hex(&fs::read(state_dir.join("events.jsonl")).unwrap());

    // 1. Local POSIX filesystem (`ext4`) -> `wal_mount` finding is `ok` / `status = "local"`.
    let mountinfo_local = tmp.path().join("mountinfo-local");
    fs::write(
        &mountinfo_local,
        format!(
            "20 1 252:0 / / rw,relatime - ext4 /dev/root rw\n\
             21 20 252:1 / {escaped_rust_home} rw,relatime - ext4 /dev/vdb rw\n"
        ),
    )
    .unwrap();
    let (ok_doc, doc_local, _, err_doc) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home_s),
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_RS_MOUNTINFO_PATH", mountinfo_local.to_str().unwrap()),
        ],
        &["--json", "doctor"],
    );
    assert!(ok_doc, "local mount doctor failed: {doc_local} / {err_doc}");
    assert_eq!(doc_local["data"]["healthy"], true);
    let wal_local = doc_local["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "wal_mount")
        .expect("missing wal_mount finding");
    assert_eq!(wal_local["severity"], "ok");
    assert_eq!(wal_local["detail"]["status"], "local");
    assert_eq!(wal_local["detail"]["fs_type"], "ext4");
    assert_eq!(
        wal_local["detail"]["mount_point"],
        canonical_rust_home.to_string_lossy().as_ref()
    );
    assert!(wal_local["detail"]["remediation"].is_null());

    // 2. Simulated unsafe network/VM/FUSE mount types -> structured `warning` + remediation.
    for unsafe_fs in ["virtiofs", "nfs4", "cifs", "smb3", "9p", "fuse.sshfs"] {
        let mi_path = tmp.path().join(format!("mountinfo-{unsafe_fs}"));
        // Include an earlier `ext4` mount at the same path to prove stacked overmount handling,
        // plus a sibling prefix (`{rust_home}2`) to verify path-component boundaries.
        fs::write(
            &mi_path,
            format!(
                "20 1 252:0 / / rw,relatime - ext4 /dev/root rw\n\
                 21 20 252:1 / {escaped_rust_home} rw,relatime - ext4 /dev/vdb rw\n\
                 22 20 0:42 / {escaped_rust_home} rw,relatime - {unsafe_fs} hostshare rw\n\
                 23 20 252:2 / {escaped_rust_home}2 rw,relatime - ext4 /dev/vdc rw\n"
            ),
        )
        .unwrap();
        let (ok_u, doc_u, _, err_u) = run_cli_with_env(
            Some(&repo),
            &[
                ("HOME", home_s),
                ("ANVIL_RS_HOME", rust_home_s),
                ("ANVIL_RS_MOUNTINFO_PATH", mi_path.to_str().unwrap()),
            ],
            &["--json", "doctor"],
        );
        assert!(
            ok_u,
            "doctor on unsafe mount {unsafe_fs} should exit 0 with warning: {doc_u} / {err_u}"
        );
        assert_eq!(doc_u["data"]["worst_severity"], "warning");
        let wal_u = doc_u["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "wal_mount")
            .expect("missing wal_mount finding");
        assert_eq!(wal_u["severity"], "warning", "for {unsafe_fs}: {wal_u}");
        assert_eq!(
            wal_u["detail"]["status"], "unsafe",
            "for {unsafe_fs}: {wal_u}"
        );
        assert_eq!(
            wal_u["detail"]["fs_type"], unsafe_fs,
            "for {unsafe_fs}: {wal_u}"
        );
        let remediation = wal_u["detail"]["remediation"]
            .as_str()
            .expect("unsafe mount must include remediation guidance");
        assert!(
            remediation.contains("--allow-unsafe-wal-mount")
                && remediation.contains("named volume"),
            "unexpected remediation for {unsafe_fs}: {remediation}"
        );
    }

    // 3. Missing mountinfo, unmatched/empty mountinfo, relative override, and symlink override -> `unknown`.
    let missing_mi = tmp.path().join("does-not-exist-mountinfo");
    let empty_mi = tmp.path().join("empty-mountinfo");
    fs::write(&empty_mi, "not a valid mountinfo line\n").unwrap();
    let mut unknown_cases: Vec<(&str, String)> = vec![
        ("missing", missing_mi.to_string_lossy().into_owned()),
        ("empty", empty_mi.to_string_lossy().into_owned()),
        ("relative", "relative/mountinfo".to_owned()),
    ];
    #[cfg(unix)]
    {
        let sym_mi = tmp.path().join("symlink-mountinfo");
        std::os::unix::fs::symlink(&mountinfo_local, &sym_mi).unwrap();
        unknown_cases.push(("symlink", sym_mi.to_string_lossy().into_owned()));
    }
    for (label, mi_val) in &unknown_cases {
        let (ok_k, doc_k, _, err_k) = run_cli_with_env(
            Some(&repo),
            &[
                ("HOME", home_s),
                ("ANVIL_RS_HOME", rust_home_s),
                ("ANVIL_RS_MOUNTINFO_PATH", mi_val.as_str()),
            ],
            &["--json", "doctor"],
        );
        assert!(
            ok_k,
            "doctor unknown case {label} failed: {doc_k} / {err_k}"
        );
        let wal_k = doc_k["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "wal_mount")
            .expect("missing wal_mount finding");
        assert_eq!(wal_k["severity"], "warning", "case {label}: {wal_k}");
        assert_eq!(
            wal_k["detail"]["status"], "unknown",
            "case {label}: {wal_k}"
        );
        assert!(
            wal_k["detail"]["remediation"]
                .as_str()
                .is_some_and(|r| r.contains("--allow-unsafe-wal-mount")),
            "unknown case {label} must include remediation: {wal_k}"
        );
    }

    // 4. Doctor remained strictly read-only across all probes.
    assert_eq!(
        anvil_core::sha256_hex(&fs::read(state_dir.join("state.db")).unwrap()),
        db_sha_before
    );
    assert_eq!(
        anvil_core::sha256_hex(&fs::read(state_dir.join("events.jsonl")).unwrap()),
        events_sha_before
    );
}

#[test]
fn cli_packet_context_preserves_controls_and_refuses_unverified_source_or_unsafe_content() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir(&home).unwrap();
    assert!(
        Command::new("git")
            .env("HOME", &home)
            .args(["init", "-q"])
            .arg(&repo)
            .status()
            .unwrap()
            .success()
    );
    let run = |args: &[&str]| {
        let mut command = vec!["--json"];
        command.extend_from_slice(args);
        run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], &command)
    };
    let success = |args: &[&str]| {
        let (ok, response, _, stderr) = run(args);
        assert!(ok, "{args:?} failed: {response} / {stderr}");
        response["data"].clone()
    };
    success(&["init", "--name", "Packet context"]);
    let parse = |source: &str| {
        fs::write(repo.join("source.md"), source).unwrap();
        let parsed = success(&["prd", "parse", "--file", "source.md"]);
        std::path::PathBuf::from(parsed["managed_prd_path"].as_str().unwrap())
    };

    let lean = sample_prd_markdown("Packet context")
        .replace("## Non-Goals\n\n- No external network calls.\n", "")
        .replace("src/core.rs", "tests/core.rs");
    let managed = parse(&lean);
    success(&["prd", "review"]);
    success(&["prd", "review", "--approve"]);
    success(&["plan"]);
    let packet_args = ["packet", "T001", "--write-to-packets-dir"];
    let initial = success(&packet_args);
    let written = Path::new(initial["written_path"].as_str().unwrap());
    let baseline = &initial["packet"];
    assert_eq!(baseline["constraints"], serde_json::json!([]));
    assert_eq!(baseline["decisions"], serde_json::json!([]));
    assert_eq!(baseline["packet_context_bytes"], 0);
    assert_eq!(
        baseline["required_proofs"][0]["command"],
        "printf 'core-ok'"
    );
    assert_eq!(baseline["assumptions"][0]["id"], "A001");

    let non_goal = "Replicate data\n  to a remote service.";
    let decision = "D007: Permit access only\n  to the owner.";
    let tree = format!(
        "~~~text\nroot/\n{}    leaf\n~~~\n[layout](docs/layout.svg)\n",
        "  branch/\n".repeat(1_000)
    );
    let rich = format!(
        "{lean}\n## Non-Goals\n- {non_goal}\n## Decisions\n- {decision}\n\
         ## Architecture & Technical Constraints\nKeep changes local.\n\
         ### Storage\n**Requirements:** R001\n{tree}\
         ## Rollout, Observability & Rollback\n### Recovery\n**Required:** true\nKeep backups.\n\
         ## Problem Statement\npassword=optional_fixture\n~~~text\n{}\n~~~\n### Detail\n{}\n",
        "oversized".repeat(1_024),
        "🌍".repeat(3_000)
    );
    parse(&rich);
    for (task_id, variant, limit) in [("T001", "lightweight", 2048), ("T002", "full", 8192)] {
        let data = success(&["packet", task_id, "--write-to-packets-dir"]);
        let packet = &data["packet"];
        let markdown = data["markdown"].as_str().unwrap();
        assert_eq!(
            markdown,
            fs::read_to_string(data["written_path"].as_str().unwrap()).unwrap()
        );
        assert_eq!(packet["variant"], variant);
        assert_eq!(packet["decisions"][0]["decision"], decision);
        assert!(markdown.contains(decision));
        for text in [non_goal, "Keep changes local.", &tree, "Keep backups."] {
            assert!(markdown.contains(text));
            assert!(
                packet["constraints"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c.as_str().unwrap().contains(text))
            );
        }
        let optional = packet["optional_context"].as_str().unwrap();
        assert!(optional.contains("[REDACTED]") && optional.contains('🌍'));
        assert!(optional.ends_with("(+2 optional items omitted)"));
        assert!(optional.len() <= limit && optional.len() > limit - 8);
        assert_eq!(packet["omitted_optional_items"], 2);
        assert_eq!(packet["optional_context_bytes"], optional.len());
        let mandatory = packet["mandatory_context_bytes"].as_u64().unwrap();
        assert!(mandatory > 8192);
        assert_eq!(
            packet["packet_context_bytes"],
            mandatory + optional.len() as u64
        );
        assert!(!data.to_string().contains("optional_fixture"));
        assert!(!markdown.contains("oversized"));
        if task_id == "T001" {
            for key in [
                "description",
                "assumptions",
                "verification",
                "required_proofs",
            ] {
                assert_eq!(packet[key], baseline[key]);
            }
        }
    }

    let previous = fs::read(written).unwrap();
    let refuses = || {
        let (ok, response, stdout, stderr) = run(&packet_args);
        assert!(!ok);
        assert_eq!(response["error"]["code"], "packet_error");
        assert!(response.get("data").is_none());
        assert!(!stdout.contains("unsafe_fixture") && !stderr.contains("unsafe_fixture"));
        assert_eq!(fs::read(written).unwrap(), previous);
    };
    fs::write(&managed, &lean).unwrap();
    refuses();
    fs::write(&managed, "malformed PRD").unwrap();
    refuses();
    fs::remove_file(&managed).unwrap();
    refuses();
    parse(&format!(
        "{lean}\n## Decisions\n- Stay local\n  password=unsafe_fixture\n"
    ));
    refuses();
    // Assumptions and proofs also must not be changed by envelope redaction.
    parse(&lean.replace(
        "Local verification runs offline.",
        "Use password=unsafe_fixture",
    ));
    refuses();
}

#[cfg(unix)]
#[test]
fn cli_rejects_legacy_config_file_symlinks_before_loading_any_layer() {
    for layer in ["global", "project", "home-workspace"] {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        let legacy = home.join(".anvil");
        let sentinel = legacy.join("config.yaml");
        fs::create_dir_all(&legacy).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(&sentinel, "state_layout: SymlinkGuard\n").unwrap();
        let config_dir = match layer {
            "global" => home.join(".anvil-rs"),
            "project" => repo.join(".anvil-rs"),
            _ => {
                anvil_store::resolve_workspace_paths(&repo, &home, anvil_core::StateLayout::Home)
                    .unwrap()
                    .state_dir
            }
        };
        fs::create_dir_all(&config_dir).unwrap();
        let config = config_dir.join("config.yaml");
        std::os::unix::fs::symlink(&sentinel, &config).unwrap();
        for args in [
            &["--json", "status"][..],
            &["--json", "web", "enroll", "--read-only"],
        ] {
            let (ok, json, _, stderr) =
                run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], args);
            assert!(!ok, "{layer} {args:?} {json}");
            assert_eq!(
                json["error"]["code"], "config_error",
                "{layer} {args:?} {json} {stderr}"
            );
            assert!(!json.to_string().contains("SymlinkGuard"), "{layer} {json}");
            assert!(!stderr.contains("SymlinkGuard"));
        }
        assert_eq!(fs::read_link(config).unwrap(), sentinel);
    }
}

#[test]
fn gap_chk_12_bundle_creation_with_a_task_id_is_rejected_before_state_access() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    for args in [
        &["bundle", "create", "T001", "T002", "--coordinator", "lead"][..],
        &["bundle", "review", "--help"],
        &["bundle", "--help"],
    ] {
        let output = anvil_bin()
            .env_clear()
            .env("HOME", temp.path())
            .env("USERPROFILE", temp.path())
            .current_dir(temp.path())
            .arg("--state-dir")
            .arg(&state)
            .args(args)
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?} {error}");
        assert!(
            error.contains("unrecognized subcommand 'bundle'"),
            "{error}"
        );
        assert!(temp.path().read_dir().unwrap().next().is_none());
    }
}

fn claimed_submission() -> (tempfile::TempDir, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    for args in [
        &["init", "--name", "Submission"][..],
        &["prd", "create", "--id", "PRD-001", "--title", "Submission"],
        &["prd", "review", "--id", "PRD-001"],
        &["prd", "review", "--id", "PRD-001", "--approve"],
        &[
            "task",
            "create",
            "--id",
            "T001",
            "--prd",
            "PRD-001",
            "--title",
            "Submit work",
            "--acceptance-criterion",
            "The check passes",
            "--verify-cmd",
            "printf ok",
        ],
        &["task", "review", "--id", "T001"],
        &["task", "ready", "--id", "T001"],
    ] {
        let (ok, data) = run_json(&state, args);
        assert!(ok, "{args:?} {data}");
    }
    for args in [
        &["init", "-b", "main"][..],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.test",
            "commit",
            "--allow-empty",
            "-m",
            "base",
        ],
    ] {
        assert!(
            Command::new("git")
                .current_dir(root.path())
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let (ok, claim) = run_json(&state, &["claim", "T001", "--actor", "author"]);
    assert!(ok, "{claim}");
    let path = std::path::PathBuf::from(claim["data"]["worktree_path"].as_str().unwrap());
    (root, path)
}

#[test]
fn gap_history_9_submit_records_claimed_checkout_commit_without_progress() {
    let (root, worktree) = claimed_submission();
    let state = root.path().join("state");
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&worktree)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.test",
        "commit",
        "--allow-empty",
        "-m",
        "work",
    ]);
    let head = git(&["rev-parse", "HEAD"]);
    let (ok, submitted) = run_json(
        &state,
        &[
            "--cwd",
            worktree.to_str().unwrap(),
            "--actor",
            "author",
            "submit",
            "T001",
            "--cmd",
            "printf ok",
        ],
    );
    assert!(ok, "{submitted}");
    assert_eq!(submitted["data"]["status"], "needs_review");
    assert_eq!(submitted["data"]["commit_sha"], head);
    let log = fs::read_to_string(state.join("events.jsonl")).unwrap();
    let event: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(event["payload"]["data"]["commit_sha"], head);
    assert!(!log.contains("claim_progress_recorded"));
    assert!(run_json(&state, &["replay"]).0);
}

#[test]
fn gap_chk_18_missing_evidence_keeps_the_claim() {
    let (root, worktree) = claimed_submission();
    let state = root.path().join("state");
    let (ok, refused) = run_json(
        &state,
        &[
            "--cwd",
            worktree.to_str().unwrap(),
            "--actor",
            "author",
            "submit",
            "T001",
        ],
    );
    assert!(!ok);
    let expected = RefusalKind::MissingEvidence;
    assert_eq!(refused["error"]["code"], expected.code(), "{refused}");
    assert_eq!(refused["error"]["message"], expected.message());
    assert_eq!(
        refused["error"]["next_command"].as_str(),
        expected.next_command()
    );
    let (ok, shown) = run_json(&state, &["show", "T001"]);
    assert!(ok && shown["data"]["status"] == "claimed", "{shown}");
}

#[test]
fn submit_refuses_moved_head_and_does_not_run_again_during_review() {
    let (root, worktree) = claimed_submission();
    let state = root.path().join("state");
    for timeout in ["0", "18446744073709551615"] {
        let (ok, reply) = run_json(
            &state,
            &[
                "--cwd",
                worktree.to_str().unwrap(),
                "--actor",
                "author",
                "submit",
                "T001",
                "--cmd",
                "printf unexpected > side-effect",
                "--timeout-secs",
                timeout,
            ],
        );
        assert!(!ok, "{reply}");
        assert_eq!(reply["error"]["code"], "invalid_input");
        assert!(!worktree.join("side-effect").exists());
    }
    let submit = |command: &str| {
        run_json(
            &state,
            &[
                "--cwd",
                worktree.to_str().unwrap(),
                "--actor",
                "author",
                "submit",
                "T001",
                "--cmd",
                command,
            ],
        )
    };
    let (ok, changed) = submit(
        "git -c user.name=Test -c user.email=test@example.test commit --allow-empty -m changed",
    );
    assert!(!ok, "{changed}");
    assert_eq!(
        changed["error"]["code"],
        RefusalKind::StaleClaim.code(),
        "{changed}"
    );
    let (ok, failed) = submit("false");
    assert!(!ok, "{failed}");
    assert_eq!(
        failed["error"]["code"],
        RefusalKind::GateRejected.code(),
        "{failed}"
    );
    let (ok, success) = submit("printf ok");
    assert!(ok, "{success}");
    assert!(!submit("printf unexpected > side-effect").0);
    assert!(!worktree.join("side-effect").exists());
}

#[path = "../../anvil-actions/tests/support/situations.rs"]
mod situations;

#[test]
fn shared_lifecycle_returns_the_expected_code_and_runnable_remedy() {
    use situations::Situation::*;
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let checkout = temp.path().join("tool-checkout");
    fs::create_dir(&repo).unwrap();
    let git = |arguments: &[&str]| {
        let result = Command::new("git")
            .current_dir(&repo)
            .args(arguments)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    };
    let source = sample_prd_markdown("Parity")
        .replace("**Dependencies:** T001", "")
        .replace("src/cli.rs", "src/core.rs");
    fs::write(repo.join("prd.md"), source).unwrap();
    git(&["init", "-b", "main"]);
    git(&["add", "prd.md"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.test",
        "commit",
        "-m",
        "plan",
    ]);
    git(&["worktree", "add", "-b", "tool", checkout.to_str().unwrap()]);
    let run = |actor: &str, args: &[&str], success: bool| {
        let mut command = vec!["--actor", actor, "--json"];
        command.extend_from_slice(args);
        let (ok, data, _, stderr) = run_cli_with_env(
            Some(&checkout),
            &[("HOME", temp.path().to_str().unwrap())],
            &command,
        );
        assert_eq!(ok, success, "{args:?} {data} {stderr}");
        assert_eq!(data["ok"], success, "{args:?} {data} {stderr}");
        data
    };
    run("lead", &["init"], true);
    let parsed = run("lead", &["prd", "parse"], true);
    let managed = std::path::Path::new(parsed["data"]["managed_prd_path"].as_str().unwrap());
    for (situation, expected) in situations::lifecycle() {
        let (actor, args): (&str, &[&str]) = match situation {
            PlanDraft | Plan | PlanAgain => ("lead", &["plan"]),
            ApproveWithoutConfirmation => {
                run("lead", &["prd", "review"], true);
                ("lead", &["prd", "approve-bulk", "--all-reviewed"])
            }
            Approve => ("lead", &["prd", "review", "--approve"]),
            PlanOtherRevision => {
                fs::write(checkout.join("other.md"), sample_prd_markdown("Changed")).unwrap();
                ("lead", &["plan", "--file", "other.md"])
            }
            ClaimDirtyCheckout => {
                run("lead", &["review", "tasks", "--ready"], true);
                ("author", &["claim", "T001"])
            }
            Claim => {
                fs::remove_file(checkout.join("other.md")).unwrap();
                ("author", &["claim", "T001", "--claim-id", "CLM-A"])
            }
            CompetingClaim => ("other", &["claim", "T001"]),
            OverlappingClaim => ("other", &["claim", "T002"]),
            Renew | StaleRenew => ("author", &["renew", "CLM-A"]),
            RenewByOther => ("other", &["renew", "CLM-A"]),
            ReleaseByOther => ("other", &["release", "CLM-A"]),
            ForceWithoutReason => ("other", &["release", "CLM-A", "--force"]),
            ForceRelease => (
                "other",
                &["release", "CLM-A", "--force", "--reason", "handoff"],
            ),
            ReplacementClaim => ("other", &["claim", "T001", "--claim-id", "CLM-B"]),
            Release => ("other", &["release", "CLM-B"]),
            FreshClaim => (
                "author",
                &["claim", "T001", "--acknowledge-release", "CLM-A"],
            ),
            SubmitWithoutChecks => ("author", &["submit", "T001"]),
            Submit => {
                let original = fs::read(managed).unwrap();
                fs::write(managed, "malformed source").unwrap();
                let refused = run(
                    "author",
                    &["submit", "T001", "--cmd", "echo ran > probe"],
                    false,
                );
                assert_eq!(refused["error"]["code"], "prd_parse_failed", "{refused}");
                assert!(!checkout.join("probe").exists());
                fs::write(managed, original).unwrap();
                ("author", &["submit", "T001", "--cmd", "printf 'core-ok'"])
            }
        };
        let response = run(actor, args, expected.is_none());
        if let Some(kind) = expected {
            let error = &response["error"];
            assert_eq!(error["code"], kind.code(), "{situation:?} {response}");
            assert!(
                error["message"]
                    .as_str()
                    .unwrap()
                    .starts_with(kind.message()),
                "{situation:?} {response}"
            );
            assert_eq!(
                error["next_command"].as_str(),
                kind.next_command(),
                "{situation:?}"
            );
            if let Some(command) = kind.next_command() {
                let args: Vec<_> = command
                    .strip_prefix("anvil-rs ")
                    .unwrap()
                    .split_whitespace()
                    .collect();
                run(actor, &args, true);
            }
        } else if situation == Submit {
            assert_eq!(response["data"]["status"], "needs_review");
            assert!(response["data"]["commit_sha"].is_string());
        }
    }
}

#[test]
fn invalid_layout_does_not_silently_choose_a_different_state_folder() {
    let temp = tempfile::tempdir().unwrap();
    let (ok, response, _, _) = run_cli_with_env(
        Some(temp.path()),
        &[
            ("HOME", temp.path().to_str().unwrap()),
            ("ANVIL_STATE_LAYOUT", "typo"),
        ],
        &["--json", "init"],
    );
    assert!(!ok, "{response}");
    assert_eq!(response["error"]["code"], RefusalKind::ConfigError.code());
    assert!(temp.path().read_dir().unwrap().next().is_none());
}

#[test]
fn submit_stops_between_commands_when_the_claimed_branch_changes() {
    let (root, worktree) = claimed_submission();
    let state = root.path().join("state");
    let (ok, response) = run_json(
        &state,
        &[
            "--cwd",
            worktree.to_str().unwrap(),
            "--actor",
            "author",
            "submit",
            "T001",
            "--cmd",
            "git switch -c alternate",
            "--cmd",
            "printf unexpected > ran-in-another-checkout",
            "--cmd",
            "printf ok",
            "--cmd",
            "git switch -",
        ],
    );
    assert!(!ok, "{response}");
    assert_eq!(response["error"]["code"], RefusalKind::StaleClaim.code());
    assert!(!worktree.join("ran-in-another-checkout").exists());
    let store = anvil_store::Store::open(&state).unwrap();
    let task_id = anvil_core::TaskId::new("T001").unwrap();
    let attempts = store.list_evidence_attempts(&task_id, None).unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].command, "git switch -c alternate");
}

#[test]
fn unplanned_gate_ignores_unrelated_markdown_with_the_same_local_id() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let call = |args: &[&str]| lease_command(repo, "worker", args, true)["data"].clone();
    let state = call(&["init"]);
    let added = call(&["add", "Standalone", "--check", "cargo test", "--claim"]);
    let id = added["task_id"].as_str().unwrap();
    let task = call(&["show", id]);
    let gate = || {
        let (ok, output, _, err) = run_cli_with_env(
            Some(repo),
            &[("HOME", repo.to_str().unwrap())],
            &["--actor", "worker", "--json", "gate-check"],
        );
        assert!(!ok && output["data"]["block"] == true, "{output} {err}");
        assert_eq!(output["data"]["task"], id);
        output["data"]["evidence_gate"].clone()
    };
    let before = gate();
    let path = Path::new(state["state_dir"].as_str().unwrap()).join("prds");
    fs::create_dir_all(&path).unwrap();
    let source = sample_prd_markdown("Unrelated").replace(
        "### T002",
        r#"**Claims:** unrelated

**Artifact assertions:**

```yaml
- artifact: missing.json
  claim: unrelated
  assertions:
    - path: status
      op: equals
      value: ok
```

### T002"#,
    );
    let parsed = anvil_core::parse_prd(&source).unwrap();
    assert_eq!(parsed.tasks[0].artifact_assertions.len(), 1);
    fs::write(
        path.join(format!("{}.md", task["prd_id"].as_str().unwrap())),
        source,
    )
    .unwrap();
    assert_eq!(gate(), before);
}

#[test]
fn small_tasks_are_claimable_and_distinct_from_prd_work() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let call = |args: &[&str]| lease_command(repo, "worker", args, true)["data"].clone();
    call(&["init"]);
    for check in ["true", "echo done"] {
        let refusal = lease_command(
            repo,
            "worker",
            &["add", "Bad check", "--check", check],
            false,
        );
        assert_eq!(refusal["error"]["code"], "invalid_input");
    }
    let check = "cargo test";
    let added = call(&["add", "Fix typo", "--check", check, "--file", "src"]);
    let id = added["task_id"].as_str().unwrap();
    assert_eq!(added["unplanned"], true);
    assert_eq!(call(&["status"])["prd_count"], 0);
    assert_eq!(call(&["status"])["unplanned_count"], 1);
    assert_eq!(call(&["list"])["tasks"][0]["unplanned"], true);
    assert_eq!(call(&["show", id])["unplanned"], true);
    let packet = call(&["packet", id]);
    assert_eq!(packet["packet"]["unplanned"], true);
    assert!(packet["markdown"].as_str().unwrap().contains("[unplanned]"));
    for args in [
        &["graph"][..],
        &["graph", "--format", "mermaid"],
        &["packet", id, "--attempt"],
    ] {
        let (ok, _, output, error) =
            run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], args);
        assert!(
            ok && output.contains("[unplanned]"),
            "{args:?} {output} {error}"
        );
    }
    let claim = call(&["claim", id]);
    assert_eq!(claim["claim"]["task_id"], id);
    assert_eq!(claim["unplanned"], true);
    assert_eq!(call(&["packet", id, "--attempt"])["unplanned"], true);
    let refusal = lease_command(
        repo,
        "other",
        &[
            "add",
            "Related work",
            "--file",
            "src/a.rs",
            "--check",
            check,
            "--claim",
        ],
        false,
    );
    assert_eq!(refusal["error"]["code"], "file_conflict");
    assert_eq!(refusal["error"]["holder"], "worker");
    let retained = refusal["error"]["created_task_id"].as_str().unwrap();
    assert_ne!(id, retained);
    assert_eq!(call(&["show", retained])["status"], "ready");
}

#[test]
fn unplanned_work_and_a_prd_named_small_keep_their_own_approval_rules() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let run = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    run(&["init"]);
    run(&["add", "Quick fix", "--check", "cargo test"]);
    assert_eq!(run(&["next"])["task"]["unplanned"], true);
    fs::write(repo.join("prd.md"), sample_prd_markdown("Planned work")).unwrap();
    let parse = ["prd", "parse", "--id", "PRD-small", "--file", "prd.md"];
    run(&parse);
    run(&["prd", "review", "--id", "PRD-small"]);
    run(&["prd", "review", "--id", "PRD-small", "--approve"]);
    run(&["plan", "--prd", "small"]);
    run(&["review", "tasks", "--ready", "--prd", "small"]);
    // Before the second unplanned task exists, never retarget its public ID.
    assert_eq!(
        lease_command(repo, "lead", &["show", "small:T002"], false)["error"]["code"],
        "not_found"
    );
    assert_eq!(run(&["show", "PRD-small:T002"])["unplanned"], false);
    for (supplied, flags) in [
        ("small:T002", vec!["--qualify"]),
        ("small:T002", vec![]),
        ("T002", vec![]),
    ] {
        let mut args = vec![
            "task",
            "create",
            "--prd",
            "small",
            "--id",
            supplied,
            "--title",
            "Duplicate",
        ];
        args.extend(flags);
        let denied = lease_command(repo, "lead", &args, false);
        assert_eq!(denied["error"]["code"], "already_exists", "{denied}");
    }
    assert_eq!(
        run(&["plan", "--prd", "small"])["created_tasks"],
        serde_json::json!([])
    );
    let second = run(&["add", "Another fix", "--check", "cargo test"]);
    assert_eq!(second["task_id"], "small:T002");
    assert_eq!(run(&["show", "small:T002"])["unplanned"], true);
    assert_eq!(run(&["show", "T002", "--prd", "small"])["unplanned"], false);
    assert_eq!(
        run(&["show", "T001", "--prd", "small"])["task_id"],
        "PRD-small:T001"
    );
    let followup = run(&[
        "task",
        "create",
        "--prd",
        "small",
        "--qualify",
        "--id",
        "T099",
        "--title",
        "Related work",
        "--depends-on",
        "T001",
        "--depends-on",
        "small:T001",
    ]);
    assert_eq!(followup["task_id"], "PRD-small:T099");
    assert_eq!(
        run(&["show", "T099", "--prd", "small"])["depends_on"],
        serde_json::json!(["PRD-small:T001", "small:T001"])
    );
    fs::write(
        repo.join("prd.md"),
        sample_prd_markdown("Revised work").replace("Build core module", "Revise core module"),
    )
    .unwrap();
    run(&parse);
    let denied = lease_command(repo, "lead", &["claim", "T001", "--prd", "small"], false);
    assert_eq!(denied["error"]["code"], "prd_not_approved", "{denied}");
    assert_eq!(run(&["claim", "small:T001"])["unplanned"], true);
}

fn lookup_text(repo: &Path, args: &[&str]) -> String {
    let (ok, _, stdout, stderr) =
        run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], args);
    assert!(ok, "{args:?}: {stdout} {stderr}");
    stdout
}

#[test]
fn lookup_plain_list_has_no_implicit_page_limit() {
    let temp = prepare_project(&generate_scale_prd_markdown(51));
    let repo = temp.path();
    let rows = lookup_text(repo, &["list"]);
    assert_eq!(rows.lines().count(), 51);
    assert!(rows.lines().last().unwrap().starts_with("T0051 "));
    assert_eq!(
        lookup_text(repo, &["list", "--limit", "3"]).lines().count(),
        3
    );
    let compact = lease_command(repo, "lead", &["list"], true);
    assert_eq!(compact["data"]["returned_count"], 50);
    assert_eq!(compact["data"]["truncated"], true);
}

#[test]
fn lookup_empty_lists_write_zero_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    lease_command(repo, "lead", &["init"], true);
    for (args, key) in [
        (&["list"][..], "tasks"),
        (&["task", "list"][..], "tasks"),
        (&["prd", "list"][..], "prds"),
    ] {
        let result = lease_command(repo, "lead", args, true);
        assert_eq!(result["data"][key], serde_json::json!([]));
    }
    assert_eq!(
        [
            lookup_text(repo, &["list"]),
            lookup_text(repo, &["task", "list"]),
            lookup_text(repo, &["prd", "list"])
        ],
        ["", "", ""]
    );
}

#[test]
fn lookup_task_rows_identify_live_holders_and_unplanned_work() {
    let temp = claimed_project();
    let repo = temp.path();
    let data = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    assert_eq!(
        lookup_text(repo, &["list"]),
        "T001 [claimed] holder=worker-a Build core module\nT002 [ready] holder=- Wire CLI consumer\n"
    );
    for (full, list) in [(false, data(&["list"])), (true, data(&["--full", "list"]))] {
        assert_eq!(list["compact"], !full);
        assert_eq!(list["returned_count"], 2);
        let rows = &list["tasks"];
        assert_eq!(rows[0]["active_claim_id"], "CLM-A");
        assert_eq!(rows[0]["holder"], "worker-a");
        assert_eq!(rows[1].get("holder"), Some(&Value::Null));
        if full {
            assert_eq!(rows[1]["depends_on"], serde_json::json!(["T001"]));
        } else {
            assert_eq!(rows[1]["depends_on_count"], 1);
        }
    }
    lease_command(repo, "worker-a", &["release", "CLM-A"], true);
    assert_eq!(
        data(&["list"])["tasks"][0].get("holder"),
        Some(&Value::Null)
    );
    let added = data(&["add", "Fix typo", "--check", "cargo test"]);
    let id = added["task_id"].as_str().unwrap();
    assert!(
        lookup_text(repo, &["list"])
            .lines()
            .any(|row| row == format!("{id} [ready] holder=- [unplanned] Fix typo"))
    );
}

#[test]
fn lookup_prd_rows_group_live_holders_by_prd() {
    let temp = prepare_project(&sample_prd_markdown("Core").replace("**Dependencies:** T001", ""));
    let repo = temp.path();
    let data = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    lease_command(
        repo,
        "worker-b",
        &["claim", "T001", "--claim-id", "CLM-B"],
        true,
    );
    lease_command(repo, "worker-a", &["claim", "T002"], true);
    fs::write(repo.join("extra.md"), sample_prd_markdown("Review design")).unwrap();
    data(&["--prd", "extra", "prd", "parse", "--file", "extra.md"]);
    assert_eq!(
        lookup_text(repo, &["prd", "list"]),
        "PRD-default [approved] holder=worker-a,worker-b Core\nPRD-extra [draft] holder=- Review design\n"
    );
    for (full, list) in [
        (false, data(&["prd", "list"])),
        (true, data(&["--full", "prd", "list"])),
    ] {
        assert_eq!(list["compact"], !full);
        let rows = &list["prds"];
        assert_eq!(
            rows[0]["holders"],
            serde_json::json!(["worker-a", "worker-b"])
        );
        assert_eq!(rows[1]["holders"], serde_json::json!([]));
        assert_eq!(rows[0]["approved_revision"], 1);
        assert!(rows[0]["managed_prd_path"].is_string());
        assert_eq!(rows[0]["content_sha256"].is_string(), full);
    }
    lease_command(repo, "worker-b", &["release", "CLM-B"], true);
    assert_eq!(
        data(&["prd", "list"])["prds"][0]["holders"],
        serde_json::json!(["worker-a"])
    );
}

#[test]
fn lookup_show_reports_dependency_and_folder_overlap_in_both_directions() {
    let temp = prepare_project(&sample_prd_markdown("Core").replace("src/core.rs", "src"));
    let repo = temp.path();
    let data = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    lease_command(
        repo,
        "worker-a",
        &["claim", "T001", "--claim-id", "CLM-A"],
        true,
    );
    data(&["add", "Separate", "--check", "cargo test", "--file", "src2"]);
    let human = lookup_text(repo, &["show", "T002"]);
    for expected in [
        "Dependencies: T001",
        "Overlaps:",
        "T001 (held by worker-a)",
        "src/cli.rs and src",
    ] {
        assert!(human.contains(expected), "{expected}: {human}");
    }
    for shown in [data(&["show", "T002"]), data(&["--full", "show", "T002"])] {
        assert_eq!(shown["depends_on"], serde_json::json!(["T001"]));
        assert_eq!(shown.get("holder"), Some(&Value::Null));
        let overlaps = shown["overlaps"].as_array().unwrap();
        assert_eq!(overlaps.len(), 1);
        assert_eq!(overlaps[0]["task_id"], "T001");
        assert_eq!(overlaps[0]["holder"], "worker-a");
        assert_eq!(
            overlaps[0]["file_paths"],
            serde_json::json!([{"path": "src/cli.rs", "other_path": "src"}])
        );
    }
    let owner = data(&["--full", "--prd", "default", "show", "T001"]);
    assert_eq!(owner["holder"], "worker-a");
    assert_eq!(owner["active_claim"]["claim_id"], "CLM-A");
    assert_eq!(owner["evidence_attempts"], serde_json::json!([]));
    assert_eq!(owner["overlaps"].as_array().unwrap().len(), 1);
    assert_eq!(owner["overlaps"][0]["task_id"], "T002");
    lease_command(repo, "worker-a", &["release", "CLM-A"], true);
    assert_eq!(
        data(&["show", "T002"])["overlaps"][0].get("holder"),
        Some(&Value::Null)
    );
}

#[test]
fn lookup_prd_show_reports_managed_readiness_and_open_decisions() {
    let temp = rich_prd_checkout();
    let source = format!(
        "{}\n## Open Questions\n\n- Should we support two layouts?\n",
        sample_prd_markdown("Draft")
    );
    fs::write(temp.path().join("repo/draft.md"), source).unwrap();
    let run = |args: &[&str]| run_rich_prd(&temp, args);
    let (parsed, _) = run(&["--json", "prd", "parse", "--file", "draft.md"]);
    let managed = parsed["managed_prd_path"].as_str().unwrap();
    let (shown, _) = run(&["--json", "prd", "show"]);
    assert_eq!(shown["managed_prd_path"], managed);
    assert_eq!(shown["readiness"]["profile"], "standard");
    assert_eq!(shown["readiness"]["advisory_only"], true);
    assert_eq!(shown["open_decisions"].as_array().unwrap().len(), 1);
    assert_eq!(shown["open_decisions"][0]["id"], "OQ001");
    let (rich, _) = run(&["--json", "prd", "show", "--profile", "rich"]);
    assert_eq!(rich["readiness"]["profile"], "rich");
    let (_, human) = run(&["prd", "show"]);
    for expected in [
        managed,
        "PRD readiness assessment",
        "BR-001",
        "1 open decision(s)",
        "OQ001",
        "Should we support two layouts?",
    ] {
        assert!(human.contains(expected), "{expected}: {human}");
    }
    fs::write(
        managed,
        format!(
            "{}\n## Open Questions\n\n- Unverified question?\n",
            sample_prd_markdown("Stale")
        ),
    )
    .unwrap();
    let (stale, json) = run(&["--json", "prd", "show"]);
    for key in ["readiness", "open_decisions"] {
        assert_eq!(stale.get(key), Some(&Value::Null));
    }
    for output in [json, run(&["prd", "show"]).1] {
        assert!(!output.contains("Unverified question?"));
        assert!(!output.contains("Should we support two layouts?"));
    }
}
