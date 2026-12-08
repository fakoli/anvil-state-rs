#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn anvil_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_anvil-rs"))
}

fn run_json(state_dir: &Path, args: &[&str]) -> (bool, Value) {
    let output = anvil_bin()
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
    let (ok, payload) = run_json(dir.path(), &["hook", "smoke"]);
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

    // 5. Claim -> Progress-gated Renew -> Submit
    let (ok, _) = run_json(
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
    assert!(ok);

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
    let mut cmd = anvil_bin();
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    // Isolate from any ambient ANVIL_* / harness env vars in the host test runner.
    for key in [
        "ANVIL_ROOT",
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
    let state_dir_a = init_a["data"]["state_dir"].as_str().unwrap().to_owned();
    let prd_path_a = init_a["data"]["prd_path"].as_str().unwrap().to_owned();
    assert!(state_dir_a.starts_with(home_str));
    assert!(prd_path_a.ends_with("PRD-default.md"));

    // 2. Passing ANVIL_ROOT=<repo_a> WITHOUT an in-repo .anvil/ transparently maps to HOME workspace!
    let (ok, status_root, _, stderr) = run_cli_with_env(
        Some(temp.path()),
        &[("HOME", home_str), ("ANVIL_ROOT", repo_a_str)],
        &["status", "--json"],
    );
    assert!(
        ok,
        "ANVIL_ROOT smart resolution failed: {status_root} / {stderr}"
    );
    assert_eq!(status_root["ok"], true);
    assert_eq!(status_root["data"]["project_id"], "repo-a");
    assert_eq!(status_root["data"]["state_dir"], state_dir_a);
    assert_eq!(status_root["data"]["prd_path"], prd_path_a);

    // 3. Running from linked git worktree wt_a maps to the EXACT SAME canonical HOME workspace!
    let (ok, status_wt, _, _) = run_cli_with_env(
        Some(&wt_a),
        &[("HOME", home_str)],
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

    // 5. Nonexistent ANVIL_ROOT fails closed with `invalid_state_root`
    let missing_root = temp.path().join("does-not-exist");
    let (ok_bad, bad_json, _, _) = run_cli_with_env(
        None,
        &[
            ("HOME", home_str),
            ("ANVIL_ROOT", missing_root.to_str().unwrap()),
        ],
        &["status", "--json"],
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
    assert_eq!(candidates.len(), 2);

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
    assert_eq!(conflict_json["error"]["code"], "file_conflict");
    let holder = &conflict_json["error"]["conflicts"][0];
    assert_eq!(holder["actor"], "worker-a");
    assert_eq!(holder["harness_name"], "antigravity");
    assert_eq!(holder["session_id"], "sess-alpha-99");
    assert_eq!(holder["session_tag"], "lane-alpha");

    // Release T001 via `release` and verify T002 can now be claimed!
    let clm_id = claim_json["data"]["claim"]["claim_id"].as_str().unwrap();
    let (ok_rel, rel_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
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
    assert_eq!(prev_bulk["error"]["code"], "confirmation_required");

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
